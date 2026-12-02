"""watchdog.py and the rotation scheme it belongs to: no log is truncated under Vector,
stale output makes a container unhealthy, and something restarts it.

The live counterpart, with the real images, is tests/e2e/suricata_rotation.py.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import time

import pytest
import yaml

from conftest import SENSOR

NOW = 1_800_000_000.0


@pytest.fixture()
def watchdog(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("watchdog", SENSOR / "watchdog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "LOG_ROOT", str(tmp_path / "log"))
    monkeypatch.setattr(module, "VECTOR_DATA", str(tmp_path / "vector"))
    for kind in ("cowrie", "decoy", "suricata"):
        (tmp_path / "log" / kind).mkdir(parents=True)
    return module


def _log(tmp_path, rel: str, age_s: float, size: int = 10) -> str:
    path = tmp_path / "log" / rel
    path.write_bytes(b"x" * size)
    os.utime(path, (NOW - age_s, NOW - age_s))
    return str(path)


def _checkpoint(tmp_path, source: str, *ages_s: float) -> None:
    directory = tmp_path / "vector" / source
    directory.mkdir(parents=True, exist_ok=True)
    stamp = lambda age: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(NOW - age)) + ".123456789Z"  # noqa: E731
    (directory / "checkpoints.json").write_text(json.dumps({"version": "1", "checkpoints": [
        {"fingerprint": {"first_lines_checksum": n}, "position": 100, "modified": stamp(age)} for n, age in enumerate(ages_s)]}))


class FakeDocker:
    def __init__(self, unhealthy=(), vector="deckhead-vector-1", vector_age_s=86400.0):
        self.unhealthy, self.vector, self.vector_age_s = list(unhealthy), vector, vector_age_s
        self.restarted: list[str] = []

    def __call__(self, *args: str) -> str:
        if args[0] == "ps":
            assert "label=com.docker.compose.project=deckhead" in args
            if "health=unhealthy" in args:
                return "".join(f"{name}\n" for name in self.unhealthy)
            assert "label=com.docker.compose.service=vector" in args
            return f"{self.vector}\n"
        if args[0] == "inspect":
            return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(NOW - self.vector_age_s)) + ".987654321Z\n"
        assert args[0] == "restart"
        self.restarted.append(args[1])
        return ""


# --- the scheme ----------------------------------------------------------------

def test_suricata_rotates_its_own_log_by_the_hour():
    eve = yaml.safe_load((SENSOR / "suricata/deckhead.yaml").read_text())["outputs"][0]["eve-log"]
    assert eve["filename"] == "eve-%Y%m%d-%H.json" and eve["rotate-interval"] == "hour"


def test_nothing_truncates_a_log_in_place():
    bootstrap = (SENSOR / "bootstrap.sh").read_text()
    code = "\n".join(line for line in bootstrap.splitlines() if not line.lstrip().startswith("#"))
    assert "copytruncate" not in code and "logrotate.d/deckhead <<" not in code
    assert "rm -f /etc/logrotate.d/deckhead" in code


def test_vector_does_not_identify_files_by_inode(vector_config):
    # device_and_inode keeps a stale offset after a truncation and after inode reuse.
    for name, source in vector_config["sources"].items():
        assert source["fingerprint"] == {"strategy": "checksum"}, name
        assert source["read_from"] == "beginning", name


def test_watchdog_watches_the_files_vector_reads(watchdog, vector_config, services):
    assert set(watchdog.SOURCES) == set(vector_config["sources"])
    for name, pattern in watchdog.SOURCES.items():
        assert vector_config["sources"][name]["include"] == [f"/var/log/deckhead/{pattern}"]
    text = (SENSOR / "watchdog.py").read_text()
    assert 'LOG_ROOT = "/var/log/deckhead"\n' in text and 'VECTOR_DATA = "/var/lib/deckhead/vector"\n' in text
    assert "/var/lib/deckhead/vector:/var/lib/vector" in services["vector"]["volumes"]
    assert vector_config["data_dir"] == "/var/lib/vector"
    assert services["suricata"]["restart"] == "unless-stopped"


def test_suricata_health_is_freshness_and_never_signals_pid_1(services):
    check = services["suricata"]["healthcheck"]
    assert check["test"][0] == "CMD-SHELL"
    command = check["test"][1]
    assert re.fullmatch(r"find /var/log/suricata -name 'eve-\*\.json' -mmin -(\d+) \| grep -q \.", command)
    minutes = int(re.search(r"-mmin -(\d+)", command).group(1))
    assert 15 <= minutes <= 60, "long enough for a quiet sensor, short enough to notice a stall"
    assert "kill" not in command, "the check has no CAP_KILL: signalling uid 998 always fails"
    assert "/var/log/deckhead/suricata:/var/log/suricata" in services["suricata"]["volumes"]


def test_watchdog_units_and_bootstrap():
    service = (SENSOR / "systemd/deckhead-watchdog.service").read_text()
    timer = (SENSOR / "systemd/deckhead-watchdog.timer").read_text()
    assert "ExecStart=/usr/bin/python3 /opt/deckhead/sensor/watchdog.py\n" in service
    assert "Type=oneshot" in service
    assert "OnCalendar=*:0/5\n" in timer and "WantedBy=timers.target" in timer
    bootstrap = (SENSOR / "bootstrap.sh").read_text()
    for unit in ("deckhead-watchdog.service", "deckhead-watchdog.timer"):
        assert f'install -m 0644 "$SENSOR_DIR/systemd/{unit}" /etc/systemd/system/{unit}' in bootstrap
    assert "systemctl enable --now deckhead-watchdog.timer" in bootstrap


# --- pruning -------------------------------------------------------------------

def test_prune_removes_old_files_and_keeps_recent_ones(watchdog, tmp_path):
    old = [_log(tmp_path, f"suricata/eve-20261120-{h:02d}.json", 3 * 86400 - h) for h in range(3)]
    recent = [_log(tmp_path, f"suricata/eve-20261122-{h:02d}.json", 7200 - h * 3600) for h in range(3)]
    other = _log(tmp_path, "suricata/notes.txt", 30 * 86400)
    removed = watchdog.prune(str(tmp_path / "log/suricata/eve-*.json"), 2 * 86400, 10**9, NOW)
    assert sorted(removed) == sorted(old)
    assert all(os.path.exists(p) for p in recent + [other])


def test_prune_by_size_removes_oldest_first_and_never_the_newest(watchdog, tmp_path):
    paths = [_log(tmp_path, f"suricata/eve-20261122-{h:02d}.json", 5000 - h * 1000, size=400) for h in range(5)]
    removed = watchdog.prune(str(tmp_path / "log/suricata/eve-*.json"), 2 * 86400, 1000, NOW)
    assert removed == paths[:3]
    assert watchdog.prune(str(tmp_path / "log/suricata/eve-*.json"), 2 * 86400, 100, NOW) == paths[3:4]
    assert os.path.exists(paths[4]), "the file being written is never removed"
    lone = _log(tmp_path, "suricata/eve-20261101-00.json", 20 * 86400)
    os.remove(paths[4])
    assert watchdog.prune(str(tmp_path / "log/suricata/eve-*.json"), 2 * 86400, 100, NOW) == []
    assert os.path.exists(lone)


# --- Vector lag ----------------------------------------------------------------

def test_lag_is_log_time_minus_last_read(watchdog, tmp_path):
    lag = lambda source: watchdog.vector_lag(source, watchdog.LOG_ROOT, watchdog.VECTOR_DATA)  # noqa: E731
    assert lag("suricata_file") is None, "no log yet"
    _log(tmp_path, "suricata/eve-20261122-10.json", 4000)
    _log(tmp_path, "suricata/eve-20261122-11.json", 60)
    assert lag("suricata_file") is None, "no checkpoint yet"
    _checkpoint(tmp_path, "suricata_file", 4000, 1260)
    assert lag("suricata_file") == pytest.approx(1200, abs=1)
    _checkpoint(tmp_path, "suricata_file", 4000, 59)
    assert lag("suricata_file") == pytest.approx(-1, abs=1)
    # A file Suricata has created but not yet written to is nothing to read.
    _log(tmp_path, "suricata/eve-20261122-12.json", 5, size=0)
    assert lag("suricata_file") == pytest.approx(-1, abs=1)
    # A quiet log is not lag: its last line was read long ago, and that is all there is.
    _log(tmp_path, "cowrie/cowrie.json", 5 * 86400)
    _checkpoint(tmp_path, "cowrie_file", 5 * 86400 - 2)
    assert lag("cowrie_file") < 0
    (tmp_path / "vector/decoy_file").mkdir(parents=True)
    (tmp_path / "vector/decoy_file/checkpoints.json").write_text("{not json")
    _log(tmp_path, "decoy/events.json", 10)
    assert lag("decoy_file") is None


def test_healthy_stack_is_left_alone(watchdog, tmp_path, monkeypatch):
    fake = FakeDocker()
    monkeypatch.setattr(watchdog, "docker", fake)
    _log(tmp_path, "suricata/eve-20261122-11.json", 30)
    _checkpoint(tmp_path, "suricata_file", 31)
    _log(tmp_path, "cowrie/cowrie.json", 86400)
    _checkpoint(tmp_path, "cowrie_file", 86399)
    watchdog.check_containers(NOW)
    assert fake.restarted == []


def test_unhealthy_containers_are_restarted(watchdog, monkeypatch):
    fake = FakeDocker(unhealthy=["deckhead-suricata-1", "deckhead-cowrie-1"])
    monkeypatch.setattr(watchdog, "docker", fake)
    watchdog.check_containers(NOW)
    assert fake.restarted == ["deckhead-suricata-1", "deckhead-cowrie-1"]


def test_vector_that_stopped_reading_is_restarted_once_it_has_had_time(watchdog, tmp_path, monkeypatch):
    _log(tmp_path, "suricata/eve-20261122-11.json", 5)
    _checkpoint(tmp_path, "suricata_file", 5 + watchdog.VECTOR_MAX_LAG_S + 60)

    fresh = FakeDocker(vector_age_s=120)
    monkeypatch.setattr(watchdog, "docker", fresh)
    watchdog.check_containers(NOW)
    assert fresh.restarted == [], "a Vector that just started is catching up"

    stuck = FakeDocker()
    monkeypatch.setattr(watchdog, "docker", stuck)
    watchdog.check_containers(NOW)
    assert stuck.restarted == ["deckhead-vector-1"]

    both = FakeDocker(unhealthy=["deckhead-vector-1"])
    monkeypatch.setattr(watchdog, "docker", both)
    watchdog.check_containers(NOW)
    assert both.restarted == ["deckhead-vector-1"], "not restarted twice in one run"


def test_main_survives_a_missing_docker(watchdog, tmp_path, monkeypatch, capsys):
    def no_docker(*args):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(watchdog, "docker", no_docker)
    monkeypatch.setattr(watchdog.time, "time", lambda: NOW)
    old = _log(tmp_path, "suricata/eve-20261101-00.json", 20 * 86400)
    _log(tmp_path, "suricata/eve-20261122-11.json", 5)
    assert watchdog.main() == 1
    assert not os.path.exists(old), "pruning does not depend on Docker"
    assert "skipped the container checks" in capsys.readouterr().out
