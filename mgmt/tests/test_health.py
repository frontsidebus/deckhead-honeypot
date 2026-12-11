"""mgmt/scripts/health.py: the host-side collector behind the console's Health view. The aws CLI
is replaced by a function; nothing here talks to AWS."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
MGMT = REPO / "mgmt"
ENV = {"AWS_REGION": "us-east-1", "RAW_BUCKET": "deckhead-raw-000000000000", "SENSOR_IDS": "do-nyc3-01,do-fra1-01"}


@pytest.fixture()
def health():
    spec = importlib.util.spec_from_file_location("health", MGMT / "scripts/health.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_alarm_names_are_the_ones_terraform_creates(health):
    logging = (REPO / "terraform/modules/logging/alarms.tf").read_text()
    tripwire = (REPO / "terraform/modules/sensor-tripwire/main.tf").read_text()
    made = {"deckhead-raw-bucket-size"} if '"${var.name_prefix}-raw-bucket-size"' in logging else set()
    for kind in re.findall(r'alarm_name\s*=\s*"\$\{(?:each\.value|local\.queue_names\[each\.key\])\}-([a-z-]+)"', logging):
        made |= {f"deckhead-raw-{t}-{kind}" for t in health.LOG_TYPES}
    assert '"${var.name_prefix}-sensor-credentials-${each.key}"' in tripwire
    made |= {f"deckhead-sensor-credentials-{k}" for k in re.findall(r"^    (call|origin) = \{", tripwire, re.M)}
    assert set(health.ALARMS) == made and len(health.ALARMS) == len(made) == 12
    assert set(health.TRIPWIRES) == {a for a in made if "sensor-credentials" in a}
    assert all(a.startswith("deckhead-") for a in health.ALARMS), "the instance role may describe no other alarm"
    deploy = (MGMT / "deploy.sh").read_text()
    assert "LOG_TYPES=(" + " ".join(health.LOG_TYPES) + ")" in deploy


def test_alarms_are_asked_for_by_name_and_a_missing_one_is_reported_as_missing(health, monkeypatch):
    calls = []

    def aws(*args):
        calls.append(args)
        return json.dumps({"MetricAlarms": [
            {"AlarmName": "deckhead-sensor-credentials-call", "StateValue": "ALARM", "StateUpdatedTimestamp": "2026-12-04T03:00:00+00:00",
             "AlarmDescription": "d" * 900},
            {"AlarmName": "deckhead-raw-cowrie-silent", "StateValue": "OK", "StateUpdatedTimestamp": "2026-12-01T00:00:00.123000+00:00"},
        ]})  # fmt: skip

    monkeypatch.setattr(health, "aws", aws)
    got = health.alarms("us-east-1")
    assert calls[0][:5] == ("cloudwatch", "describe-alarms", "--region", "us-east-1", "--alarm-names")
    assert calls[0][5:] == health.ALARMS and "--alarm-name-prefix" not in calls[0]
    assert got["ok"] is True and [i["name"] for i in got["items"]] == list(health.ALARMS)
    by_name = {i["name"]: i for i in got["items"]}
    assert by_name["deckhead-sensor-credentials-call"] == {
        "name": "deckhead-sensor-credentials-call", "state": "ALARM", "since": 1796353200, "description": "d" * 400, "tripwire": True}  # fmt: skip
    assert by_name["deckhead-raw-cowrie-silent"]["state"] == "OK" and by_name["deckhead-raw-cowrie-silent"]["tripwire"] is False
    assert by_name["deckhead-sensor-credentials-origin"] == {
        "name": "deckhead-sensor-credentials-origin", "state": "missing", "since": None, "description": "", "tripwire": True}  # fmt: skip


def test_a_failed_read_is_recorded_and_the_file_is_still_written(health, monkeypatch, tmp_path, capsys):
    def aws(*args):
        if args[0] == "cloudwatch":
            raise RuntimeError("An error occurred (AccessDenied) when calling the DescribeAlarms operation")
        if "raw/health/do-nyc3-01/latest.json" in args:
            Path(args[-1]).write_text(json.dumps({"v": 1, "sensor": "do-nyc3-01", "changed": []}))
            return json.dumps({"LastModified": "2026-12-04T03:00:00+00:00", "ContentLength": 50})
        raise RuntimeError("An error occurred (AccessDenied) when calling the GetObject operation: Access Denied")

    monkeypatch.setattr(health, "aws", aws)
    data = health.collect(ENV, 1796353300.7)
    assert data["v"] == 1 and data["generated_at"] == 1796353300
    assert data["alarms"] == {"ok": False, "error": "the alarm states could not be read", "items": []}
    assert data["sensors"]["do-nyc3-01"] == {"ok": True, "error": None, "received_at": 1796353200,
                                              "report": {"v": 1, "sensor": "do-nyc3-01", "changed": []}}  # fmt: skip
    assert data["sensors"]["do-fra1-01"] == {"ok": False, "error": "no report yet"}, "without ListBucket a missing key reads as denied"
    assert "AccessDenied" in capsys.readouterr().out, "the reason goes to the journal, not to the console"

    out = tmp_path / "health/health.json"
    health.write(str(out), data)
    assert json.loads(out.read_text()) == data and oct(out.stat().st_mode & 0o777) == "0o644"
    assert not (tmp_path / "health/health.json.tmp").exists()


@pytest.mark.parametrize("body,error", [
    ("not json", "the report is not JSON"),
    ("[1,2]", "the report is not a JSON object"),
    ('{"a":"' + "x" * 20000 + '"}', "the report is not JSON"),  # cut off at the size cap
])  # fmt: skip
def test_a_report_that_is_not_a_small_json_object_is_refused(health, monkeypatch, body, error):
    def aws(*args):
        assert "--range" in args and args[args.index("--range") + 1] == "bytes=0-16383"
        Path(args[-1]).write_text(body)
        return json.dumps({"LastModified": "2026-12-04T03:00:00+00:00"})

    monkeypatch.setattr(health, "aws", aws)
    assert health.sensor_report("us-east-1", "b", "do-nyc3-01") == {"ok": False, "error": error}


def test_no_sensors_is_not_an_error(health, monkeypatch):
    monkeypatch.setattr(health, "aws", lambda *a: json.dumps({"MetricAlarms": []}))
    assert health.collect({"AWS_REGION": "us-east-1", "RAW_BUCKET": "b", "SENSOR_IDS": ""}, 1.0)["sensors"] == {}


def test_units_run_on_the_host_and_write_only_their_own_directory():
    service = (MGMT / "systemd/deckhead-health.service").read_text()
    timer = (MGMT / "systemd/deckhead-health.timer").read_text()
    assert "ExecStart=/usr/bin/python3 /opt/deckhead/mgmt/scripts/health.py\n" in service
    for line in ("Type=oneshot", "NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/var/lib/deckhead/health"):
        assert line in service
    assert "OnCalendar=*:0/2\n" in timer and "WantedBy=timers.target" in timer
    text = (MGMT / "scripts/health.py").read_text()
    imports = set(re.findall(r"^\s*(?:import|from) ([a-z0-9_.]+)", text, re.M))
    assert imports <= {"__future__", "datetime", "json", "os", "subprocess", "sys", "tempfile", "time"}
    assert subprocess.run(["python3", "-m", "py_compile", str(MGMT / "scripts/health.py")], check=False).returncode == 0
