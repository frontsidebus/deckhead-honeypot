#!/usr/bin/env python3
"""End-to-end check that Suricata events keep reaching Vector across log rotations.

Runs the real `suricata` and `vector` services from sensor/compose.yaml (pinned
images, capabilities, limits, healthchecks) with the real sensor/suricata/deckhead.yaml,
rules and the sources and transforms of sensor/vector/vector.yaml. Three things differ
from a sensor, all in a compose override written here:

  * Suricata sniffs the interface of a traffic generator container, not the host's;
  * Suricata starts a new EVE file every minute instead of every hour, so the test sees
    rotations without waiting for them;
  * Vector writes to a local file instead of S3.

It then requires that every line Suricata wrote, in every file, arrived, and that none
is repeated beyond the handful a restart may ship twice, through at least two rotations, a Vector restart and a Vector pause; that both
containers report healthy; and that sensor/watchdog.py sees the pause as lag.

This is the regression test for the outage where Suricata data stopped on every sensor:
logrotate truncated eve.json in place and Vector, keyed on device and inode, kept its old
offset in the emptied file.

Needs docker with the compose plugin. Takes about four minutes. Run with a Python that
has no third-party packages:

    python3 tests/e2e/suricata_rotation.py [--keep]
"""

from __future__ import annotations

import collections
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SENSOR = REPO / "sensor"
PROJECT = f"deckhead-e2e-rotation-{os.getpid()}"
ROTATIONS = 2
ADDED_BY_VECTOR = ("timestamp", "sensor", "log_type", "src_ip")

SINKS = """
sinks:
  unparseable:
    type: blackhole
    inputs: [cowrie_normalise.dropped, decoy_normalise.dropped, suricata_normalise.dropped]
  local:
    type: file
    inputs: [cowrie_normalise, decoy_normalise, suricata_normalise]
    path: "/out/{{ log_type }}.ndjson"
    encoding:
      codec: json
      except_fields: [_ts]
"""


RESTART_REPEATS = 20  # lines one Vector restart may ship twice (read, then stopped before the checkpoint was written)


def run(*args: str, check: bool = True, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(args, capture_output=True, text=True, check=False, env=env)
    if check and result.returncode != 0:
        raise SystemExit(f"FAILED: {' '.join(args)}\n{result.stdout}{result.stderr}")
    return result.stdout


def image(compose_text: str, service: str) -> str:
    found = re.search(rf"^  {service}:\n(?:.*\n)*?    image: (\S+)$", compose_text, re.M)
    assert found, f"no image for {service} in compose.yaml"
    return found.group(1)


def render(tmp: Path, compose_text: str) -> Path:
    """Configuration under `tmp`, the way bootstrap.sh lays it out; returns the override file."""
    suricata_image, vector_image = image(compose_text, "suricata"), image(compose_text, "vector")

    etc = tmp / "etc/suricata"
    etc.mkdir(parents=True)
    container = run("docker", "create", suricata_image).strip()
    try:
        for name in ("suricata.yaml", "classification.config", "reference.config", "threshold.config"):
            run("docker", "cp", "-q", f"{container}:/etc/suricata.dist/{name}", str(etc / name))
    finally:
        run("docker", "rm", container)
    shutil.copytree(SENSOR / "suricata/rules", etc / "rules")
    overrides = (SENSOR / "suricata/deckhead.yaml").read_text()
    for hourly, minutely in (("filename: eve-%Y%m%d-%H.json", "filename: eve-%Y%m%d-%H%M.json"),
                             ("rotate-interval: hour", "rotate-interval: minute")):
        assert overrides.count(hourly) == 1, f"deckhead.yaml no longer has {hourly!r}"
        overrides = overrides.replace(hourly, minutely)
    (etc / "deckhead.yaml").write_text(overrides)
    for path in [etc, *etc.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)

    vector = (SENSOR / "vector/vector.yaml").read_text()
    head = vector[: vector.index("\nsinks:\n")]
    assert "/var/log/deckhead/suricata/eve-*.json" in head and "suricata_normalise:" in head
    (tmp / "vector.yaml").write_text(head + SINKS)

    # The containers write as uids 998 and 871.
    for rel in ("log/suricata", "log/cowrie", "log/decoy", "vector", "out"):
        (tmp / rel).mkdir(parents=True)
        (tmp / rel).chmod(0o777)

    (tmp / "compose.env").write_text(
        "SENSOR_ID=do-test1-01\nAWS_REGION=us-east-1\nRAW_BUCKET=unused\nSURICATA_IFACE=eth0\nSURICATA_HOME_NET=[192.0.2.1]\n")
    helper = {"image": vector_image, "user": "65534:65534", "read_only": True, "cap_drop": ["ALL"]}
    override = {"services": {
        "target": dict(helper, entrypoint=[
            "nc", "-lk", "-p", "8080", "-e", "/bin/sh", "-c", "printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok'"]),
        "gen": dict(helper, entrypoint=[
            "/bin/sh", "-c", "while :; do wget -q -T 2 -O /dev/null http://target:8080/?n=$$RANDOM; sleep 0.1; done"]),
        "suricata": {"network_mode": "service:gen", "volumes": [
            f"{etc}:/etc/suricata:ro", f"{tmp}/log/suricata:/var/log/suricata"]},
        "vector": {"network_mode": "none", "volumes": [
            f"{tmp}/vector.yaml:/etc/vector/vector.yaml:ro",
            f"{tmp}/log/cowrie:/var/log/deckhead/cowrie:ro",
            f"{tmp}/log/decoy:/var/log/deckhead/decoy:ro",
            f"{tmp}/log/suricata:/var/log/deckhead/suricata:ro",
            f"{tmp}/vector:/var/lib/vector",
            f"{tmp}/out:/out"]},
    }}
    path = tmp / "override.yaml"
    path.write_text(json.dumps(override, indent=1))     # JSON is YAML
    return path


def wait_for(what: str, condition, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(1)
    raise AssertionError(f"timed out after {timeout:.0f}s waiting for {what}")


def lines(path: Path) -> list[str]:
    try:
        return path.read_text(errors="replace").splitlines()
    except FileNotFoundError:
        return []


def key(line: str) -> str:
    event = json.loads(line)
    return json.dumps({k: v for k, v in event.items() if k not in ADDED_BY_VECTOR}, sort_keys=True)


def main() -> int:
    keep = "--keep" in sys.argv[1:]
    spec = importlib.util.spec_from_file_location("watchdog", SENSOR / "watchdog.py")
    watchdog = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(watchdog)

    compose_text = (SENSOR / "compose.yaml").read_text()
    tmp = Path(tempfile.mkdtemp(prefix="deckhead-e2e-rotation-"))
    tmp.chmod(0o755)
    override = render(tmp, compose_text)
    env = dict(os.environ, DECOY_ENV_FILE="/dev/null")

    def compose(*args: str, check: bool = True) -> str:
        return run("docker", "compose", "--project-name", PROJECT, "--env-file", str(tmp / "compose.env"),
                   "--file", str(SENSOR / "compose.yaml"), "--file", str(override), *args, check=check, env=env)

    def health(service: str) -> str:
        cid = compose("ps", "--quiet", service).strip()
        return run("docker", "inspect", "--format", "{{.State.Health.Status}}", cid).strip() if cid else "gone"

    eve_files = lambda: sorted((tmp / "log/suricata").glob("eve-*.json"))       # noqa: E731
    shipped = lambda: lines(tmp / "out/suricata.ndjson")                        # noqa: E731

    def behind(seconds: float) -> bool | None:
        lag = watchdog.vector_lag("suricata_file", str(tmp / "log"), str(tmp / "vector"))
        return None if lag is None else lag > seconds

    try:
        compose("up", "--detach", "--quiet-pull", "target", "gen", "suricata", "vector")
        wait_for("the first events to reach the Vector sink", lambda: len(shipped()) > 20, 180)
        print(f"ok: events flow ({len(shipped())} shipped, file {eve_files()[0].name})")

        # A restart resumes from the checkpoint: nothing skipped, next to nothing twice (checked at the end).
        compose("restart", "vector")
        before = len(shipped())
        wait_for("events after a Vector restart", lambda: len(shipped()) > before + 20, 60)
        print("ok: Vector resumed after a restart")

        # A Vector that stops reading shows up as lag in the watchdog, and catches up afterwards.
        wait_for("Vector to be reading the newest file", lambda: behind(10) is False, 30)
        compose("pause", "vector")
        wait_for("the watchdog to see a paused Vector as lag", lambda: behind(15), 60)
        compose("unpause", "vector")
        wait_for("Vector to catch up", lambda: behind(10) is False, 60)
        print("ok: watchdog.vector_lag saw the pause and the recovery")

        wait_for(f"{ROTATIONS} rotations", lambda: len(eve_files()) >= ROTATIONS + 1, 60 * (ROTATIONS + 1) + 30)
        for service in ("suricata", "vector"):
            wait_for(f"{service} to report healthy", lambda service=service: health(service) == "healthy", 150)
        print(f"ok: {len(eve_files()) - 1} rotations; suricata and vector healthy")

        compose("stop", "gen", "suricata")     # Suricata flushes its open flows on the way out
        written = [line for path in eve_files() for line in lines(path)]
        wait_for("Vector to drain the last file", lambda: len(shipped()) >= len(written), 60)
        time.sleep(3)

        want = collections.Counter(key(line) for line in written)
        got = collections.Counter(key(line) for line in shipped())
        missing, extra = sum((want - got).values()), sum((got - want).values())
        print(f"{len(eve_files())} files, {len(written)} lines written, {sum(got.values())} shipped, "
              f"{missing} missing, {extra} duplicated or unknown")
        assert len(written) > 200, "too few events for the comparison to mean anything"
        unknown = sum(n for k, n in (got - want).items() if k not in want)
        assert missing == 0, "events were lost"
        assert unknown == 0, "the sink holds lines Suricata never wrote"
        # Delivery is at least once: a restart can ship again the few lines read since the last
        # checkpoint write. Re-reading a file after a rotation, the fault this guards against,
        # repeats hundreds.
        assert extra <= RESTART_REPEATS, f"{extra} repeated lines is more than one restart explains"
        print(f"ok: every event arrived, {extra} repeated by the restart")
        return 0
    except AssertionError as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        for service in ("suricata", "vector"):
            print(f"--- {service}\n{compose('logs', '--tail', '30', service, check=False)}", file=sys.stderr)
        return 1
    finally:
        if keep:
            print(f"kept: project {PROJECT}, files in {tmp}")
        else:
            compose("down", "--volumes", "--remove-orphans", "--timeout", "5", check=False)
            # Files in there belong to the containers' users.
            run("docker", "run", "--rm", "--user", "0:0", "--entrypoint", "rm", "-v", f"{tmp}:/t",
                image(compose_text, "vector"), "-rf", "/t/log", "/t/vector", "/t/out", check=False)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
