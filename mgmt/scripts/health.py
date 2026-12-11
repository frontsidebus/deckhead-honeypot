#!/usr/bin/env python3
"""Collect what the console's Health view shows and cannot fetch itself. deckhead-health.timer
runs this every two minutes on the mgmt node.

The console container has no AWS credentials (the IMDS guard keeps the instance role from
every container but Quickwit), so the host does the two reads and leaves one file for it:

  - the state of every Deckhead CloudWatch alarm, by name;
  - each sensor's latest fingerprint report, raw/health/<sensor id>/latest.json in the raw
    bucket (sensor/fingerprint.py writes it).

Output: /var/lib/deckhead/health/health.json, replaced atomically, mounted read-only into the
console. A read that fails is recorded as failed for that part only; the file is still written,
so the console can tell "the alarm is fine" from "nobody has looked".

A sensor's report is attacker-reachable text. It is size-capped here and must be a JSON object;
the console validates every field before showing any of it.

Standard library and the aws CLI only; runs as root on the host.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

ENV_FILE = "/etc/deckhead/mgmt.env"
OUT_FILE = "/var/lib/deckhead/health/health.json"
LOG_TYPES = ("cowrie", "decoy", "suricata")
MAX_REPORT_BYTES = 16 * 1024

# Every alarm Deckhead creates, by its fixed name (terraform/modules/logging/alarms.tf and
# terraform/modules/sensor-tripwire; a test compares). Asked for by name because the instance
# role may describe alarms named deckhead-* and no others.
TRIPWIRES = ("deckhead-sensor-credentials-call", "deckhead-sensor-credentials-origin")
ALARMS = (
    *TRIPWIRES,
    "deckhead-raw-bucket-size",
    *(f"deckhead-raw-{t}-{kind}" for t in LOG_TYPES for kind in ("silent", "queue-age", "dlq-depth")),
)


def log(message: str) -> None:
    print(f"deckhead-health: {message}", flush=True)


def read_env(path: str) -> dict[str, str]:
    out = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            key, sep, value = line.strip().partition("=")
            if sep and not key.startswith("#"):
                out[key] = value.strip("'\"")
    return out


def aws(*args: str) -> str:
    result = subprocess.run(["aws", *args, "--output", "json"], capture_output=True, text=True, timeout=60, check=False)
    if result.returncode != 0:
        # The CLI's last line names the error; it carries no secret.
        raise RuntimeError((result.stderr.strip().splitlines() or ["aws failed"])[-1][:200])
    return result.stdout


def _epoch(text: str) -> int | None:
    import datetime  # noqa: PLC0415

    try:
        return int(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except (ValueError, AttributeError):
        return None


def alarms(region: str) -> dict[str, object]:
    try:
        found = json.loads(aws("cloudwatch", "describe-alarms", "--region", region, "--alarm-names", *ALARMS))["MetricAlarms"]
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        log(f"alarms not read: {exc}")
        return {"ok": False, "error": "the alarm states could not be read", "items": []}
    by_name = {a.get("AlarmName"): a for a in found}
    items = []
    for name in ALARMS:
        a = by_name.get(name)
        items.append({
            "name": name,
            # "missing": the alarm does not exist (not deployed yet, or deleted).
            "state": a.get("StateValue", "missing") if a else "missing",
            "since": _epoch(a.get("StateUpdatedTimestamp", "")) if a else None,
            "description": (a.get("AlarmDescription") or "")[:400] if a else "",
            "tripwire": name in TRIPWIRES,
        })  # fmt: skip
    return {"ok": True, "error": None, "items": items}


def sensor_report(region: str, bucket: str, sensor: str) -> dict[str, object]:
    key = f"raw/health/{sensor}/latest.json"
    with tempfile.TemporaryDirectory(prefix="deckhead-health-") as tmp:
        path = os.path.join(tmp, "report.json")
        try:
            meta = json.loads(aws("s3api", "get-object", "--region", region, "--bucket", bucket, "--key", key,
                                  "--range", f"bytes=0-{MAX_REPORT_BYTES - 1}", path))  # fmt: skip
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            missing = "NoSuchKey" in str(exc) or "AccessDenied" in str(exc)  # no ListBucket: a missing key reads as denied
            return {"ok": False, "error": "no report yet" if missing else "the report could not be read"}
        try:
            with open(path, "rb") as handle:
                report = json.loads(handle.read(MAX_REPORT_BYTES))
        except (OSError, ValueError):
            return {"ok": False, "error": "the report is not JSON"}
    if not isinstance(report, dict):
        return {"ok": False, "error": "the report is not a JSON object"}
    return {"ok": True, "error": None, "received_at": _epoch(str(meta.get("LastModified", ""))), "report": report}


def collect(env: dict[str, str], now: float) -> dict[str, object]:
    region, bucket = env["AWS_REGION"], env["RAW_BUCKET"]
    sensors = [s for s in env.get("SENSOR_IDS", "").split(",") if s]
    return {
        "v": 1,
        "generated_at": int(now),
        "alarms": alarms(region),
        "sensors": {s: sensor_report(region, bucket, s) for s in sensors},
    }


def write(path: str, data: dict[str, object]) -> None:
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, sort_keys=True, separators=(",", ":"))
    os.chmod(tmp, 0o644)  # the console runs as another user and has nothing else to read here
    os.replace(tmp, path)


def main() -> int:
    try:
        env = read_env(os.environ.get("DECKHEAD_ENV", ENV_FILE))
        data = collect(env, time.time())
    except (OSError, KeyError) as exc:
        log(f"cannot read the site values: {type(exc).__name__}")
        return 1
    write(os.environ.get("DECKHEAD_HEALTH_FILE", OUT_FILE), data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
