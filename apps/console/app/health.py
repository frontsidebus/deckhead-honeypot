"""Health the console cannot measure from events: CloudWatch alarm states and what each sensor
says it looks like. Pure apart from reading one file.

The console has no AWS credentials. `deckhead-health` on the mgmt host (mgmt/scripts/health.py)
reads both and leaves one JSON file, mounted read-only. This module turns that file into what
the Overview shows.

A sensor's fingerprint report was written by the sensor, and a sensor is attacker-facing. Every
field of it is checked against a shape here and anything else is dropped, so the worst a forged
report can do is say something false in plain text. It is never trusted for more than that:
the credential tripwires are the alarms, which a sensor cannot touch.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping

from . import config

ALARM_STATES = ("OK", "ALARM", "INSUFFICIENT_DATA", "missing")
# What sensor/fingerprint.py reports, in the order shown. Hash items are compared with the
# sensor's own baseline; the last three are shown as they are.
HASH_ITEMS = ("firewall", "images", "bundle", "config", "units", "accounts", "access")
PLAIN_ITEMS = ("listening", "sshd_running", "kernel")
ITEMS = HASH_ITEMS + PLAIN_ITEMS
# Items every sensor of one deployment must agree on. The rest legitimately differ per sensor
# (its own address and bait are in its configuration, its decoy image is built on it).
FLEET_WIDE = ("bundle", "listening", "sshd_running")
# Differences that are the sensor's own doing and are noted, not counted as a change. A sensor
# installs security updates itself and reboots for a new kernel (sensor/bootstrap.sh), so the
# kernel differs from the baseline until the next rebuild.
ROUTINE = ("kernel",)

_NAME = re.compile(r"^deckhead-[a-z0-9-]{1,80}$")
_SENSOR = re.compile(r"^[a-z0-9-]{1,32}$")
_HASH = re.compile(r"^[0-9a-f]{64}$")
_WORD = re.compile(r"^[A-Za-z0-9 ._:+~-]{1,80}$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _text(value: Any, limit: int) -> str:
    """One bounded line with no control characters."""
    s = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return " ".join(s.split())[:limit]


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**40 else None


def _alarm(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping) or not isinstance(raw.get("name"), str) or not _NAME.fullmatch(raw["name"]):
        return None
    state = raw.get("state")
    return {
        "name": raw["name"], "state": state if state in ALARM_STATES else "INSUFFICIENT_DATA", "since": _int(raw.get("since")),
        "description": _text(raw.get("description") or "", 400), "tripwire": raw.get("tripwire") is True,
    }  # fmt: skip


def _item(name: str, value: Any) -> Any:
    """A reported item as something safe to show, or None when it has the wrong shape."""
    if name == "listening":
        ok = isinstance(value, list) and len(value) <= 64 and all(_int(p) is not None and 0 < p < 65536 for p in value)
        return sorted(set(value)) if ok else None
    if name == "sshd_running":
        return value if isinstance(value, bool) else None
    if not isinstance(value, str):
        return None
    if name in HASH_ITEMS:
        # a hash, or the reporter's own "error: OSError" / "absent" / "none"
        return value if _HASH.fullmatch(value) or _WORD.fullmatch(value) else None
    return value if _WORD.fullmatch(value) else None


def _sensor(sensor: str, raw: Any, now: float) -> dict[str, Any]:
    """One sensor's row. `status` is the first that applies: missing, invalid, stale, changed, ok.

    `noted` is what differs from the baseline without being a change: see `_routine`."""
    blank = {"status": "missing", "problem": None, "received_at": None, "age_s": None, "at": None, "boot_at": None,
             "baseline_at": None, "changed": [], "noted": [], "items": {}}  # fmt: skip
    if not isinstance(raw, Mapping) or raw.get("ok") is not True:
        return {**blank, "problem": _text((raw or {}).get("error") or "no report", 120) if isinstance(raw, Mapping) else "no report"}
    report = raw.get("report")
    received = _int(raw.get("received_at"))
    if not isinstance(report, Mapping) or report.get("sensor") != sensor or not isinstance(report.get("items"), Mapping):
        # A report under one sensor's prefix that names another was not written by this sensor's own reporter.
        return {**blank, "status": "invalid", "problem": "the report is not in the expected shape", "received_at": received}
    items = {name: v for name in ITEMS if (v := _item(name, report["items"].get(name))) is not None}
    wrong = sorted(set(ITEMS) - items.keys())
    changed = sorted({c for c in report.get("changed") or [] if isinstance(c, str) and c in ITEMS}) if isinstance(report.get("changed"), list) else []
    unknown_changes = isinstance(report.get("changed"), list) and any(not isinstance(c, str) or c not in ITEMS for c in report["changed"])
    times = {k: report.get(k) if isinstance(report.get(k), str) and _ISO.fullmatch(report[k]) else None for k in ("at", "boot_at", "baseline_at")}
    age = round(now - received) if received is not None else None
    row = {**blank, **times, "received_at": received, "age_s": age, "changed": changed, "items": items}
    if wrong or unknown_changes or times["at"] is None:
        return {**row, "status": "invalid", "problem": "the report is missing or misstates: " + ", ".join(wrong or ["changed"])}
    if age is None or age > config.HEALTH_REPORT_STALE_S:
        return {**row, "status": "stale", "problem": "no report for longer than expected"}
    changed = sorted(set(changed) | ({"sshd_running"} if items["sshd_running"] else set()))
    if _routine(changed, times):
        return {**row, "status": "ok", "changed": [], "noted": changed}
    if changed:
        return {**row, "status": "changed", "changed": changed}
    return {**row, "status": "ok"}


def _routine(changed: list[str], times: Mapping[str, str | None]) -> bool:
    """Whether everything that differs is an update the sensor made to itself.

    Only a kernel on its own, and only when the sensor has booted since the baseline was taken:
    the running kernel cannot differ any other way. Next to any other difference it stays in the
    list and the sensor is `changed`."""
    booted, baseline = times["boot_at"], times["baseline_at"]
    return bool(changed) and set(changed) <= set(ROUTINE) and booted is not None and baseline is not None and booted > baseline


def load(path: Path, sensor_ids: tuple[str, ...], now: float) -> dict[str, Any]:
    """The Health view's data. Never raises: a missing or broken file is `available: false` with the reason."""
    out: dict[str, Any] = {
        "available": False, "problem": None, "generated_at": None, "age_s": None, "stale": False,
        "alarms": {"ok": False, "problem": None, "items": []}, "sensors": {}, "disagree": [],
        "stale_after_s": config.HEALTH_FILE_STALE_S, "report_stale_after_s": config.HEALTH_REPORT_STALE_S,
    }  # fmt: skip
    try:
        with open(path, "rb") as handle:
            blob = handle.read(config.HEALTH_FILE_MAX_BYTES + 1)
    except OSError:
        return {**out, "problem": "no health data yet: the collector on the mgmt node has not written any"}
    try:
        if len(blob) > config.HEALTH_FILE_MAX_BYTES:
            raise ValueError("too large")
        data = json.loads(blob)
        generated = _int(data.get("generated_at")) if isinstance(data, Mapping) else None
        if generated is None:
            raise ValueError("no generated_at")
    except (ValueError, RecursionError):
        return {**out, "problem": "the health data on the mgmt node is unreadable"}

    age = round(now - generated)
    raw_alarms = data.get("alarms") if isinstance(data.get("alarms"), Mapping) else {}
    listed = raw_alarms.get("items") if isinstance(raw_alarms.get("items"), list) else []
    alarms = [a for a in map(_alarm, listed[:64]) if a]
    alarms_ok = raw_alarms.get("ok") is True
    raw_sensors = data.get("sensors") if isinstance(data.get("sensors"), Mapping) else {}
    names = list(dict.fromkeys([*sensor_ids, *(s for s in raw_sensors if isinstance(s, str) and _SENSOR.fullmatch(s))]))[: config.MAX_SENSORS]
    sensors = {s: _sensor(s, raw_sensors.get(s), now) for s in names}
    reporting = [r["items"] for r in sensors.values() if r["status"] in ("ok", "changed")]
    disagree = [name for name in FLEET_WIDE if len({json.dumps(i.get(name)) for i in reporting}) > 1]
    return {
        **out, "available": True, "generated_at": generated, "age_s": age, "stale": age > config.HEALTH_FILE_STALE_S,
        "alarms": {"ok": alarms_ok, "problem": None if alarms_ok else _text(raw_alarms.get("error") or "the alarm states could not be read", 120),
                   "items": alarms},
        "sensors": sensors, "disagree": disagree,
    }  # fmt: skip
