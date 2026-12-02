#!/usr/bin/env python3
"""Deckhead sensor watchdog. deckhead-watchdog.timer runs it every five minutes.

Nobody can log in to a sensor, so a stall has to be noticed and undone here.
Each run does three things and prints one line for each action it takes
(`journalctl -u deckhead-watchdog`):

  1. removes Suricata's hourly EVE files once they are two days old, and the
     oldest ones first while the directory is over its size limit. Vector has
     shipped them long before; the newest file is never touched;
  2. restarts every container of the stack that Docker reports as unhealthy.
     Docker itself only restarts a container whose process exits. The Suricata
     healthcheck in compose.yaml fails when no EVE file has been written to
     for 30 minutes;
  3. restarts Vector when a log has data that Vector has not read 15 minutes
     after it was written. Vector's checkpoint files record when it last
     advanced in each log.

Standard library only; runs as root on the host.
"""

from __future__ import annotations

import calendar
import glob
import json
import os
import subprocess
import sys
import time

PROJECT = "deckhead"
LOG_ROOT = "/var/log/deckhead"
VECTOR_DATA = "/var/lib/deckhead/vector"

# Vector source -> the files it reads, as in vector/vector.yaml (a test
# compares the two).
SOURCES = {
    "cowrie_file": "cowrie/cowrie.json",
    "decoy_file": "decoy/events.json",
    "suricata_file": "suricata/eve-*.json",
}

EVE_MAX_AGE_S = 2 * 86400
EVE_MAX_BYTES = 8 * 1024**3
VECTOR_MAX_LAG_S = 900


def log(message: str) -> None:
    print(f"deckhead-watchdog: {message}", flush=True)


def _stat(paths: list[str]) -> list[tuple[float, int, str]]:
    found = []
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        found.append((st.st_mtime, st.st_size, path))
    return sorted(found)


def prune(pattern: str, max_age_s: float, max_bytes: int, now: float) -> list[str]:
    """Remove files matching `pattern` that are too old, then the oldest while
    the rest add up to more than `max_bytes`. The newest file always stays."""
    files = _stat(glob.glob(pattern))
    total = sum(size for _, size, _ in files)
    removed = []
    for mtime, size, path in files[:-1]:
        if now - mtime <= max_age_s and total <= max_bytes:
            break
        try:
            os.remove(path)
        except OSError as exc:
            log(f"cannot remove {path}: {exc}")
            continue
        total -= size
        removed.append(path)
    return removed


def _utc_seconds(text: str) -> float:
    # "2026-11-22T12:00:00.123456789Z", from Vector and from Docker. Both
    # write UTC; whole seconds are enough here.
    return float(calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")))


def vector_lag(source: str, log_root: str, vector_data: str) -> float | None:
    """Seconds between the last write to a log and the last time Vector
    advanced in it. None when there is nothing to compare."""
    # An empty file has nothing for Vector to read: Suricata creates each
    # hour's file at start, before its first event.
    logs = [f for f in _stat(glob.glob(os.path.join(log_root, SOURCES[source]))) if f[1] > 0]
    if not logs:
        return None
    try:
        with open(os.path.join(vector_data, source, "checkpoints.json"), encoding="utf-8") as handle:
            read_at = [_utc_seconds(c["modified"]) for c in json.load(handle)["checkpoints"]]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not read_at:
        return None
    return logs[-1][0] - max(read_at)


def docker(*args: str) -> str:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=90, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)}: {result.stderr.strip() or result.returncode}")
    return result.stdout


def containers(*filters: str) -> list[str]:
    args = ["ps", "--format", "{{.Names}}", "--filter", f"label=com.docker.compose.project={PROJECT}"]
    for item in filters:
        args += ["--filter", item]
    return docker(*args).split()


def restart(name: str, why: str) -> None:
    log(f"restarting {name}: {why}")
    docker("restart", name)


def check_containers(now: float) -> None:
    restarted = set()
    for name in containers("health=unhealthy"):
        restart(name, "unhealthy")
        restarted.add(name)

    lags = {s: vector_lag(s, LOG_ROOT, VECTOR_DATA) for s in SOURCES}
    lagging = {s: lag for s, lag in lags.items() if lag is not None and lag > VECTOR_MAX_LAG_S}
    if not lagging:
        return
    why = ", ".join(f"{s} is {int(lag)}s behind" for s, lag in sorted(lagging.items()))
    for name in containers("label=com.docker.compose.service=vector"):
        if name in restarted:
            continue
        # A Vector that has only just started is still catching up.
        started = _utc_seconds(docker("inspect", "--format", "{{.State.StartedAt}}", name).strip())
        if now - started > VECTOR_MAX_LAG_S:
            restart(name, why)
        else:
            log(f"{name}: {why}; started {int(now - started)}s ago, leaving it")


def main() -> int:
    now = time.time()
    for path in prune(os.path.join(LOG_ROOT, SOURCES["suricata_file"]), EVE_MAX_AGE_S, EVE_MAX_BYTES, now):
        log(f"removed {path}")
    try:
        check_containers(now)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        # Docker not installed yet, or not answering: the next run tries again.
        log(f"skipped the container checks: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
