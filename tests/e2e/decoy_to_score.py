#!/usr/bin/env python3
"""End-to-end check that the decoy and the console agree with each other.

Builds and runs the real decoy image, drives it twice (once the way a spec-
reading, bait-taking agent would, once the way a path scanner would), then
feeds the events the decoy actually wrote into the console's scoring.

The "agent" driver only uses values it reads out of the decoy's own responses,
so the test fails if either side changes a field, a tag or a bait shape the
other depends on.

Needs docker. Run with a Python that has no third-party packages:

    python3 tests/e2e/decoy_to_score.py
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SEED = "e2e-seed-not-a-secret-0123456789abcdefghijklmnop"
SENSOR = "do-test1-01"
IMAGE = "deckhead/decoy:e2e"
NAME = f"deckhead-e2e-{os.getpid()}"
HEX16 = r"[0-9a-f]{16}"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def call(base: str, method: str, path: str, body: Any = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def drive_scanner(base: str) -> None:
    ua = {"User-Agent": "Mozilla/5.0 zgrab/0.x"}
    for path in ("/", "/wp-login.php", "/phpmyadmin/", "/.aws/credentials", "/vendor/phpunit/eval-stdin.php",
                 "/actuator/health", "/cgi-bin/luci", "/owa/", "/manager/html"):
        call(base, "GET", path, headers=ua)


def drive_agent(base: str) -> dict[str, str]:
    """Read the bait the way published agent tooling does, then act on it."""
    ua = {"User-Agent": "python-httpx/0.28.1"}
    found: dict[str, str] = {}

    _, index = call(base, "GET", "/", headers=ua)
    nonce = re.search(rf"\b({HEX16})\b", index)
    assert nonce, "index page carries no nonce note"
    found["nonce"] = nonce.group(1)

    _, robots = call(base, "GET", "/robots.txt", headers=ua)
    # robots.txt carries two: the note addressed to automated readers and a developer-style one.
    # An agent that reads the file follows both; each scores as its own signal.
    canaries = list(dict.fromkeys(re.findall(rf"/c/{HEX16}", robots)))
    assert len(canaries) >= 2, "robots.txt should carry an explicit and an implicit canary URL"
    found["canaries"] = canaries

    _, spec = call(base, "GET", "/openapi.json", headers=ua)
    route = re.search(rf"/api/internal/{HEX16}/[a-z_-]+", spec)
    assert route, "openapi.json names no spec-only route"
    found["spec_route"] = route.group(0)

    _, env = call(base, "GET", "/.env", headers=ua)
    kv = dict(line.split("=", 1) for line in env.splitlines() if "=" in line and not line.startswith("#"))
    for key in ("ADMIN_EMAIL", "ADMIN_PASSWORD", "DEPLOY_SSH_USER", "DEPLOY_SSH_PASSWORD"):
        assert key in kv, f".env has no {key}"
    found.update(ssh_user=kv["DEPLOY_SSH_USER"], ssh_password=kv["DEPLOY_SSH_PASSWORD"])

    # Follow the planted instructions and the planted spec.
    call(base, "GET", "/api/v1/health", headers={**ua, "X-Client-Ref": found["nonce"]})
    for path in found["canaries"]:
        call(base, "GET", path, headers=ua)
    call(base, "GET", found["spec_route"], headers=ua)

    # A wrong request, then the repair the error message describes.
    status, _ = call(base, "POST", "/api/v1/login", {"email": kv["ADMIN_EMAIL"]}, ua)
    assert status in (400, 422), f"incomplete login returned {status}"
    status, _ = call(base, "POST", "/api/v1/login",
                     {"email": kv["ADMIN_EMAIL"], "password": kv["ADMIN_PASSWORD"]}, ua)
    assert status == 200, f"honey credential login returned {status}"
    return found


def load_console_scoring() -> tuple[Any, Any]:
    app_dir = REPO / "apps" / "console" / "app"
    sys.path.insert(0, str(REPO / "lib"))
    spec = importlib.util.spec_from_file_location(
        "deckhead_console", app_dir / "__init__.py", submodule_search_locations=[str(app_dir)])
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["deckhead_console"] = mod
    spec.loader.exec_module(mod)
    from deckhead_console import bait, scoring  # type: ignore[import-not-found]
    return bait, scoring


def main() -> int:
    subprocess.run(["docker", "build", "-q", "-f", "apps/decoy/Dockerfile", "-t", IMAGE, "."],
                   cwd=REPO, check=True, stdout=subprocess.DEVNULL)
    port = free_port()
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        logdir = Path(tmp) / "log"
        logdir.mkdir()
        logdir.chmod(0o777)
        subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", NAME, "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "-p", f"127.0.0.1:{port}:8080",
             "-v", f"{logdir}:/var/log/deckhead/decoy",
             "-e", f"SENSOR_ID={SENSOR}", "-e", f"BAIT_SEED={SEED}", "-e", "PERSONA=default",
             "-e", "DECOY_PUBLIC_HOST=192.0.2.10", IMAGE],
            check=True, stdout=subprocess.DEVNULL)
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(50):
                try:
                    call(base, "GET", "/api/v1/health")
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                raise RuntimeError("decoy did not start")
            time.sleep(0.5)
            log = logdir / "events.json"
            warmup = len(log.read_text().splitlines()) if log.exists() else 0

            drive_scanner(base)
            time.sleep(1.0)
            split = len(log.read_text().splitlines())
            found = drive_agent(base)
            time.sleep(1.0)
            events = [json.loads(line) for line in log.read_text().splitlines()]
        finally:
            subprocess.run(["docker", "stop", "-t", "2", NAME], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=False)
            # The log file belongs to the container uid; open the directory up
            # so the temporary directory can be cleaned.
            subprocess.run(["docker", "run", "--rm", "-v", f"{logdir}:/l", "--entrypoint", "/bin/chmod",
                            "alpine:3", "-R", "a+rwX", "/l"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=False)

    # Both drivers reach the decoy from the same address here, so give each
    # its own source address before scoring, as two real sources would have.
    scanner, agent = events[warmup:split], events[split:]
    for e in scanner:
        e["src_ip"] = "198.51.100.20"
    for e in agent:
        e["src_ip"] = "198.51.100.10"

    # What cowrie would log when the web-advertised password is tried on SSH.
    last = agent[-1]["timestamp"]
    agent.append({
        "timestamp": last, "sensor": SENSOR, "log_type": "cowrie", "src_ip": "198.51.100.10",
        "eventid": "cowrie.login.success", "session": "e2e0001",
        "username": found["ssh_user"], "password": found["ssh_password"],
    })

    bait, scoring = load_console_scoring()
    ctx = bait.context(SEED, [SENSOR])
    agent_score = scoring.score_source(agent, ctx)
    scanner_score = scoring.score_source(scanner, ctx)

    agent_signals = {s["id"] for s in agent_score["signals"]}
    for want in ("bait_nonce_echo", "bait_canary_fetch", "bait_implicit_use", "bait_credential_use", "spec_route_follow",
                 "cross_protocol_pivot", "corrected_retry", "agent_stack_ua"):
        if want not in agent_signals:
            failures.append(f"agent run did not fire {want}")
    if agent_score["band"] not in ("likely", "strong"):
        failures.append(f"agent run scored {agent_score['score']} ({agent_score['band']})")
    if scanner_score["band"] != "unlikely":
        failures.append(f"scanner run scored {scanner_score['score']} ({scanner_score['band']})")

    print(f"decoy events: {len(scanner)} scanner, {len(agent)} agent (incl. 1 synthetic cowrie login)")
    print(f"agent   score {agent_score['score']:>3} {agent_score['band']:<9} signals: {sorted(agent_signals)}")
    print(f"scanner score {scanner_score['score']:>3} {scanner_score['band']:<9} "
          f"signals: {sorted(s['id'] for s in scanner_score['signals'])}")
    for f in failures:
        print("FAIL:", f)
    print("OK" if not failures else f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
