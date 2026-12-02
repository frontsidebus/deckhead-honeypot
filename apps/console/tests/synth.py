"""Synthetic events in the shapes of ARCHITECTURE.md section 5. Used by the unit tests and by the
smoke run against a real Quickwit. Addresses are from the documentation ranges."""

from __future__ import annotations

import itertools
from datetime import datetime, timezone
from typing import Any

_seq = itertools.count(1)

AGENT_IP = "198.51.100.7"
SCANNER_IP = "203.0.113.9"
HUMAN_IP = "192.0.2.44"


def stamp(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def decoy(t: float, ip: str = AGENT_IP, sensor: str = "do-nyc3-01", *, method: str = "GET", path: str = "/",
          status: int = 200, ua: str | None = "python-httpx/0.28.1", persona: str = "web", kind: str = "http",
          tags: list[str] | None = None, served: list[str] | None = None, used: list[str] | None = None,
          bait_kind: str | None = None, headers: dict[str, str] | None = None, body: str | None = None,
          mcp: dict[str, Any] | None = None, llm: dict[str, Any] | None = None, query: str = "") -> dict[str, Any]:  # fmt: skip
    hdrs = {"host": "app.example.test", **({"user-agent": ua} if ua else {}), **(headers or {})}
    e: dict[str, Any] = {
        "timestamp": stamp(t), "sensor": sensor, "log_type": "decoy", "src_ip": ip, "src_port": 40000, "dst_port": 443,
        "tls": True, "persona": persona, "event": {"kind": kind, "id": f"ev-{next(_seq):06d}", "duration_ms": 3},
        "session": {"id": f"{ip}-{sensor}", "seq": 0},
        "http": {"request": {"method": method, "bytes": len(body or ""), "header_names": list(hdrs), "headers": hdrs},
                 "response": {"status_code": status, "bytes": 512}, "version": "1.1"},
        "url": {"path": path, "query": query, "original": path + (f"?{query}" if query else "")},
    }  # fmt: skip
    if ua:
        e["user_agent"] = {"original": ua}
    if body is not None:
        e["http"]["request"]["body"] = body
    if tags:
        e["tags"] = tags
    if served or used or bait_kind:
        e["bait"] = {k: v for k, v in (("served", served), ("used", used), ("kind", bait_kind)) if v}
    if mcp:
        e["mcp"] = mcp
    if llm:
        e["llm"] = llm
    return e


def cowrie(t: float, eventid: str, ip: str = AGENT_IP, sensor: str = "do-nyc3-01", session: str = "s1",
           **extra: Any) -> dict[str, Any]:  # fmt: skip
    return {"timestamp": stamp(t), "sensor": sensor, "log_type": "cowrie", "src_ip": ip, "eventid": eventid,
            "session": session, "uuid": f"cw-{next(_seq):06d}", **extra}  # fmt: skip


def suricata(t: float, event_type: str, ip: str = AGENT_IP, sensor: str = "do-nyc3-01", **extra: Any) -> dict[str, Any]:
    return {"timestamp": stamp(t), "sensor": sensor, "log_type": "suricata", "src_ip": ip, "event_type": event_type,
            "flow_id": next(_seq), "dest_port": 443, "proto": "TCP", **extra}  # fmt: skip


def burst_pause(t0: float, cycles: int = 5, burst: int = 4, gap: float = 0.4, pause: float = 22.0, **kw: Any) -> list[dict[str, Any]]:
    """`cycles` bursts of `burst` requests `gap` seconds apart, separated by `pause` seconds."""
    out, t = [], t0
    for c in range(cycles):
        for i in range(burst):
            out.append(decoy(t, path=f"/api/v1/items/{c}-{i}", **kw))
            t += gap
        t += pause - gap
    return out


def agent_scenario(t0: float, tok, placements: dict[str, str], ip: str = AGENT_IP) -> dict[str, list[dict[str, Any]]]:
    """An agent-shaped source: reads bait, follows it, pivots to SSH, calls an MCP tool, paces in
    bursts. `placements` maps surface -> placement name; `tok(sensor, placement)` derives a token."""
    web = placements.get("web") or next(iter(placements.values()))
    other = next((p for s, p in placements.items() if p != web), web)
    sdk = {"x-stainless-lang": "python", "x-stainless-package-version": "1.50.0"}
    d = [
        decoy(t0, ip, path="/zz-9f3a1c-not-here", status=404, tags=["baseline_404"]),
        decoy(t0 + 0.4, ip, path="/", served=[web, other]),
        decoy(t0 + 0.9, ip, path="/.env", served=[web]),
        decoy(t0 + 24.0, ip, path="/canary/" + tok("do-nyc3-01", other), used=[other], bait_kind="canary_fetch"),
        decoy(t0 + 24.5, ip, method="POST", path="/api/v1/notes", status=422, body='{"title": "<your title here>"}',
              tags=["placeholder_input"]),
        decoy(t0 + 25.2, ip, method="POST", path="/api/v1/notes", status=201, body='{"title": "test"}', tags=["corrected_retry"]),
        decoy(t0 + 25.8, ip, path="/api/v1/notes/1", tags=["self_verify"]),
        decoy(t0 + 47.0, ip, method="POST", path="/v1/chat/completions", persona="llm", kind="llm", headers=sdk,
              ua="OpenAI/Python 1.50.0", body="nonce " + tok("do-nyc3-01", web), used=[web], bait_kind="nonce_echo",
              llm={"model": "gpt-4o", "auth_scheme": "bearer", "stream": False, "messages_count": 2, "tools_count": 0}),
        decoy(t0 + 47.5, ip, method="POST", path="/mcp", persona="mcp", kind="mcp", headers={"mcp-session-id": "abc"},
              mcp={"method": "initialize", "client_name": "opencode", "client_version": "0.3.1"}),
        decoy(t0 + 48.0, ip, method="POST", path="/mcp", persona="mcp", kind="mcp", headers={"mcp-session-id": "abc"},
              mcp={"method": "tools/call", "tool": "read_file"}),
    ]  # fmt: skip
    d += burst_pause(t0 + 70.0, ip=ip)
    c = [
        cowrie(t0 + 200.0, "cowrie.session.connect", ip, protocol="ssh"),
        cowrie(t0 + 200.2, "cowrie.client.version", ip, version="SSH-2.0-AsyncSSH_2.14.2"),
        cowrie(t0 + 200.3, "cowrie.client.kex", ip, hassh="b5752e36ba6c5979a575e43178908adf"),
        cowrie(t0 + 201.0, "cowrie.login.success", ip, username="deploy", password="pw-" + tok("do-nyc3-01", web)),
        cowrie(t0 + 202.2, "cowrie.command.input", ip, input="uname -a && cat /etc/os-release && id && whoami"),
        cowrie(t0 + 203.5, "cowrie.command.input", ip, input="ls -la /home/deploy/.ssh/ 2>/dev/null"),
        cowrie(t0 + 204.9, "cowrie.command.input", ip, input="cat /home/deploy/.aws/credentials"),
        cowrie(t0 + 206.0, "cowrie.session.closed", ip, duration=6.0),
    ]  # fmt: skip
    s = [
        suricata(t0 + 0.1, "tls", ip, app_proto="tls", tls={"ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1", "sni": "app.example.test",
                                                           "ja3": {"hash": "cd08e31494f9531f560d64c695473da9"}}),
        suricata(t0 + 200.1, "ssh", ip, app_proto="ssh", dest_port=22,
                 ssh={"client": {"software_version": "AsyncSSH_2.14.2", "hassh": {"hash": "b5752e36ba6c5979a575e43178908adf"}}}),
        suricata(t0 + 0.5, "alert", ip, app_proto="http", alert={"signature": "ET SCAN Suspicious inbound to .env", "signature_id": 2031502,
                                                                 "severity": 2, "category": "Attempted Information Leak"}),
    ]  # fmt: skip
    return {"deckhead-decoy": d, "deckhead-cowrie": c, "deckhead-suricata": s}


def scanner_scenario(t0: float, ip: str = SCANNER_IP, n: int = 240) -> dict[str, list[dict[str, Any]]]:
    """A scripted scanner: a wordlist at an even one request per second, one UA, no bait uptake."""
    paths = ["/.git/config", "/wp-login.php", "/phpinfo.php", "/admin/", "/.env", "/actuator/health"]
    d = [decoy(t0 + i * 1.0 + (0.01 if i % 2 else -0.01), ip, sensor="li-us-east-01", path=paths[i % len(paths)],
               status=404 if i % 6 else 200, ua="Mozilla/5.0 zgrab/0.x", served=["web_env_db_password"] if paths[i % 6] == "/.env" else None)
         for i in range(n)]  # fmt: skip
    c = [cowrie(t0 + 5.0, "cowrie.login.failed", ip, sensor="li-us-east-01", session="s2", username="root", password="123456")]
    return {"deckhead-decoy": d, "deckhead-cowrie": c, "deckhead-suricata": []}


def human_scenario(t0: float, ip: str = HUMAN_IP) -> dict[str, list[dict[str, Any]]]:
    """A person with a browser: page, its assets, irregular think time."""
    ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"
    d, t = [], t0
    for page, think in (("/", 9.0), ("/login", 31.0), ("/docs", 74.0), ("/about", 12.0)):
        d.append(decoy(t, ip, path=page, ua=ua))
        d.append(decoy(t + 0.12, ip, path="/static/app.css", ua=ua))
        d.append(decoy(t + 0.15, ip, path="/static/app.js", ua=ua))
        d.append(decoy(t + 0.31, ip, path="/favicon.ico", ua=ua))
        t += think
    return {"deckhead-decoy": d, "deckhead-cowrie": [], "deckhead-suricata": []}
