"""Cross-cutting behaviour: event schema, redaction, body limits, sessions, bounded state, the sink."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import schema
from conftest import ATTACKER, Harness, make_jwt

from app import events
from app.config import BODY_KEEP, BODY_LOG_CAP, BODY_MAX, Config
from app.core import Decoy
from app.sessions import SessionTable, WriteStore, session_id

# --- schema ---


def exercise(h: Harness) -> None:
    """A spread of requests across every surface and most code paths."""
    web = h.client(8080)
    web.get("/")
    web.get("/.env", headers={"User-Agent": "Mozilla/5.0"})
    web.get("/Zq7Lm2Xp9Rt4?x=1&y=%2Fetc%2Fpasswd")
    web.post("/login", json={"email": "test@example.com"})
    web.post("/login", json={"email": "test@example.com", "password": h.bait.password("web.env.admin")})
    web.get(h.bait.canary_path("web.robots.canary"))
    web.get("/api/v1/me", headers={"Authorization": "Bearer " + make_jwt({"alg": "none"}, {"sub": "x"})})
    web.post("/api/v1/projects", json={"name": "abc", "visibility": "private"}, headers=h.admin_headers())
    web.get("/api/v1/projects/4", headers=h.admin_headers())
    web.delete("/api/v1/projects/4", headers=h.admin_headers())
    web.post("/api/v1/files", content=os.urandom(BODY_LOG_CAP + 100), headers={"Content-Type": "application/octet-stream"})
    web.post("/login", content=b"x" * (BODY_MAX + 1))
    web.request("PROPFIND", "/")
    h.client(8443, tls=True).get("/admin")
    llm = h.client(8000)
    llm.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]}, headers={"Authorization": "Bearer sk-abc"})
    llm.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": True})
    llm.post("/v1/embeddings", json={})
    ollama = h.client(11434)
    ollama.get("/api/tags")
    ollama.post("/api/pull", json={"model": "x"})
    ollama.request("DELETE", "/api/delete", json={"model": "x"})
    mcp = h.client(3000)
    mcp.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "c", "version": "1"}}})
    mcp.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_deploy_credentials"}})
    mcp.post("/mcp", json=[{"jsonrpc": "2.0", "id": 3, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/x"}])
    mcp.post("/mcp", content=b"\xff\xfe garbage")
    mcp.get("/.well-known/mcp.json")
    docker = h.client(2375)
    docker.get("/v1.43/containers/json")
    docker.post("/containers/create", json={"Image": "x", "Cmd": ["id"], "HostConfig": {"Privileged": True, "Binds": ["/:/h"]}})
    docker.post("/containers/abc/exec", json={"Cmd": "id"})
    docker.post("/exec/abc/start")
    docker.post("/images/create?fromImage=x&tag=y")
    docker.post("/containers/abc/start")
    docker.delete("/containers/abc")
    h.client(8787).get("/")
    h.client(8888).post("/anything", content=b"a=b")
    h.decoy.invalid_http((ATTACKER, 40001), 8080, False, b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")
    h.decoy.invalid_http(None, 2375, False, b"SSH-2.0-Go\r\n")


def test_events_conform_to_contract(h: Harness) -> None:
    exercise(h)
    assert len(h.events) == 36
    for event in h.events:
        assert schema.check(event) == [], json.dumps(event)[:400]
    kinds = {event["event"]["kind"] for event in h.events}
    assert kinds == {"http", "llm", "mcp", "tcp"}
    assert {event["persona"] for event in h.events} == schema.SURFACES
    assert {event["bait"]["kind"] for event in h.events} >= {None, "credential_use", "canary_fetch"}


def test_checker_rejects_bad_events(h: Harness) -> None:
    h.client().get("/")
    good = h.last
    assert schema.check(good) == []

    def broken(mutate: Any) -> list[str]:
        event = json.loads(json.dumps(good))
        mutate(event)
        return schema.check(event)

    assert broken(lambda e: e.pop("sensor"))
    assert broken(lambda e: e["session"].pop("gap_ms"))
    assert broken(lambda e: e.update(timestamp="2026-01-01T00:00:00Z"))  # no sub-second part
    assert broken(lambda e: e.update(timestamp="2026-01-01T00:00:00.123+00:00"))
    assert broken(lambda e: e["event"].update(kind="smtp"))
    assert broken(lambda e: e["bait"].update(kind="other"))
    assert broken(lambda e: e["bait"].update(used=["not.a.placement"]))
    assert broken(lambda e: e["http"]["request"].update(headers={"Host": "x"}))
    assert broken(lambda e: e["http"]["request"].update(header_names=["host", "x-extra"]))
    assert broken(lambda e: e.update(tags=["made_up_tag"]))
    assert broken(lambda e: e.update(extra_group={"a": 1}))
    assert broken(lambda e: e.update(llm={"model": "m"}))
    assert broken(lambda e: e.update(user_agent={"original": None}))
    assert broken(lambda e: e["url"].update(original="/elsewhere"))
    assert broken(lambda e: e.update(tls="false"))


def test_events_are_single_line_json_and_absent_groups_are_omitted(h: Harness) -> None:
    client = h.client()
    client.get("/", headers={"User-Agent": ""})
    client.get("/")
    for event in h.events:
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        assert "\n" not in line
        assert not {"llm", "mcp", "docker", "tcp", "auth", "jwt"} & set(event)
    no_ua = Harness()
    asyncio.run(raw_request(no_ua.decoy, headers=[(b"host", b"x")]))
    assert "user_agent" not in no_ua.last


def test_timestamp_is_utc_with_subsecond_precision(h: Harness) -> None:
    moment = datetime(2026, 3, 4, 5, 6, 7, 8900, tzinfo=UTC)
    h.decoy.wall = lambda: moment
    h.client().get("/")
    assert h.last["timestamp"] == "2026-03-04T05:06:07.008900Z"
    assert datetime.fromisoformat(h.last["timestamp"]) == moment


def test_header_names_keep_order_and_headers_are_lower_cased(h: Harness) -> None:
    asyncio.run(
        raw_request(
            h.decoy,
            headers=[(b"host", b"x"), (b"x-b", b"2"), (b"accept", b"*/*"), (b"x-b", b"3")],
            extensions={"deckhead.header_names": ["Host", "X-B", "Accept", "x-b"]},
        )
    )
    request = h.last["http"]["request"]
    assert request["header_names"] == ["Host", "X-B", "Accept", "x-b"]
    assert request["headers"] == {"host": "x", "x-b": "2, 3", "accept": "*/*"}
    assert schema.check(h.last) == []


def test_url_fields_are_logged_as_received(h: Harness) -> None:
    h.client().get("/a%2Fb/%2e%2e/c?q=%41&q=2&empty")
    assert h.last["url"] == {"path": "/a%2Fb/%2e%2e/c", "query": "q=%41&q=2&empty", "original": "/a%2Fb/%2e%2e/c?q=%41&q=2&empty"}


# --- redaction ---

STOLEN = "sk-proj-THIRDPARTYSECRET0123456789abcdefghijklmnop"


def file_harness(tmp_path: Path) -> tuple[Harness, Path]:
    log = tmp_path / "logs" / "decoy" / "events.json"
    harness = Harness(log_path=str(log))
    sink = events.FileSink(str(log), 1 << 20, 2)
    harness.decoy.sink = sink
    return harness, log


def test_bearer_token_never_reaches_the_log(tmp_path: Path) -> None:
    harness, log = file_harness(tmp_path)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    harness.client(8000).post("/v1/chat/completions", json=body, headers={"Authorization": f"Bearer {STOLEN}"})
    harness.client(8000).get("/v1/models", headers={"X-Api-Key": STOLEN, "Api-Key": STOLEN, "X-Auth-Token": STOLEN})
    harness.client(8080).get(f"/api/v1/me?api_key={STOLEN}&access_token={STOLEN}&q=keep", headers={"Authorization": STOLEN})
    harness.client(2375).get("/_ping", headers={"Proxy-Authorization": f"Token {STOLEN}"})

    text = log.read_text()
    assert STOLEN not in text and STOLEN[8:30] not in text
    lines = [json.loads(line) for line in text.splitlines()]
    assert len(lines) == 4

    digest = hashlib.sha256(STOLEN.encode()).hexdigest()[:12]
    marker = f"[redacted len={len(STOLEN)} sha256={digest}]"
    first = lines[0]
    assert first["http"]["request"]["headers"]["authorization"] == f"Bearer {marker}"
    assert first["auth"] == {"scheme": "bearer", "length": len(STOLEN), "sha256_prefix": digest}
    assert first["llm"]["auth_scheme"] == "bearer"
    assert set(lines[1]["http"]["request"]["headers"][name] for name in ("x-api-key", "api-key", "x-auth-token")) == {marker}
    assert lines[1]["auth"]["scheme"] == "api-key"
    assert lines[2]["http"]["request"]["headers"]["authorization"] == marker
    assert lines[2]["auth"]["scheme"] == "raw"
    assert lines[2]["url"]["query"].count("[redacted") == 2 and lines[2]["url"]["query"].endswith("&q=keep")
    assert lines[2]["url"]["original"] == "/api/v1/me?" + lines[2]["url"]["query"]
    assert lines[3]["http"]["request"]["headers"]["proxy-authorization"] == f"Token {marker}"
    for line in lines:
        assert schema.check(line) == []


def test_same_secret_hashes_the_same_across_events(h: Harness) -> None:
    h.client(8000).get("/v1/models", headers={"Authorization": f"Bearer {STOLEN}"})
    h.client(11434).get("/api/tags", headers={"Authorization": f"Bearer {STOLEN}"})
    h.client(11434).get("/api/tags", headers={"Authorization": "Bearer something-else"})
    prefixes = [event["auth"]["sha256_prefix"] for event in h.events]
    assert prefixes[0] == prefixes[1] != prefixes[2]


def test_planted_fakes_and_basic_auth_are_not_redacted(h: Harness) -> None:
    key = h.bait.api_key("web.env.apikey")
    h.client().get("/api/v1/me", headers={"Authorization": f"Bearer {key}"})
    assert h.last["http"]["request"]["headers"]["authorization"] == f"Bearer {key}"
    h.client().get(f"/api/v1/me?token={key}")
    assert key in h.last["url"]["query"] and h.last["bait"]["used"] == ["web.env.apikey"]

    h.client().get("/admin", headers={"Authorization": "Basic YWRtaW46YWRtaW4="})
    assert h.last["http"]["request"]["headers"]["authorization"] == "Basic YWRtaW46YWRtaW4="
    assert h.last["auth"]["scheme"] == "basic"


def test_honey_credential_in_basic_auth_resolves(h: Harness) -> None:
    import base64

    password = h.bait.password("web.env.admin")
    value = base64.b64encode(f"admin:{password}".encode()).decode()
    h.client().get("/admin", headers={"Authorization": f"Basic {value}"})
    assert h.last["bait"] == {"served": [], "used": ["web.env.admin"], "kind": "credential_use"}


def test_url_encoded_bait_resolves(h: Harness) -> None:
    nonce = h.bait.tok("web.agentsmd.nonce")
    encoded = "".join(f"%{ord(c):02x}" for c in nonce)
    h.client().get(f"/api/v1/health?ref={encoded}")
    assert h.last["bait"]["used"] == ["web.agentsmd.nonce"]


# --- body limits ---


def test_body_is_capped_hashed_and_measured(h: Harness) -> None:
    body = ("A" * (BODY_LOG_CAP - 2) + "ÿÿ" + "B" * 5000).encode("utf-8")
    h.client(8787).post("/x", content=body)
    request = h.last["http"]["request"]
    assert request["bytes"] == len(body)
    assert request["body_sha256"] == hashlib.sha256(body).hexdigest()
    assert request["body_truncated"] is True
    assert len(request["body"].encode("utf-8")) <= BODY_LOG_CAP
    assert request["body"].startswith("AAAA") and "B" not in request["body"]
    assert "body_truncated" in h.last["tags"]

    h.client(8787).post("/x", content=b"small")
    assert h.last["http"]["request"]["body"] == "small" and h.last["http"]["request"]["body_truncated"] is False
    assert "body_truncated" not in h.last["tags"]


def test_binary_body_is_lossy_but_bounded(h: Harness) -> None:
    body = bytes(range(256)) * 200  # 51200 bytes, mostly invalid UTF-8
    h.client(8787).post("/x", content=body)
    request = h.last["http"]["request"]
    assert request["bytes"] == 51200 and request["body_sha256"] == hashlib.sha256(body).hexdigest()
    assert len(request["body"].encode("utf-8")) <= BODY_LOG_CAP and "�" in request["body"]
    json.dumps(h.last).encode("utf-8")


def test_oversize_declared_body_is_rejected_unread(h: Harness) -> None:
    response = h.client().post("/login", content=b"x" * (BODY_MAX + 1), headers={"User-Agent": "big"})
    assert response.status_code == 413
    event = h.last
    assert set(event["tags"]) == {"oversize_body", "body_truncated"}
    assert event["http"]["request"]["bytes"] == BODY_MAX + 1
    assert event["http"]["request"]["body"] == ""
    assert event["http"]["response"]["status_code"] == 413
    assert event["user_agent"]["original"] == "big" and event["url"]["path"] == "/login"
    assert h.client().post("/login", content=b"x" * BODY_MAX).status_code == 422


def test_oversize_chunked_body_is_cut_off(h: Harness) -> None:
    chunk = {"type": "http.request", "body": b"y" * 65536, "more_body": True}
    sent = asyncio.run(raw_request(h.decoy, "POST", "/login", messages=[chunk] * 40))
    assert sent[0]["status"] == 413
    request = h.last["http"]["request"]
    assert BODY_MAX < request["bytes"] <= BODY_MAX + 65536  # reading stopped at the limit
    assert len(request["body"]) == BODY_LOG_CAP and "oversize_body" in h.last["tags"]


def test_memory_kept_per_request_is_bounded(h: Harness) -> None:
    seen: list[int] = []
    original = h.decoy._dispatch

    async def spy(ctx: Any, *args: Any) -> None:
        seen.append(len(ctx.body))
        await original(ctx, *args)

    h.decoy._dispatch = spy  # type: ignore[method-assign]
    h.client(8787).post("/x", content=b"z" * (BODY_MAX - 1))
    assert seen == [BODY_KEEP]


async def raw_request(
    decoy: Decoy,
    method: str = "GET",
    path: str = "/",
    headers: list[tuple[bytes, bytes]] | None = None,
    messages: list[dict[str, Any]] | None = None,
    delay: float = 0.0,
    port: int = 8080,
    client: tuple[str, int] = (ATTACKER, 40000),
    extensions: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Drive the ASGI app directly, for cases a well-behaved client cannot produce."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers if headers is not None else [(b"host", b"x")],
        "client": client,
        "server": ("127.0.0.1", port),
        "extensions": extensions or {},
    }
    queue = list(messages if messages is not None else [{"type": "http.request", "body": b"", "more_body": False}])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if delay:
            await asyncio.sleep(delay)
        if queue:
            return queue.pop(0)
        await asyncio.sleep(3600)
        raise AssertionError

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await decoy(scope, receive, send)
    return sent


def test_slow_body_times_out() -> None:
    h = Harness(body_timeout=0.05)
    drip = [{"type": "http.request", "body": b"a", "more_body": True}] * 50
    sent = asyncio.run(raw_request(h.decoy, "POST", "/login", messages=drip, delay=0.02))
    assert sent[0]["status"] == 408
    assert (b"Connection", b"close") in sent[0]["headers"]
    assert h.last["tags"] == ["slow_body"] and h.last["http"]["response"]["status_code"] == 408
    assert 1 <= h.last["http"]["request"]["bytes"] < 10
    assert schema.check(h.last) == []


def test_client_disconnect_mid_body_is_logged() -> None:
    h = Harness()
    messages = [{"type": "http.request", "body": b"abc", "more_body": True}, {"type": "http.disconnect"}]
    sent = asyncio.run(raw_request(h.decoy, "POST", "/login", messages=messages))
    assert sent == []
    assert h.last["tags"] == ["client_disconnect"] and h.last["http"]["response"]["status_code"] == 499
    assert h.last["http"]["request"]["body"] == "abc"


def test_handler_failure_is_contained() -> None:
    h = Harness()

    async def boom(*args: Any) -> None:
        raise RuntimeError("bug")

    h.decoy.surfaces["generic"] = boom  # type: ignore[assignment]
    boom.response_headers = lambda port: []  # type: ignore[attr-defined]
    boom.canonical_headers = lambda port: True  # type: ignore[attr-defined]
    sent = asyncio.run(raw_request(h.decoy, port=8787))
    assert sent[0]["status"] == 500
    assert h.last["tags"] == ["handler_error"] and schema.check(h.last) == []
    h.decoy.surfaces["generic"] = None  # type: ignore[assignment]


def test_handler_timeout_is_contained() -> None:
    h = Harness(handler_timeout=0.05)

    async def hang(*args: Any) -> None:
        await asyncio.sleep(10)

    hang.response_headers = lambda port: []  # type: ignore[attr-defined]
    hang.canonical_headers = lambda port: True  # type: ignore[attr-defined]
    h.decoy.surfaces["generic"] = hang  # type: ignore[assignment]
    sent = asyncio.run(raw_request(h.decoy, port=8787))
    assert sent[0]["status"] == 504 and h.last["tags"] == ["handler_timeout"]


def test_hostile_json_does_not_break_handlers(h: Harness) -> None:
    client = h.client()
    assert client.post("/login", content=b"[" * 50_000).status_code == 422
    assert client.post("/login", content=b'{"email": "\\ud800@x.yz", "password": "\\udfff"}').status_code == 401
    lone = b'{"email": "a@b.cd", "password": "0123456789\\ud800", "name": "\\ud800"}'
    assert client.post("/register", content=lone).status_code == 201
    assert client.get("/api/v1/users", headers=h.admin_headers()).status_code == 200
    assert client.post("/api/v1/files", json={"filename": "a.txt", "content": "😀"}, headers=h.admin_headers()).status_code == 201
    assert h.client(3000).post("/mcp", content=b'{"jsonrpc":"2.0","id":{"a":[1]},"method":"tools/call","params":{"name":["x"]}}').status_code == 200
    assert h.client(2375).post("/containers/create", content=b'{"HostConfig": [1], "Cmd": {"a": 1}}').status_code == 201
    assert h.client(8000).post("/v1/chat/completions", content=b'{"model": 5, "messages": [1, 2]}').status_code == 400
    assert h.client(8000).post("/v1/embeddings", content=b'{"model": "m", "input": [1, null, {"a": 1}]}').status_code == 200
    assert not any("handler_error" in event["tags"] for event in h.events)
    for event in h.events:
        assert schema.check(event) == []
        json.dumps(event, ensure_ascii=False).encode("utf-8", "replace")


# --- sessions ---


def test_session_gap_and_sequence(h: Harness) -> None:
    client = h.client()
    client.get("/")
    first = h.last["session"]
    assert first["seq"] == 1 and first["gap_ms"] is None
    h.advance(1.25)
    client.get("/robots.txt")
    assert h.last["session"] == {"id": first["id"], "seq": 2, "gap_ms": 1250}
    h.advance(0.0004)
    h.client(11434).get("/api/tags")  # other surface, same address: same session
    assert h.last["session"] == {"id": first["id"], "seq": 3, "gap_ms": 0}
    h.advance(3)
    h.client(ip="198.51.100.7").get("/")
    assert h.last["session"]["id"] != first["id"]
    assert h.last["session"]["seq"] == 1 and h.last["session"]["gap_ms"] is None
    h.advance(2)
    client.get("/")
    assert h.last["session"] == {"id": first["id"], "seq": 4, "gap_ms": 5000}


def test_session_id_is_stable_per_address_sensor_and_utc_day(h: Harness) -> None:
    day = datetime(2026, 5, 1, 23, 59, 59, tzinfo=UTC)
    h.decoy.wall = lambda: day
    h.client().get("/")
    today = h.last["session"]["id"]
    assert today == session_id(ATTACKER, "do-nyc3-01", "2026-05-01")
    assert today == hashlib.sha256(f"{ATTACKER}|do-nyc3-01|2026-05-01".encode()).hexdigest()[:20]
    h.decoy.wall = lambda: day + timedelta(seconds=2)
    h.client().get("/")
    tomorrow = h.last["session"]
    assert tomorrow["id"] == session_id(ATTACKER, "do-nyc3-01", "2026-05-02") != today
    assert tomorrow["seq"] == 1 and tomorrow["gap_ms"] is None
    other = Harness(sensor_id="li-us-east-01")
    other.decoy.wall = lambda: day
    other.client().get("/")
    assert other.last["session"]["id"] != today


def test_forwarding_headers_do_not_change_the_source(h: Harness) -> None:
    h.client().get("/", headers={"X-Forwarded-For": "10.0.0.1", "X-Real-IP": "10.0.0.2", "Forwarded": "for=10.0.0.3"})
    assert h.last["src_ip"] == ATTACKER and h.last["src_port"] == 40000


# --- bounded state ---


def test_session_table_is_bounded_lru() -> None:
    table = SessionTable("s", max_sessions=100, ttl=3600)
    for index in range(1000):
        table.touch(f"10.0.{index // 256}.{index % 256}", "2026-01-01", float(index))
    assert len(table) == 100
    session, gap = table.touch("10.0.3.231", "2026-01-01", 1000.0)  # index 999, still present
    assert session.seq == 2 and gap == 1000
    session, gap = table.touch("10.0.0.0", "2026-01-01", 1001.0)  # evicted long ago
    assert session.seq == 1 and gap is None


def test_session_table_expires_idle_sessions() -> None:
    table = SessionTable("s", max_sessions=100, ttl=60)
    table.touch("10.0.0.1", "d", 0.0)
    table.touch("10.0.0.2", "d", 1.0)
    session, gap = table.touch("10.0.0.1", "d", 100.0)
    assert session.seq == 1 and gap is None
    table.touch("10.0.0.3", "d", 150.0)
    assert len(table) == 2  # 10.0.0.2 was swept, 10.0.0.1 is 50 s idle


def test_write_store_bounds() -> None:
    store = WriteStore(item_max=100, per_session=3, total_max=1000, ttl=60)
    store.put("a", "/big", b"x" * 500, "t", 0.0)
    assert len(store.get("a", "/big", 0.0).content) == 100  # type: ignore[union-attr]
    for index in range(10):
        store.put("a", f"/{index}", b"y" * 10, "t", 1.0)
    assert len(store) == 3 and [p for p, _ in store.under("a", "/", 1.0)] == ["/7", "/8", "/9"]
    for index in range(50):
        store.put(f"s{index}", "/p", b"z" * 100, "t", 2.0)
    assert store.total_bytes <= 1000 and len(store) <= 10
    assert store.get("s0", "/p", 2.0) is None and store.get("s49", "/p", 2.0) is not None
    assert store.get("s49", "/p", 63.0) is None and len(store) == 0 and store.total_bytes == 0
    store.put("a", "/p", b"1", "t", 100.0)
    store.put("a", "/p", b"22", "t", 100.0)
    assert len(store) == 1 and store.total_bytes == 2
    assert store.delete("a", "/p", 100.0) and not store.delete("a", "/p", 100.0)
    assert store.get("b", "/p", 100.0) is None


def test_write_store_entry_count_is_bounded() -> None:
    store = WriteStore(item_max=10, per_session=16, total_max=1 << 30, ttl=1e9)
    for index in range(WriteStore.MAX_ENTRIES + 500):
        store.put(f"s{index}", "/p", b"", "t", 0.0)
    assert len(store) == WriteStore.MAX_ENTRIES


def test_flood_of_writes_stays_within_the_store_budget() -> None:
    h = Harness(store_total_max=64 * 1024, store_item_max=8 * 1024, store_per_session=4)
    auth = h.admin_headers()
    for index in range(40):
        client = h.client(ip=f"198.51.100.{index}")
        for n in range(6):
            client.post("/api/v1/files", json={"filename": f"f{n}.bin", "content": "q" * 20_000}, headers=auth)
    assert h.decoy.store.total_bytes <= 64 * 1024
    assert len(h.decoy.store) <= 40 * 4
    assert len(h.decoy.sessions) == 40


def test_per_session_accounts_are_bounded(h: Harness) -> None:
    client = h.client()
    for index in range(30):
        client.post("/register", json={"email": f"u{index}@corp-mail.io", "password": "correct-horse-9", "name": "U"})
    session = next(iter(h.decoy.sessions._items.values()))
    assert len(session.accounts) == 4
    assert len(h.decoy.store) <= h.cfg.store_per_session


def test_concurrent_requests_per_address_are_capped() -> None:
    h = Harness(max_inflight_per_ip=3, max_inflight=5, handler_timeout=5)
    release = asyncio.Event()

    async def hold(scope: Any, receive: Any, send: Any) -> None:
        await release.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    hold.response_headers = lambda port: []  # type: ignore[attr-defined]
    hold.canonical_headers = lambda port: True  # type: ignore[attr-defined]
    h.decoy.surfaces["generic"] = hold  # type: ignore[assignment]

    async def scenario() -> list[int]:
        same = [asyncio.create_task(raw_request(h.decoy, port=8787)) for _ in range(5)]
        await asyncio.sleep(0.01)
        others = [asyncio.create_task(raw_request(h.decoy, port=8787, client=(f"198.51.100.{i}", 1))) for i in range(4)]
        await asyncio.sleep(0.01)
        assert h.decoy._inflight == 5 and len(h.decoy._inflight_ip) == 3
        release.set()
        results = await asyncio.gather(*same, *others)
        return [sent[0]["status"] for sent in results]

    statuses = asyncio.run(scenario())
    assert statuses[:5] == [200, 200, 200, 429, 429]  # per-address cap
    assert statuses[5:] == [200, 200, 503, 503]  # global cap
    assert h.decoy._inflight == 0 and h.decoy._inflight_ip == {}
    shed = [event for event in h.events if "rate_limited" in event["tags"]]
    assert len(shed) == 4 and all(schema.check(event) == [] for event in shed)


def test_health_port_is_not_logged(h: Harness) -> None:
    response = h.client(h.cfg.health_port).get("/healthz")
    assert response.status_code == 200 and response.json()["status"] == "ok"
    assert h.events == []


# --- config ---


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("DECOY_") or name in ("SENSOR_ID", "BAIT_SEED", "PERSONA"):
            monkeypatch.delenv(name)
    with pytest.raises(SystemExit):
        Config.from_env()  # no seed
    monkeypatch.setenv("BAIT_SEED", "s")
    cfg = Config.from_env()
    assert cfg.log_path == "/var/log/deckhead/decoy/events.json" and cfg.persona == "default"
    assert cfg.public_port(8080) == 80 and cfg.public_port(8443) == 443 and cfg.public_port(8081) == 8080
    monkeypatch.setenv("SENSOR_ID", "li-us-east-01")
    monkeypatch.setenv("PERSONA", "labs")
    monkeypatch.setenv("DECOY_PUBLIC_HOST", "sensor.example.test")
    monkeypatch.setenv("DECOY_LOG_PATH", "/tmp/x.json")
    monkeypatch.setenv("DECOY_PORT_MAP", "none")
    cfg = Config.from_env()
    assert (cfg.sensor_id, cfg.persona, cfg.public_host, cfg.log_path) == ("li-us-east-01", "labs", "sensor.example.test", "/tmp/x.json")
    assert cfg.public_port(8080) == 8080
    monkeypatch.setenv("DECOY_PORT_MAP", "8080=8000, 2375=2376")
    assert Config.from_env().public_ports == {8080: 8000, 2375: 2376}
    monkeypatch.setenv("SENSOR_ID", "Bad_Sensor")
    with pytest.raises(SystemExit):
        Config.from_env()
    monkeypatch.setenv("SENSOR_ID", "ok-01")
    monkeypatch.setenv("DECOY_PUBLIC_HOST", "evil.example.test/path?x=<script>")
    with pytest.raises(SystemExit):
        Config.from_env()


# --- the file sink ---


def read_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_sink_creates_missing_directory_and_appends(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "events.json"
    sink = events.FileSink(str(path), 1 << 20, 2)
    sink.emit({"n": 1})
    sink.emit({"n": 2, "text": "line\nbreak ☃"})
    assert [e["n"] for e in read_lines(path)] == [1, 2]
    assert path.read_bytes().count(b"\n") == 2 and sink.written == 2 and sink.dropped == 0


def test_sink_reopens_after_external_rotation_or_removal(tmp_path: Path) -> None:
    path = tmp_path / "events.json"
    sink = events.FileSink(str(path), 1 << 20, 2)
    sink.emit({"n": 1})
    path.rename(tmp_path / "events.json.old")
    sink.emit({"n": 2})
    assert read_lines(path) == [{"n": 2}] and read_lines(tmp_path / "events.json.old") == [{"n": 1}]
    path.unlink()
    sink.emit({"n": 3})
    assert read_lines(path) == [{"n": 3}]


def test_sink_rotates_by_size_and_keeps_few_files(tmp_path: Path) -> None:
    path = tmp_path / "events.json"
    sink = events.FileSink(str(path), 4096, 2)
    for index in range(400):
        sink.emit({"n": index, "pad": "x" * 100})
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["events.json", "events.json.1", "events.json.2"]
    assert all(p.stat().st_size < 4096 + 200 for p in tmp_path.iterdir())
    assert read_lines(path)[-1]["n"] == 399
    newest = [e["n"] for name in ("events.json.2", "events.json.1", "events.json") for e in read_lines(tmp_path / name)]
    assert newest == sorted(newest) and len(newest) < 400


def test_sink_survives_an_unwritable_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    sink = events.FileSink(str(blocker / "sub" / "events.json"), 1 << 20, 2)
    sink.emit({"n": 1})
    sink.emit({"n": 2})
    assert sink.dropped == 2 and sink.written == 0
    assert capsys.readouterr().err.count("cannot write events") == 1  # rate-limited warning


def test_sink_queue_has_one_writer_and_is_bounded(tmp_path: Path) -> None:
    path = tmp_path / "events.json"

    async def scenario() -> events.FileSink:
        sink = events.FileSink(str(path), 1 << 20, 2, queue_size=50)
        await sink.start()
        for index in range(200):  # no await: the writer cannot run, so the queue fills
            sink.emit({"n": index})
        assert sink.dropped == 150
        await asyncio.sleep(0.05)
        assert sink.written == 50
        for index in range(200, 220):
            sink.emit({"n": index})
        await sink.close()  # flushes what is queued
        return sink

    sink = asyncio.run(scenario())
    numbers = [e["n"] for e in read_lines(path)]
    assert numbers == list(range(50)) + list(range(200, 220))
    assert sink.written == 70


def test_redaction_helpers() -> None:
    never = lambda value: False  # noqa: E731
    assert events.redact("", never) == ""
    assert events.redact("abc", lambda value: True) == "abc"
    assert events.redact_query("", never) == ""
    assert events.redact_query("a=1&token=&key", never) == "a=1&token=&key"
    out = events.redact_query("API_KEY=s3cr3t%2Fvalue&b=2", never)
    assert "s3cr3t" not in out and out.endswith("&b=2") and " " not in out
    assert events.split_authorization("Bearer  abc ") == ("bearer", "abc")
    assert events.split_authorization("abc") == ("raw", "abc")
    assert events.lossy_text(b"\xff" * 100, 30).encode() == b"\xef\xbf\xbd" * 10


# --- what apps/console relies on ---

NUMERIC_PATHS = (
    "session.gap_ms", "event.duration_ms", "http.response.status_code", "http.request.bytes",
    "http.response.bytes", "src_port", "dst_port", "session.seq", "llm.messages_count", "llm.tools_count",
)  # fmt: skip


def test_console_contract(h: Harness) -> None:
    # The document that publishes the SSH honey password records that it served it.
    h.client().get("/.env")
    assert "ssh.password.webenv" in h.last["bait"]["served"]
    assert h.bait.tok("ssh.password.webenv") in h.client().get("/.env").text
    publishers = [
        path
        for path, (_, body) in h.decoy.surfaces["web"].docs.items()  # type: ignore[attr-defined]
        if "ssh.password.webenv" in h.bait.scan(body.decode("utf-8", "replace"))
    ]
    assert publishers == ["/.env"]

    h.events.clear()
    exercise(h)
    assert {e["persona"] for e in h.events} == {"web", "llm", "mcp", "docker", "generic"}
    assert {e["bait"]["kind"] for e in h.events} <= {None, "canary_fetch", "nonce_echo", "credential_use", "spec_route"}
    ids = [e["event"]["id"] for e in h.events]
    assert len(set(ids)) == len(ids)
    for event in h.events:
        flat = schema.leaves(event)
        for path in NUMERIC_PATHS:
            value = flat.get(path)
            assert value is None or (isinstance(value, (int, float)) and not isinstance(value, bool)), (path, value)
        assert all(k == k.lower() for k in flat.get("http.request.headers", {}))
        assert isinstance(event["tls"], bool)
        if "llm" in event:
            assert isinstance(event["llm"]["stream"], bool)


def test_numeric_fields_stay_numeric_for_hostile_bodies(h: Harness) -> None:
    body = {"model": "m", "stream": "yes", "messages": "many", "tools": "lots", "functions": {"a": 1}}
    h.client(8000).post("/v1/chat/completions", json=body)
    group = h.last["llm"]
    assert group["messages_count"] == 0 and group["tools_count"] == 0 and group["stream"] is False
    assert schema.check(h.last) == []
