"""Connection-level behaviour, against a real uvicorn server on a loopback port."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import schema
from conftest import Harness

from app import main
from app.config import HEADER_MAX, PORT_SURFACES
from app.guard import ConnectionLimiter, guarded_protocol


class Live:
    def __init__(self, **overrides: Any) -> None:
        self.h = Harness(**overrides)
        self.limiter = ConnectionLimiter(self.h.cfg.max_conns_per_ip)
        protocol = guarded_protocol(self.limiter, self.h.cfg.header_timeout, self.h.decoy.invalid_http)
        self.server = main._server(self.h.decoy, self.h.cfg, protocol, "127.0.0.1", 0, False)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 5
        while not self.server.started:
            assert time.monotonic() < deadline, "server did not start"
            time.sleep(0.01)
        self.port: int = self.server.servers[0].sockets[0].getsockname()[1]

    def connect(self) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        sock.settimeout(3)
        return sock

    def events(self, count: int) -> list[dict[str, Any]]:
        deadline = time.monotonic() + 3
        while len(self.h.events) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(self.h.events) >= count, f"expected {count} events, have {len(self.h.events)}"
        return self.h.events

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


@pytest.fixture
def live() -> Iterator[Live]:
    server = Live()
    yield server
    server.stop()


def read_response(sock: socket.socket) -> bytes:
    """One response with a Content-Length body, and not a byte more.

    Pipelined responses can arrive in one segment, so the head is read a byte at a time: reading
    ahead would swallow the next response and leave the following call waiting for nothing.
    """
    data = b""
    while not data.endswith(b"\r\n\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            return data
        data += chunk
    length = next((int(line.split(b":")[1]) for line in data.split(b"\r\n") if line.lower().startswith(b"content-length")), 0)
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            break
        body += chunk
    return data + body


def closed_by_peer(sock: socket.socket, within: float) -> bool:
    sock.settimeout(within)
    try:
        return sock.recv(1) == b""
    except (ConnectionResetError, BrokenPipeError):
        return True
    except TimeoutError:
        return False


def test_header_names_keep_original_case_and_order(live: Live) -> None:
    sock = live.connect()
    sock.sendall(b"GET /probe?a=1 HTTP/1.1\r\nHost: target\r\nX-Custom-Case: 1\r\nuser-agent: raw/1.0\r\nACCEPT: */*\r\n\r\n")
    response = read_response(sock)
    assert response.startswith(b"HTTP/1.1 404") and response.endswith(b"Not Found\n")
    assert b"\r\nserver:" not in response.lower()  # generic surface: no stack header, and none from uvicorn
    event = live.events(1)[0]
    request = event["http"]["request"]
    assert request["header_names"] == ["Host", "X-Custom-Case", "user-agent", "ACCEPT"]
    assert request["headers"] == {"host": "target", "x-custom-case": "1", "user-agent": "raw/1.0", "accept": "*/*"}
    assert event["http"]["version"] == "1.1" and event["url"]["original"] == "/probe?a=1"
    assert event["src_ip"] == "127.0.0.1" and event["src_port"] == sock.getsockname()[1]
    assert event["dst_port"] == live.port and event["persona"] == "generic" and event["tls"] is False
    assert schema.check(event) == []
    sock.close()


def test_keep_alive_and_pipelining_log_each_request(live: Live) -> None:
    sock = live.connect()
    sock.sendall(b"GET /one HTTP/1.1\r\nHost: a\r\nX-First: 1\r\n\r\nGET /two HTTP/1.1\r\nhost: a\r\nx-second: 2\r\n\r\n")
    read_response(sock)
    read_response(sock)
    first, second = live.events(2)[:2]
    assert first["url"]["path"] == "/one" and first["http"]["request"]["header_names"] == ["Host", "X-First"]
    assert second["url"]["path"] == "/two" and second["http"]["request"]["header_names"] == ["host", "x-second"]
    assert (first["session"]["seq"], second["session"]["seq"]) == (1, 2)
    assert first["session"]["id"] == second["session"]["id"] and first["src_port"] == second["src_port"]
    sock.close()


def read_head(sock: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"\r\n\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data


def test_head_puts_no_body_on_the_wire_and_logs_none(live: Live, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(PORT_SURFACES, live.port, ("web", False))  # the loopback port plays the web surface
    sock = live.connect()
    sock.sendall(b"GET /.env HTTP/1.1\r\nHost: a\r\n\r\n")
    get_head, _, get_body = read_response(sock).partition(b"\r\n\r\n")
    assert get_head.startswith(b"HTTP/1.1 200") and b"ADMIN_PASSWORD=" in get_body

    # Pipelined behind the HEAD: if any body byte followed its head, this response would not parse.
    sock.sendall(b"HEAD /.env HTTP/1.1\r\nHost: a\r\n\r\nGET /api/v1/health HTTP/1.1\r\nHost: a\r\n\r\n")
    head = read_head(sock).removesuffix(b"\r\n\r\n")
    after = read_response(sock)
    assert after.startswith(b"HTTP/1.1 200") and b'"status":"ok"' in after

    def without_date(raw: bytes) -> list[bytes]:
        return [line for line in raw.split(b"\r\n") if not line.lower().startswith(b"date:")]

    # Same status line and headers as the GET, Content-Length included.
    assert without_date(head) == without_date(get_head)
    assert f"Content-Length: {len(get_body)}".encode() in head

    got, headed, _ = live.events(3)[:3]
    assert len(got["bait"]["served"]) >= 6 and got["http"]["response"]["bytes"] == len(get_body)
    assert headed["http"]["request"]["method"] == "HEAD" and headed["http"]["response"] == {"status_code": 200, "bytes": 0}
    assert headed["bait"] == {"served": [], "used": [], "kind": None}
    assert schema.check(headed) == []
    sock.close()


def test_http_1_0_request(live: Live) -> None:
    sock = live.connect()
    sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
    assert read_response(sock).endswith(b"OK\n")
    event = live.events(1)[0]
    assert event["http"]["version"] == "1.0" and event["http"]["request"]["header_names"] == []
    assert "user_agent" not in event and schema.check(event) == []
    sock.close()


def test_non_http_bytes_are_logged_as_tcp(live: Live) -> None:
    hello = bytes.fromhex("16030100c8010000c40303") + b"\x00" * 40
    sock = live.connect()
    sock.sendall(hello)
    assert sock.recv(4096).startswith(b"HTTP/1.1 400")
    event = live.events(1)[0]
    assert event["event"]["kind"] == "tcp" and event["tags"] == ["invalid_http"]
    assert event["tcp"]["first_bytes_hex"] == hello.hex()
    assert event["dst_port"] == live.port and event["src_port"] == sock.getsockname()[1]
    assert "http" not in event and "url" not in event
    assert schema.check(event) == []
    sock.close()


def test_oversized_request_head_is_refused(live: Live) -> None:
    sock = live.connect()
    sock.sendall(b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: " + b"a" * (HEADER_MAX + 1024))
    assert sock.recv(4096).startswith(b"HTTP/1.1 400")
    event = live.events(1)[0]
    assert event["event"]["kind"] == "tcp" and len(event["tcp"]["first_bytes"]) == 256
    sock.close()


def test_request_head_deadline() -> None:
    live = Live(header_timeout=0.3)
    try:
        idle = live.connect()  # sends nothing at all
        trickle = live.connect()
        trickle.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n")  # never finishes the head
        started = time.monotonic()
        assert closed_by_peer(idle, 2.0) and closed_by_peer(trickle, 2.0)
        assert time.monotonic() - started < 1.5

        # The deadline also covers the head of a later request on a kept-alive connection.
        reused = live.connect()
        reused.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        assert read_response(reused).endswith(b"OK\n")
        reused.sendall(b"GET /second HTTP/1.1\r\nHost: a\r\n")
        assert closed_by_peer(reused, 2.0)
        assert [e["url"]["path"] for e in live.events(1)] == ["/"]

        # A prompt client is unaffected.
        prompt = live.connect()
        prompt.sendall(b"GET /ok HTTP/1.1\r\nHost: a\r\n\r\n")
        assert read_response(prompt).startswith(b"HTTP/1.1 404")
    finally:
        live.stop()


def test_connections_per_address_are_capped() -> None:
    live = Live(max_conns_per_ip=3, header_timeout=30)
    try:
        held = [live.connect() for _ in range(3)]
        for sock in held:
            sock.sendall(b"GET / HTTP/1.1\r\n")
        time.sleep(0.1)
        extra = live.connect()
        assert closed_by_peer(extra, 2.0)
        assert not closed_by_peer(held[0], 0.2)
        held[0].close()
        time.sleep(0.1)
        again = live.connect()
        again.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        assert read_response(again).endswith(b"OK\n")
        for sock in (*held[1:], again):
            sock.close()
        time.sleep(0.1)
        assert len(live.limiter) == 0  # the table empties when connections close
    finally:
        live.stop()


def test_connection_limiter_counts() -> None:
    limiter = ConnectionLimiter(2)
    assert limiter.admit("a") and limiter.admit("a") and not limiter.admit("a")
    assert limiter.admit("b")
    limiter.release("a")
    assert limiter.admit("a") and len(limiter) == 2
    for _ in range(5):
        limiter.release("a")
    limiter.release("b")
    limiter.release("never-seen")
    assert len(limiter) == 0


def test_build_servers_ports_and_tls(tmp_path: Path) -> None:
    plain = Harness()
    servers = main.build_servers(plain.decoy, plain.cfg)
    ports = {s.config.port: s.config for s in servers}
    assert set(ports) == (set(PORT_SURFACES) - {8443}) | {plain.cfg.health_port}  # no cert, no TLS port
    assert ports[plain.cfg.health_port].host == "127.0.0.1"
    assert all(config.host == "0.0.0.0" for port, config in ports.items() if port != plain.cfg.health_port)
    for config in ports.values():
        assert config.proxy_headers is False and config.server_header is False and config.access_log is False
        assert config.h11_max_incomplete_event_size == HEADER_MAX and config.limit_concurrency == 512

    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert.write_text("x")
    key.write_text("x")
    with_tls = Harness(tls_cert=str(cert), tls_key=str(key))
    configs = {s.config.port: s.config for s in main.build_servers(with_tls.decoy, with_tls.cfg)}
    assert set(configs) == set(PORT_SURFACES) | {with_tls.cfg.health_port}
    assert configs[8443].ssl_certfile == str(cert) and configs[8443].ssl_keyfile == str(key)
    assert configs[8080].ssl_certfile is None
