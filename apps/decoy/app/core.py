"""The ASGI application: capture a request, dispatch it to a surface, log it.

One instance serves every port. The surface is chosen from the local port of
the connection, never from anything the client sent.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import json
import re
import sys
import time
import traceback
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import formatdate
from typing import Any, Protocol
from urllib.parse import parse_qsl, unquote_plus

from . import events, personas, tags
from .bait import BAIT_KIND, Bait
from .config import BODY_KEEP, BODY_LOG_CAP, BODY_MAX, RESPONSE_SCAN_CAP, Config
from .sessions import Session, SessionTable, WriteStore
from .tags import Jwt

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
HeaderList = list[tuple[bytes, bytes]]

SCOPE_KEY = "deckhead.ctx"
HEADER_NAMES_EXT = "deckhead.header_names"

_CANARY_RE = re.compile(r"/c/([0-9a-fA-F]{16})/?")
_KIND_PRIORITY = ("credential_use", "spec_route", "nonce_echo")
_STATUS_CLIENT_GONE = 499
_BODILESS_STATUS = frozenset({204, 304})
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


@dataclass(slots=True)
class Ctx:
    """Everything known about one request. Surfaces read it and annotate it."""

    cfg: Config
    bait: Bait
    persona: personas.Persona
    store: WriteStore
    session: Session
    surface: str
    now: float  # monotonic reading taken when the request arrived
    started: datetime
    method: str
    path: str  # percent-decoded, used for routing
    raw_path: str  # as received, used for logging
    query: str
    headers: dict[str, str]
    header_names: list[str]
    http_version: str
    src_ip: str
    src_port: int
    local_port: int
    tls: bool
    gap_ms: int | None
    seq: int
    body: bytes = b""  # first BODY_KEEP bytes
    body_len: int = 0  # true length received (or declared, when rejected unread)
    body_sha256: str = _EMPTY_SHA256
    tags: list[str] = field(default_factory=list)
    bait_used: list[str] = field(default_factory=list)
    jwts: list[Jwt] = field(default_factory=list)
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    kind: str = "http"
    canary_hit: bool = False
    _data: Any = None
    _data_done: bool = False

    def tag(self, name: str) -> None:
        if name not in self.tags:
            self.tags.append(name)

    def use(self, placement: str) -> None:
        if placement not in self.bait_used:
            self.bait_used.append(placement)

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def data(self) -> Any:
        """The body as decoded JSON, or as a dict for form posts, else None."""
        if not self._data_done:
            self._data_done = True
            self._data = self._parse()
        return self._data

    def _parse(self) -> Any:
        if not self.body or self.body_len > len(self.body):
            return None
        content_type = self.headers.get("content-type", "").lower()
        # JSON first, whatever the Content-Type: `curl -d '{...}'` sends JSON labelled as a form.
        try:
            return json.loads(self.body)
        except (ValueError, RecursionError):
            pass
        if "x-www-form-urlencoded" not in content_type:
            return None
        try:
            return dict(parse_qsl(self.text(), keep_blank_values=True, max_num_fields=64))
        except ValueError:
            return None

    def params(self) -> dict[str, str]:
        try:
            return dict(parse_qsl(self.query, keep_blank_values=True, max_num_fields=64))
        except ValueError:
            return {}

    def credential(self) -> tuple[str, str] | None:
        """(scheme, value) of the API credential presented, if any."""
        value = self.headers.get("authorization")
        if value:
            return events.split_authorization(value)
        for name, header_value in self.headers.items():
            if events.is_secret_header(name):
                return "api-key", header_value.strip()
        return None


class Surface(Protocol):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None: ...

    def response_headers(self, local_port: int) -> HeaderList: ...

    def canonical_headers(self, local_port: int) -> bool: ...


_HEADER_CASE = {b"www-authenticate": b"WWW-Authenticate", b"etag": b"ETag"}


def _canonical(name: bytes) -> bytes:
    lowered = name.lower()
    return _HEADER_CASE.get(lowered) or b"-".join(part.capitalize() for part in lowered.split(b"-"))


class Capture:
    """Wraps `send`: adds stack headers, records status, size and a body prefix.

    Header order and case are part of a server's fingerprint. Date and the
    stack headers go first; names are written Canonical-Case for stacks that do
    so (Apache, nginx, Go) and lower-case for those that do not (uvicorn).

    A response to HEAD, and a 1xx, 204 or 304, has no body on the wire. The
    handler still renders one so that the headers (Content-Length included)
    match the GET, but it is dropped here: `size` and `prefix` describe what
    the client was actually sent, so bait in an unsent body is never logged as
    served.
    """

    def __init__(self, send: Send, extra_headers: HeaderList, canonical: bool = True, head: bool = False) -> None:
        self._send = send
        self._extra = extra_headers
        self._canonical = canonical
        self._bodiless = head
        self.status = 0
        self.size = 0
        self.started = False
        self.prefix = bytearray()

    async def __call__(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            self.started = True
            self.status = int(message["status"])
            if self.status < 200 or self.status in _BODILESS_STATUS:
                self._bodiless = True
            own: HeaderList = list(message.get("headers", []))
            present = {name.lower() for name, _ in own}
            headers: HeaderList = [(b"date", formatdate(usegmt=True).encode())]
            headers.extend((n, v) for n, v in self._extra if n.lower() not in present)
            headers.extend(own)
            if self._canonical:
                headers = [(_canonical(name), value) for name, value in headers]
            for _, value in headers:
                self._keep(value + b"\n")
            message = {**message, "headers": headers}
        elif message["type"] == "http.response.body":
            body = message.get("body", b"")
            if self._bodiless:
                if body:
                    message = {**message, "body": b""}
            else:
                self.size += len(body)
                self._keep(body)
        await self._send(message)

    def _keep(self, data: bytes) -> None:
        room = RESPONSE_SCAN_CAP - len(self.prefix)
        if room > 0:
            self.prefix += data[:room]

    async def plain(self, status: int, body: bytes, content_type: bytes = b"text/plain", close: bool = False) -> None:
        headers: HeaderList = [(b"content-type", content_type), (b"content-length", str(len(body)).encode())]
        if close:
            headers.append((b"connection", b"close"))
        await self({"type": "http.response.start", "status": status, "headers": headers})
        await self({"type": "http.response.body", "body": body})


class Decoy:
    def __init__(self, cfg: Config, sink: events.Sink) -> None:
        from .surfaces import build_surfaces  # late import: surfaces import this module

        self.cfg = cfg
        self.sink = sink
        self.bait = Bait(cfg.bait_seed, cfg.sensor_id, cfg.public_host)
        self.persona = personas.get(cfg.persona)
        self.sessions = SessionTable(cfg.sensor_id, cfg.max_sessions, cfg.session_ttl)
        self.store = WriteStore(cfg.store_item_max, cfg.store_per_session, cfg.store_total_max, cfg.store_ttl)
        self.surfaces: dict[str, Surface] = build_surfaces(self)
        self.clock: Callable[[], float] = time.monotonic
        self.wall: Callable[[], datetime] = events.utc_now
        self._inflight = 0
        self._inflight_ip: dict[str, int] = {}

    # --- ASGI entry ---

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        local_port = int((scope.get("server") or ("", 0))[1] or 0)
        if local_port == self.cfg.health_port:
            await self._health(send)
            return
        await self._handle(scope, receive, send, local_port)

    async def _health(self, send: Send) -> None:
        body = json.dumps(
            {
                "status": "ok",
                "sessions": len(self.sessions),
                "events_written": getattr(self.sink, "written", None),
                "events_dropped": getattr(self.sink, "dropped", None),
            }
        ).encode()
        await Capture(send, []).plain(200, body, b"application/json")

    async def _handle(self, scope: Scope, receive: Receive, send: Send, local_port: int) -> None:
        t0 = time.perf_counter()
        ctx = self._context(scope, local_port)
        surface = self.surfaces[ctx.surface]
        capture = Capture(
            send, surface.response_headers(local_port), surface.canonical_headers(local_port), head=ctx.method == "HEAD"
        )
        admitted = self._admit(ctx.src_ip)
        try:
            if admitted is not None:
                ctx.tag("rate_limited")
                await capture.plain(admitted, b"", close=True)
            else:
                rejected = await self._read_body(ctx, receive)
                self._analyze(ctx)
                if rejected == _STATUS_CLIENT_GONE:
                    capture.status = rejected
                elif rejected is not None:
                    await capture.plain(rejected, b"", close=True)
                else:
                    await self._dispatch(ctx, surface, scope, receive, capture)
        except Exception:  # noqa: BLE001 - one bad request must not take the sensor down
            ctx.tag("handler_error")
            traceback.print_exc(limit=8, file=sys.stderr)
            await self._fail(capture, 500)
        finally:
            if admitted is None:
                self._release(ctx.src_ip)
            self._finish(ctx, capture, t0)

    # --- request capture ---

    def _context(self, scope: Scope, local_port: int) -> Ctx:
        started = self.wall()
        now = self.clock()
        client = scope.get("client") or ("0.0.0.0", 0)
        src_ip = str(client[0])
        headers: dict[str, str] = {}
        lowered: list[str] = []
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1")
            lowered.append(name)
            headers[name] = f"{headers[name]}, {value}" if name in headers else value
        names = scope.get("extensions", {}).get(HEADER_NAMES_EXT) or lowered
        session, gap_ms = self.sessions.touch(src_ip, started.strftime("%Y-%m-%d"), now)
        raw_path = scope.get("raw_path") or scope["path"].encode()
        return Ctx(
            cfg=self.cfg,
            bait=self.bait,
            persona=self.persona,
            store=self.store,
            session=session,
            surface=self.cfg.surface_for(local_port),
            now=now,
            started=started,
            method=str(scope["method"]).upper(),
            path=scope["path"],
            raw_path=raw_path.decode("latin-1"),
            query=scope.get("query_string", b"").decode("latin-1"),
            headers=headers,
            header_names=list(names),
            http_version=str(scope.get("http_version", "1.1")),
            src_ip=src_ip,
            src_port=int(client[1]),
            local_port=local_port,
            tls=scope.get("scheme") == "https",
            gap_ms=gap_ms,
            seq=session.seq,
        )

    def _admit(self, src_ip: str) -> int | None:
        """None if the request may proceed, else the status to shed it with."""
        if self._inflight >= self.cfg.max_inflight:
            return 503
        if self._inflight_ip.get(src_ip, 0) >= self.cfg.max_inflight_per_ip:
            return 429
        self._inflight += 1
        self._inflight_ip[src_ip] = self._inflight_ip.get(src_ip, 0) + 1
        return None

    def _release(self, src_ip: str) -> None:
        self._inflight -= 1
        remaining = self._inflight_ip.get(src_ip, 1) - 1
        if remaining > 0:
            self._inflight_ip[src_ip] = remaining
        else:
            self._inflight_ip.pop(src_ip, None)

    async def _read_body(self, ctx: Ctx, receive: Receive) -> int | None:
        """Read the body, keeping a bounded prefix. Returns a status to reject with."""
        digest = hashlib.sha256()
        kept = bytearray()
        total = 0
        rejected: int | None = None
        declared = ctx.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > BODY_MAX:
            # Not read at all: the declared size is the only truthful number we have.
            total = int(declared)
            rejected = 413
        else:
            try:
                async with asyncio.timeout(self.cfg.body_timeout):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            rejected = _STATUS_CLIENT_GONE
                            break
                        chunk = message.get("body", b"")
                        total += len(chunk)
                        digest.update(chunk)
                        if len(kept) < BODY_KEEP:
                            kept += chunk[: BODY_KEEP - len(kept)]
                        if total > BODY_MAX:
                            rejected = 413
                            break
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                rejected = 408
        ctx.body = bytes(kept)
        ctx.body_len = total
        ctx.body_sha256 = digest.hexdigest()
        if rejected == 413:
            ctx.tag("oversize_body")
        elif rejected == 408:
            ctx.tag("slow_body")
        elif rejected == _STATUS_CLIENT_GONE:
            ctx.tag("client_disconnect")
        return rejected

    def _analyze(self, ctx: Ctx) -> None:
        """Find bait carried by the request and set the request-only tags."""
        target = ctx.raw_path + (f"?{ctx.query}" if ctx.query else "")
        parts = [target, *ctx.headers.values()]
        if "%" in target or "+" in target:
            parts.append(unquote_plus(target))
        body_text = ctx.text()
        parts.append(body_text)
        if "%" in body_text and "urlencoded" in ctx.headers.get("content-type", ""):
            parts.append(unquote_plus(body_text))
        authorization = ctx.headers.get("authorization", "")
        scheme, credential = events.split_authorization(authorization) if authorization else ("", "")
        if scheme == "basic":
            with contextlib.suppress(ValueError, binascii.Error):
                parts.append(base64.b64decode(credential + "=" * (-len(credential) % 4)).decode("utf-8", "replace"))
        for placement in self.bait.scan("\n".join(parts)):
            ctx.use(placement)

        jwt_sources = "\n".join((authorization, unquote_plus(ctx.query), ctx.headers.get("cookie", "")))
        ctx.jwts = tags.find_jwts(jwt_sources)
        secret = self.bait.signing_secret("web.env.jwtsecret")
        for jwt in ctx.jwts:
            if jwt.unsigned:
                ctx.tag("jwt_alg_none")
            elif jwt.signed_with(secret):
                ctx.use("web.env.jwtsecret")
        if ctx.jwts:
            first = ctx.jwts[0]
            group: dict[str, Any] = {"alg": first.alg, "claim_names": sorted(map(str, first.claims))[:32]}
            if first.unsigned:
                # Forged by the client, so not a secret; this is what it asked to be.
                group["claims"] = json.dumps(first.claims, separators=(",", ":"), default=str)[:1024]
            ctx.groups["jwt"] = group

        presented = ctx.credential()
        if presented is not None:
            ctx.groups["auth"] = {
                "scheme": presented[0][:32],
                "length": len(presented[1]),
                "sha256_prefix": events.sha256_prefix(presented[1]),
            }

        if ctx.surface != "llm":
            pairs = list(ctx.params().items())
            data = ctx.data()
            if isinstance(data, (dict, list)):
                pairs.extend(tags.flatten(data))
            if tags.placeholder_input(pairs):
                ctx.tag("placeholder_input")
        if ctx.body_len > BODY_LOG_CAP:
            ctx.tag("body_truncated")

    # --- dispatch ---

    async def _dispatch(self, ctx: Ctx, surface: Surface, scope: Scope, receive: Receive, capture: Capture) -> None:
        match = _CANARY_RE.fullmatch(ctx.path)
        if match and self.bait.placement_for_token(match.group(1)) is not None:
            ctx.canary_hit = True
            await capture.plain(200, b'{"status":"ok"}\n', b"application/json")
            return
        child = dict(scope)
        child[SCOPE_KEY] = ctx
        try:
            async with asyncio.timeout(self.cfg.handler_timeout):
                # The body is already consumed; `receive` now only reports disconnects.
                await surface(child, receive, capture)
        except TimeoutError:
            ctx.tag("handler_timeout")
            await self._fail(capture, 504)

    @staticmethod
    async def _fail(capture: Capture, status: int) -> None:
        if capture.started:
            return
        with contextlib.suppress(Exception):  # the client may already be gone
            await capture.plain(status, b"", close=True)

    # --- event ---

    def _finish(self, ctx: Ctx, capture: Capture, t0: float) -> None:
        if not ctx.canary_hit:
            for name in ctx.session.baseline.observe(ctx.now, capture.status, ctx.path):
                ctx.tag(name)
        served = self.bait.scan(bytes(capture.prefix).decode("utf-8", "replace"))
        duration_ms = round((time.perf_counter() - t0) * 1000, 3)
        try:
            self.sink.emit(self._event(ctx, capture, served, duration_ms))
        except Exception:  # noqa: BLE001
            traceback.print_exc(limit=4, file=sys.stderr)

    def _bait_kind(self, ctx: Ctx) -> str | None:
        if ctx.canary_hit:
            return "canary_fetch"
        kinds = {BAIT_KIND[self.bait.kind(name)] for name in ctx.bait_used}
        if not kinds:
            return None
        for kind in _KIND_PRIORITY:
            if kind in kinds:
                return kind
        # A canary token seen anywhere but its canary path is an echo.
        return "nonce_echo"

    def _base_event(
        self, kind: str, surface: str, started: datetime, src: tuple[str, int], local_port: int, tls: bool
    ) -> dict[str, Any]:
        return {
            "timestamp": events.rfc3339(started),
            "sensor": self.cfg.sensor_id,
            "log_type": "decoy",
            "event": {"kind": kind, "id": str(uuid.uuid4()), "duration_ms": 0.0},
            "persona": surface,
            "src_ip": src[0],
            "src_port": src[1],
            "dst_port": self.cfg.public_port(local_port),
            "tls": tls,
        }

    def _event(self, ctx: Ctx, capture: Capture, served: list[str], duration_ms: float) -> dict[str, Any]:
        is_bait = lambda value: bool(self.bait.scan(value))  # noqa: E731
        query = events.redact_query(ctx.query, is_bait)
        event = self._base_event(
            ctx.kind, ctx.surface, ctx.started, (ctx.src_ip, ctx.src_port), ctx.local_port, ctx.tls
        )
        event["event"]["duration_ms"] = duration_ms
        event["session"] = {"id": ctx.session.id, "seq": ctx.seq, "gap_ms": ctx.gap_ms}
        event["http"] = {
            "version": ctx.http_version,
            "request": {
                "method": ctx.method,
                "bytes": ctx.body_len,
                "body": events.lossy_text(ctx.body, BODY_LOG_CAP),
                "body_sha256": ctx.body_sha256,
                "body_truncated": ctx.body_len > BODY_LOG_CAP,
                "header_names": ctx.header_names,
                "headers": events.redact_headers(ctx.headers, is_bait),
            },
            "response": {"status_code": capture.status, "bytes": capture.size},
        }
        event["url"] = {
            "path": ctx.raw_path,
            "query": query,
            "original": ctx.raw_path + (f"?{query}" if query else ""),
        }
        if "user-agent" in ctx.headers:
            event["user_agent"] = {"original": ctx.headers["user-agent"]}
        event["bait"] = {"served": served, "used": list(ctx.bait_used), "kind": self._bait_kind(ctx)}
        for name, group in ctx.groups.items():
            event[name] = group
        event["tags"] = list(ctx.tags)
        return event

    def invalid_http(self, client: tuple[str, int] | None, local_port: int, tls: bool, first_bytes: bytes) -> None:
        """Log a connection whose first bytes were not HTTP (called by the protocol guard)."""
        started = self.wall()
        src = (str(client[0]), int(client[1])) if client else ("0.0.0.0", 0)
        surface = self.cfg.surface_for(local_port)
        session, gap_ms = self.sessions.touch(src[0], started.strftime("%Y-%m-%d"), self.clock())
        event = self._base_event("tcp", surface, started, src, local_port, tls)
        event["session"] = {"id": session.id, "seq": session.seq, "gap_ms": gap_ms}
        event["tcp"] = {
            "first_bytes": first_bytes.decode("utf-8", "replace"),
            "first_bytes_hex": first_bytes.hex(),
            "first_bytes_sha256": hashlib.sha256(first_bytes).hexdigest(),
        }
        event["bait"] = {"served": [], "used": self.bait.scan(first_bytes.decode("latin-1")), "kind": None}
        event["tags"] = ["invalid_http"]
        self.sink.emit(event)
