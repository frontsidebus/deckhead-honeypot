"""Connection-level protection and capture that ASGI cannot provide.

Subclasses uvicorn's h11 protocol to add:
- a cap on concurrent connections per source address;
- a deadline for receiving a complete request head (uvicorn only times out
  idle keep-alive connections, so a client trickling headers would otherwise
  hold a slot forever);
- header names in their original case and order, which h11 exposes but the
  ASGI scope lower-cases;
- a callback when the first bytes on a connection are not HTTP at all.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from typing import Any

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

from .core import HEADER_NAMES_EXT

FIRST_BYTES = 256

InvalidHook = Callable[[tuple[str, int] | None, int, bool, bytes], None]


class ConnectionLimiter:
    """Counts open connections per address. Entries vanish at zero, so the
    table is bounded by the number of open connections."""

    def __init__(self, per_ip: int) -> None:
        self._per_ip = per_ip
        self._open: dict[str, int] = {}

    def admit(self, ip: str) -> bool:
        count = self._open.get(ip, 0)
        if count >= self._per_ip:
            return False
        self._open[ip] = count + 1
        return True

    def release(self, ip: str) -> None:
        count = self._open.get(ip, 0) - 1
        if count > 0:
            self._open[ip] = count
        else:
            self._open.pop(ip, None)

    def __len__(self) -> int:
        return len(self._open)


class GuardedH11Protocol(H11Protocol):
    # Set on a per-process subclass by `guarded_protocol`.
    limiter: ConnectionLimiter
    header_timeout: float
    on_invalid: InvalidHook | None = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._ip: str | None = None
        self._head_timer: asyncio.TimerHandle | None = None
        self._first = b""
        self._request: h11.Request | None = None
        next_event = self.conn.next_event

        def remember() -> Any:
            event = next_event()
            if isinstance(event, h11.Request):
                self._request = event
            return event

        self.conn.next_event = remember  # type: ignore[method-assign]

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ip = self.client[0] if self.client else ""
        if not self.limiter.admit(ip):
            transport.abort()
            return
        self._ip = ip
        self._arm()

    def connection_lost(self, exc: Exception | None) -> None:
        if self._ip is not None:
            self.limiter.release(self._ip)
            self._ip = None
        self._disarm()
        super().connection_lost(exc)

    def data_received(self, data: bytes) -> None:
        if len(self._first) < FIRST_BYTES:
            self._first += data[: FIRST_BYTES - len(self._first)]
        if self._head_timer is None and self._between_requests():
            self._arm()
        super().data_received(data)

    def handle_events(self) -> None:
        super().handle_events()
        if self._request is not None:
            request, self._request = self._request, None
            # The ASGI task for this scope is scheduled but has not run yet.
            names = [name.decode("latin-1") for name, _ in request.headers.raw_items()]
            scope: dict[str, Any] = self.scope  # type: ignore[assignment]
            scope.setdefault("extensions", {})[HEADER_NAMES_EXT] = names
        if not self._between_requests():
            self._disarm()

    def send_400_response(self, msg: str) -> None:
        hook = type(self).on_invalid
        if hook is not None and self.server is not None:
            with contextlib.suppress(Exception):  # logging must not break the reply
                hook(self.client, int(self.server[1] or 0), self.scheme == "https", self._first)
        super().send_400_response(msg)

    # --- request-head deadline ---

    def _between_requests(self) -> bool:
        return self.cycle is None or self.cycle.response_complete

    def _arm(self) -> None:
        self._head_timer = self.loop.call_later(self.header_timeout, self._head_deadline)

    def _disarm(self) -> None:
        if self._head_timer is not None:
            self._head_timer.cancel()
            self._head_timer = None

    def _head_deadline(self) -> None:
        self._head_timer = None
        if self._between_requests() and self.transport is not None and not self.transport.is_closing():
            self.transport.close()


def guarded_protocol(
    limiter: ConnectionLimiter, header_timeout: float, on_invalid: InvalidHook | None
) -> type[GuardedH11Protocol]:
    return type(
        "DecoyH11Protocol",
        (GuardedH11Protocol,),
        {
            "limiter": limiter,
            "header_timeout": header_timeout,
            "on_invalid": staticmethod(on_invalid) if on_invalid is not None else None,
        },
    )
