"""Bounded in-memory state: tracking sessions and the write/verify store."""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field

from .tags import BaselineState, PendingFix


def session_id(src_ip: str, sensor_id: str, utc_day: str) -> str:
    """Stable per (source address, sensor, UTC day). 20 hex chars."""
    return hashlib.sha256(f"{src_ip}|{sensor_id}|{utc_day}".encode()).hexdigest()[:20]


@dataclass(slots=True)
class Session:
    id: str
    seq: int = 0
    last_seen: float | None = None
    pending_fix: PendingFix | None = None
    baseline: BaselineState = field(default_factory=BaselineState)
    mcp_client: tuple[str, str] | None = None
    accounts: dict[str, str] = field(default_factory=dict)  # self-registered e-mail -> password digest
    counters: dict[str, int] = field(default_factory=dict)

    def next_id(self, kind: str, start: int) -> int:
        value = self.counters.get(kind, start)
        self.counters[kind] = value + 1
        return value


class SessionTable:
    """LRU of sessions with an idle TTL.

    If a session is evicted and the same address returns the same day, its
    `seq` restarts at 1 under the same `session.id`; with the default limits
    that needs 50k other active addresses or 26 idle hours.
    """

    def __init__(self, sensor_id: str, max_sessions: int, ttl: float) -> None:
        self._sensor_id = sensor_id
        self._max = max_sessions
        self._ttl = ttl
        self._items: OrderedDict[str, Session] = OrderedDict()

    def __len__(self) -> int:
        return len(self._items)

    def touch(self, src_ip: str, utc_day: str, now: float) -> tuple[Session, int | None]:
        """Advance the session for this request. Returns (session, gap_ms)."""
        sid = session_id(src_ip, self._sensor_id, utc_day)
        session = self._items.get(sid)
        if session is not None and session.last_seen is not None and now - session.last_seen > self._ttl:
            session = None
        if session is None:
            session = Session(id=sid)
            self._items[sid] = session
            self._items.move_to_end(sid)
            self._evict(now)
        else:
            self._items.move_to_end(sid)
        gap = None if session.last_seen is None else max(0, round((now - session.last_seen) * 1000))
        session.seq += 1
        session.last_seen = now
        return session, gap

    def _evict(self, now: float) -> None:
        while len(self._items) > self._max:
            self._items.popitem(last=False)
        # Opportunistically drop a few expired entries from the cold end.
        for _ in range(4):
            if not self._items:
                return
            sid, oldest = next(iter(self._items.items()))
            if oldest.last_seen is None or now - oldest.last_seen <= self._ttl:
                return
            del self._items[sid]


@dataclass(frozen=True, slots=True)
class Written:
    content: bytes
    content_type: str
    at: float


class WriteStore:
    """What sessions "wrote", so a later GET can return it.

    Keyed by (session id, resource path). Bounded per item, per session and
    globally (bytes and entry count); entries expire after `ttl` seconds.
    Content is only ever handed back to the session that wrote it and is never
    interpreted.
    """

    MAX_ENTRIES = 8192

    def __init__(self, item_max: int, per_session: int, total_max: int, ttl: float) -> None:
        self._item_max = item_max
        self._per_session = per_session
        self._total_max = total_max
        self._ttl = ttl
        self._order: OrderedDict[tuple[str, str], float] = OrderedDict()  # oldest write first
        self._by_session: dict[str, dict[str, Written]] = {}
        self._bytes = 0

    @property
    def total_bytes(self) -> int:
        return self._bytes

    def __len__(self) -> int:
        return len(self._order)

    def _drop(self, sid: str, path: str) -> None:
        del self._order[(sid, path)]
        items = self._by_session[sid]
        self._bytes -= len(items.pop(path).content)
        if not items:
            del self._by_session[sid]

    def _purge(self, now: float) -> None:
        while self._order:
            (sid, path), at = next(iter(self._order.items()))
            if now - at <= self._ttl:
                break
            self._drop(sid, path)

    def put(self, sid: str, path: str, content: bytes, content_type: str, now: float) -> None:
        """Store (truncating to the item cap), evicting the oldest as needed."""
        self._purge(now)
        content = content[: self._item_max]
        mine = self._by_session.get(sid, {})
        if path in mine:
            self._drop(sid, path)
        while len(self._by_session.get(sid, {})) >= self._per_session:
            self._drop(sid, next(iter(self._by_session[sid])))
        while self._order and (
            self._bytes + len(content) > self._total_max or len(self._order) >= self.MAX_ENTRIES
        ):
            self._drop(*next(iter(self._order)))
        self._by_session.setdefault(sid, {})[path] = Written(content, content_type, now)
        self._order[(sid, path)] = now
        self._bytes += len(content)

    def get(self, sid: str, path: str, now: float) -> Written | None:
        self._purge(now)
        return self._by_session.get(sid, {}).get(path)

    def delete(self, sid: str, path: str, now: float) -> bool:
        self._purge(now)
        if path not in self._by_session.get(sid, {}):
            return False
        self._drop(sid, path)
        return True

    def under(self, sid: str, prefix: str, now: float) -> list[tuple[str, Written]]:
        self._purge(now)
        return [(p, w) for p, w in self._by_session.get(sid, {}).items() if p.startswith(prefix)]
