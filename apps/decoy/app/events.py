"""Event serialisation and the single log writer (contract section 5.1)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import unquote_plus

# Headers whose value is a credential. `authorization` is handled separately
# because the scheme is kept.
_SECRET_HEADER_SUFFIXES = ("api-key", "apikey", "-token", "-secret")
_SECRET_PARAMS = frozenset(
    {"api_key", "apikey", "api-key", "key", "access_token", "id_token", "token", "jwt", "auth", "bearer"}
)

IsBait = Callable[[str], bool]


def utc_now() -> datetime:
    return datetime.now(UTC)


def rfc3339(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond:06d}Z"


def lossy_text(data: bytes, cap: int) -> str:
    """At most `cap` bytes of `data` as text whose UTF-8 form is also within `cap`.

    Undecodable bytes become U+FFFD, which is longer than what it replaces, so
    the result is trimmed again after decoding.
    """
    text = data[:cap].decode("utf-8", "replace")
    encoded = text.encode("utf-8")
    return text if len(encoded) <= cap else encoded[:cap].decode("utf-8", "ignore")


def sha256_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def redact(value: str, is_bait: IsBait) -> str:
    """Replace a credential with its length and hash prefix.

    Values that carry this sensor's own bait are kept: they are fakes we
    planted, and keeping them lets the console resolve them from raw events.
    """
    if not value or is_bait(value):
        return value
    return f"[redacted len={len(value)} sha256={sha256_prefix(value)}]"


def split_authorization(value: str) -> tuple[str, str]:
    """(lower-cased scheme, credential). A bare value has scheme "raw"."""
    scheme, sep, credential = value.strip().partition(" ")
    if not sep:
        return "raw", scheme
    return scheme.lower(), credential.strip()


def is_secret_header(name: str) -> bool:
    return name.endswith(_SECRET_HEADER_SUFFIXES)


def redact_headers(headers: dict[str, str], is_bait: IsBait) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers.items():
        if name in ("authorization", "proxy-authorization"):
            scheme, credential = split_authorization(value)
            if scheme == "basic":
                # A user:password guess against the decoy, not a bearer secret.
                out[name] = value
            elif scheme == "raw":
                out[name] = redact(credential, is_bait)
            else:
                out[name] = f"{value.strip().split(' ', 1)[0]} {redact(credential, is_bait)}"
        elif is_secret_header(name):
            out[name] = redact(value, is_bait)
        else:
            out[name] = value
    return out


def redact_query(query: str, is_bait: IsBait) -> str:
    if not query:
        return query
    parts = []
    for part in query.split("&"):
        name, sep, value = part.partition("=")
        if sep and unquote_plus(name).lower() in _SECRET_PARAMS:
            decoded = unquote_plus(value)
            if not is_bait(decoded):
                value = redact(decoded, is_bait).replace(" ", "+")
        parts.append(f"{name}{sep}{value}")
    return "&".join(parts)


class Sink(Protocol):
    def emit(self, event: dict[str, Any]) -> None: ...


class ListSink:
    """Collects events in memory. Used by tests."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def emit(self, event: dict[str, Any]) -> None:
        self.events.append(event)


class FileSink:
    """Appends one JSON line per event to a file.

    There is exactly one writer. Once `start()` has run, `emit()` only
    enqueues and a single task drains the queue; before that (tests, early
    boot) `emit()` writes inline. The file is reopened if it was moved or
    removed, and rotated by size so a flood cannot fill the log volume.
    """

    def __init__(self, path: str, max_bytes: int, backups: int, queue_size: int = 10_000) -> None:
        self._path = path
        self._max_bytes = max(max_bytes, 4096)
        self._backups = max(backups, 1)
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_size)
        self._task: asyncio.Task[None] | None = None
        self._fd: int | None = None
        self._last_warning = float("-inf")
        self.written = 0
        self.dropped = 0

    # --- public ---

    def emit(self, event: dict[str, Any]) -> None:
        if self._task is None:
            self._write([event])
            return
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self.dropped += 1

    async def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="event-writer")

    async def close(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        pending = []
        while not self._queue.empty():
            pending.append(self._queue.get_nowait())
        self._write(pending)
        self._close_fd()

    # --- writer ---

    async def _run(self) -> None:
        while True:
            batch = [await self._queue.get()]
            while len(batch) < 500 and not self._queue.empty():
                batch.append(self._queue.get_nowait())
            self._write(batch)

    def _write(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        lines = [json.dumps(e, separators=(",", ":"), ensure_ascii=False) for e in events]
        data = ("\n".join(lines) + "\n").encode("utf-8", "replace")
        try:
            fd = self._open()
            # O_APPEND plus one write per batch keeps lines whole for the tailer.
            os.write(fd, data)
            self.written += len(events)
        except OSError as exc:
            self.dropped += len(events)
            self._close_fd()
            self._warn(f"cannot write events to {self._path}: {exc}")

    def _open(self) -> int:
        if self._fd is not None:
            try:
                on_disk = os.stat(self._path)
                ours = os.fstat(self._fd)
                if (on_disk.st_ino, on_disk.st_dev) != (ours.st_ino, ours.st_dev):
                    self._close_fd()  # rotated or replaced by someone else
                elif ours.st_size >= self._max_bytes:
                    self._rotate()
            except FileNotFoundError:
                self._close_fd()
        if self._fd is None:
            os.makedirs(os.path.dirname(self._path) or ".", exist_ok=True)
            self._fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o644)
        return self._fd

    def _rotate(self) -> None:
        self._close_fd()
        for index in range(self._backups, 0, -1):
            source = self._path if index == 1 else f"{self._path}.{index - 1}"
            try:
                os.replace(source, f"{self._path}.{index}")
            except FileNotFoundError:
                continue

    def _close_fd(self) -> None:
        if self._fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._fd)
            self._fd = None

    def _warn(self, message: str) -> None:
        now = time.monotonic()
        if now - self._last_warning > 30:
            self._last_warning = now
            print(f"decoy: {message}", file=sys.stderr, flush=True)
