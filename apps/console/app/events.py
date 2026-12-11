"""Field access and light normalisation over raw Quickwit hits. Pure functions, no I/O.

Hits are whatever was ingested: decoy and suricata events are nested, cowrie events are flat, and a
pipeline stage may flatten nested keys into dotted ones. `get` reads all three shapes.
"""

from __future__ import annotations

import re
from functools import lru_cache
from datetime import datetime, timezone
from typing import Any, Iterable

Event = dict[str, Any]

_TS_RE = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:?\d\d)?$")
_MISSING = object()


def get(ev: Any, path: str, default: Any = None) -> Any:
    """Read `a.b.c` from nested dicts, flat dotted keys, or a mix of both."""
    v = _get(ev, path.split("."))
    return default if v is _MISSING or v is None else v


def _get(node: Any, parts: list[str]) -> Any:
    if not parts:
        return node
    if not isinstance(node, dict):
        return _MISSING
    for i in range(len(parts), 0, -1):
        key = ".".join(parts[:i])
        if key in node:
            v = _get(node[key], parts[i:])
            if v is not _MISSING:
                return v
    return _MISSING


def as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def as_str(v: Any) -> str:
    return v if isinstance(v, str) else "" if v is None else str(v)


def parse_ts(v: Any) -> float | None:
    """RFC 3339 (any fractional precision) or a unix number -> epoch seconds."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return normalise_epoch(float(v))
    return _parse_text(v) if isinstance(v, str) else None


@lru_cache(maxsize=65_536)  # scoring reads an event's time many times over; parsing was a quarter of the ranking's CPU
def _parse_text(v: str) -> float | None:
    m = _TS_RE.match(v.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    try:
        base = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None
    if frac:
        base += int(frac) / 10 ** len(frac)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        base -= sign * (int(digits[:2]) * 3600 + int(digits[2:]) * 60)
    return base


def normalise_epoch(v: float) -> float | None:
    """Quickwit returns datetime metric aggregations in nanoseconds and histogram keys in
    milliseconds; accept any unit by magnitude."""
    if v != v or v in (float("inf"), float("-inf")) or v <= 0:
        return None
    for limit, div in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
        if v >= limit:
            return v / div
    return v


def ts(ev: Event) -> float | None:
    return parse_ts(ev.get("timestamp"))


def iso(t: float | None) -> str | None:
    if t is None:
        return None
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def log_type(ev: Event) -> str:
    lt = ev.get("log_type")
    if lt in ("cowrie", "decoy", "suricata"):
        return lt
    idx = as_str(ev.get("_index"))
    return idx.removeprefix("deckhead-") if idx.startswith("deckhead-") else "unknown"


def event_id(ev: Event) -> str:
    lt = log_type(ev)
    if lt == "decoy":
        return as_str(get(ev, "event.id"))
    if lt == "cowrie":
        return as_str(ev.get("uuid") or ev.get("session"))
    return as_str(ev.get("flow_id") or ev.get("community_id"))


def surface(ev: Event) -> str:
    """Which attack surface an event belongs to: ssh, telnet, web, llm, mcp, docker, generic, net."""
    lt = log_type(ev)
    if lt == "cowrie":
        return "telnet" if as_str(ev.get("protocol")).lower() == "telnet" else "ssh"
    if lt == "decoy":
        persona = as_str(ev.get("persona")).lower()
        if persona:
            return persona
        kind = as_str(get(ev, "event.kind")).lower()
        return {"http": "web", "llm": "llm", "mcp": "mcp"}.get(kind, "generic")
    return "net"


def protocol(ev: Event) -> str:
    """Finer than `surface` for suricata: its app_proto when known."""
    if log_type(ev) == "suricata":
        return as_str(ev.get("app_proto") or ev.get("event_type") or "net").lower()
    return surface(ev)


def sort_events(events: Iterable[Event]) -> list[Event]:
    """Chronological, undated events dropped."""
    dated = [(t, i, e) for i, e in enumerate(events) if (t := ts(e)) is not None]
    dated.sort(key=lambda x: (x[0], x[1]))
    return [e for _, _, e in dated]


def _clip(s: str, n: int = 160) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def summary(ev: Event) -> str:
    """One line for the timeline. Attacker-controlled text: the UI must render it as text only."""
    lt = log_type(ev)
    if lt == "decoy":
        kind = as_str(get(ev, "event.kind"))
        if kind == "mcp":
            tool = as_str(get(ev, "mcp.tool"))
            return _clip(f"mcp {as_str(get(ev, 'mcp.method'))}" + (f" tool={tool}" if tool else ""))
        if kind == "llm":
            return _clip(f"llm {as_str(get(ev, 'url.path'))} model={as_str(get(ev, 'llm.model'))}")
        if kind == "tcp":
            return _clip(f"tcp :{as_str(ev.get('dst_port'))}")
        status = get(ev, "http.response.status_code")
        line = f"{as_str(get(ev, 'http.request.method'))} {as_str(get(ev, 'url.original') or get(ev, 'url.path'))}"
        return _clip(line + (f" -> {status}" if status is not None else ""))
    if lt == "cowrie":
        eid = as_str(ev.get("eventid")).removeprefix("cowrie.")
        if eid.startswith("login."):
            return _clip(f"{eid} {as_str(ev.get('username'))}:{as_str(ev.get('password'))}")
        if eid.startswith("command."):
            return _clip(f"{eid} {as_str(ev.get('input'))}")
        if eid == "client.version":
            return _clip(f"{eid} {as_str(ev.get('version'))}")
        return _clip(eid or as_str(ev.get("message")))
    et = as_str(ev.get("event_type"))
    if et == "alert":
        return _clip(f"alert {as_str(get(ev, 'alert.signature'))}")
    if et == "tls":
        return _clip(f"tls sni={as_str(get(ev, 'tls.sni'))} ja4={as_str(get(ev, 'tls.ja4'))}")
    if et == "http":
        return _clip(f"http {as_str(get(ev, 'http.http_method'))} {as_str(get(ev, 'http.url'))}")
    if et == "ssh":
        return _clip(f"ssh {as_str(get(ev, 'ssh.client.software_version'))}")
    return _clip(f"{et} {as_str(ev.get('app_proto'))} :{as_str(ev.get('dest_port'))}".strip())


def flatten_keys(doc: Any, prefix: str = "", out: set[str] | None = None, depth: int = 0) -> set[str]:
    """Dotted leaf field names of a document (arrays of scalars count as leaves)."""
    out = set() if out is None else out
    if isinstance(doc, dict) and depth < 6:
        for k, v in doc.items():
            if isinstance(k, str) and not k.startswith("_"):
                flatten_keys(v, f"{prefix}{k}" if not prefix else f"{prefix}.{k}", out, depth + 1)
    elif prefix:
        out.add(prefix)
    return out


def leaves(doc: Any, prefix: str = "", out: list[tuple[str, Any]] | None = None, depth: int = 0) -> list[tuple[str, Any]]:
    """(dotted name, value) for every leaf of a document, in document order. A list of scalars is one
    leaf, joined; anything nested deeper than `flatten_keys` goes is left out."""
    out = [] if out is None else out
    if isinstance(doc, dict):
        if depth < 6:
            for k, v in doc.items():
                if isinstance(k, str) and not k.startswith("_"):
                    leaves(v, f"{prefix}.{k}" if prefix else k, out, depth + 1)
    elif isinstance(doc, list):
        if doc and all(isinstance(v, dict) for v in doc):
            for v in doc[:8]:
                leaves(v, prefix, out, depth + 1)
        elif doc:
            out.append((prefix, ", ".join(as_str(v) for v in doc[:40] if not isinstance(v, (dict, list)))))
    elif prefix and doc is not None and doc != "":
        out.append((prefix, doc))
    return out
