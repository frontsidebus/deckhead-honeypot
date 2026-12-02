"""Adapter over `lib/deckhead_bait` (ARCHITECTURE.md section 6).

The console only ever resolves tokens it finds in events; it never derives bait to show or serve.
Without a seed or sensor list everything here degrades to "nothing resolves".
"""

from __future__ import annotations

import logging
from typing import Any

from .scoring import NO_BAIT, BaitContext

log = logging.getLogger("console.bait")

try:
    import deckhead_bait
except ImportError:  # the bundle always ships lib/; this keeps a bare checkout importable
    deckhead_bait = None  # type: ignore[assignment]


def _attr(obj: Any, name: str) -> str:
    v = obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)
    return v if isinstance(v, str) else "" if v is None else str(getattr(v, "value", v))


def placements() -> dict[str, dict[str, str]]:
    """name -> {surface, kind, description}."""
    if deckhead_bait is None:
        return {}
    return {
        str(name): {"surface": _attr(p, "surface"), "kind": _attr(p, "kind"), "description": _attr(p, "description")}
        for name, p in deckhead_bait.PLACEMENTS.items()
    }


def context(seed: str, sensor_ids: tuple[str, ...] | list[str]) -> BaitContext:
    sensors = list(sensor_ids)
    if deckhead_bait is None or not seed or not sensors:
        if deckhead_bait is None:
            log.warning("deckhead_bait is not importable: bait resolution is disabled")
        return NO_BAIT
    tokens: dict[str, None] = {}
    derived: dict[str, None] = {}
    for sid in sensors:
        tokens.update(dict.fromkeys(deckhead_bait.manifest(seed, sid)))
        derived.update(dict.fromkeys(deckhead_bait.needles(seed, sid)))
    # Raw tokens first: if a lookup has to drop needles to stay bounded, it drops derived forms last-in.
    needles = tuple(tokens) + tuple(n for n in derived if n not in tokens)

    def resolve(text: str) -> list[tuple[str, str]]:
        if not text:
            return []
        return [(str(s), str(p)) for s, p in deckhead_bait.resolve(seed, sensors, text)]

    return BaitContext(resolve=resolve, tokens=frozenset(tokens), needles=needles, surfaces={n: p["surface"] for n, p in placements().items()})
