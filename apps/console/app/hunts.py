"""Saved hunts: `detections/hunts/*.yaml`, validated on load. See detections/README.md for the schema."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from . import config
from .scoring import SIGNALS

MAX_HUNTS = 200
MAX_FILE_BYTES = 32 * 1024
MAX_COLUMNS = 12
MAX_GROUP_BY = 2
WINDOW_RE = re.compile(r"^(\d{1,4})([mhd])$")
_UNIT_S = {"m": 60, "h": 3600, "d": 86_400}
REQUIRED = ("id", "title", "description", "index", "query", "window", "columns", "references", "false_positives")
OPTIONAL = ("signal", "group_by", "annotate")
PSEUDO_COLUMNS = frozenset({"_bait"})  # filled by the console when `annotate: bait`


class HuntError(ValueError):
    pass


@dataclass(frozen=True)
class Hunt:
    id: str
    title: str
    description: str
    index: str
    query: str
    window: str
    window_s: int
    columns: tuple[str, ...]
    references: tuple[str, ...]
    false_positives: tuple[str, ...]
    signal: str | None = None
    group_by: tuple[str, ...] = ()
    annotate: str | None = None

    def public(self) -> dict[str, Any]:
        return asdict(self)


def window_seconds(v: Any) -> int:
    m = WINDOW_RE.match(v) if isinstance(v, str) else None
    if not m:
        raise HuntError("window must look like 15m, 24h or 7d")
    s = int(m.group(1)) * _UNIT_S[m.group(2)]
    if not 60 <= s <= config.MAX_RANGE_S:
        raise HuntError(f"window must be between 1m and {config.MAX_RANGE_S // 86_400}d")
    return s


def _text(d: dict[str, Any], key: str, limit: int) -> str:
    v = d.get(key)
    if not isinstance(v, str) or not v.strip() or len(v) > limit:
        raise HuntError(f"{key} must be a non-empty string of at most {limit} characters")
    return v.strip()


def _strings(d: dict[str, Any], key: str, limit: int = 20) -> tuple[str, ...]:
    v = d.get(key)
    if not isinstance(v, list) or len(v) > limit or not all(isinstance(x, str) and x.strip() and len(x) <= 500 for x in v):
        raise HuntError(f"{key} must be a list of at most {limit} strings")
    return tuple(x.strip() for x in v)


def _fields(d: dict[str, Any], key: str, limit: int, pseudo: frozenset[str] = frozenset()) -> tuple[str, ...]:
    cols = _strings(d, key, limit)
    for c in cols:
        if c not in pseudo and not config.FIELD_RE.match(c):
            raise HuntError(f"{key}: invalid field name {c!r}")
    return cols


def parse(doc: Any, expect_id: str | None = None) -> Hunt:
    if not isinstance(doc, dict):
        raise HuntError("a hunt is a YAML mapping")
    unknown = sorted(set(doc) - set(REQUIRED) - set(OPTIONAL))
    if unknown:
        raise HuntError("unknown keys: " + ", ".join(map(str, unknown)))
    missing = [k for k in REQUIRED if k not in doc]
    if missing:
        raise HuntError("missing keys: " + ", ".join(missing))
    hid = doc["id"]
    if not isinstance(hid, str) or not config.HUNT_ID_RE.match(hid):
        raise HuntError("id must match " + config.HUNT_ID_RE.pattern)
    if expect_id is not None and hid != expect_id:
        raise HuntError(f"id {hid!r} must equal the file name {expect_id!r}")
    if doc["index"] not in config.INDEXES:
        raise HuntError("index must be one of: " + ", ".join(config.INDEXES))
    query = _text(doc, "query", config.MAX_QUERY_LEN)
    columns = _fields(doc, "columns", MAX_COLUMNS, PSEUDO_COLUMNS)
    if not columns:
        raise HuntError("columns must not be empty")
    refs = _strings(doc, "references")
    if any(not r.startswith("https://") for r in refs):
        raise HuntError("references must be https:// URLs")
    signal = doc.get("signal")
    if signal is not None and signal not in SIGNALS:
        raise HuntError(f"signal {signal!r} is not a scoring signal")
    annotate = doc.get("annotate")
    if annotate not in (None, "bait"):
        raise HuntError("annotate must be 'bait' when present")
    if ("_bait" in columns) != (annotate == "bait"):
        raise HuntError("the _bait column and annotate: bait go together")
    return Hunt(
        id=hid,
        title=_text(doc, "title", 120),
        description=_text(doc, "description", 2000),
        index=doc["index"],
        query=" ".join(query.split()),
        window=doc["window"],
        window_s=window_seconds(doc["window"]),
        columns=columns,
        references=refs,
        false_positives=_strings(doc, "false_positives"),
        signal=signal,
        group_by=_fields(doc, "group_by", MAX_GROUP_BY) if "group_by" in doc else (),
        annotate=annotate,
    )


def load_file(path: Path) -> Hunt:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise HuntError("file too large")
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        raise HuntError(f"not valid YAML: {type(e).__name__}") from None
    return parse(doc, expect_id=path.stem)


def load_dir(directory: Path) -> tuple[dict[str, Hunt], list[dict[str, str]]]:
    """All valid hunts by id, plus one error record per file that failed validation."""
    hunts: dict[str, Hunt] = {}
    errors: list[dict[str, str]] = []
    try:
        files = sorted(p for p in directory.iterdir() if p.suffix == ".yaml" and p.is_file())[:MAX_HUNTS]
    except OSError:
        return {}, [{"file": directory.name, "error": "hunts directory is not readable"}]
    for p in files:
        try:
            h = load_file(p)
        except (HuntError, OSError) as e:
            errors.append({"file": p.name, "error": str(e)[:200]})
            continue
        hunts[h.id] = h
    return hunts, errors
