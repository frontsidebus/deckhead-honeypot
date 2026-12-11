"""Input validation. Everything a client sends passes through here before it reaches Quickwit."""

from __future__ import annotations

import datetime
import ipaddress
import json
import math
import re
from typing import Any

from . import config


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def bad(message: str, code: str = "bad_request") -> ApiError:
    return ApiError(400, code, message)


def index_name(v: Any) -> str:
    if not isinstance(v, str) or v not in config.INDEXES:
        raise bad("index must be one of: " + ", ".join(config.INDEXES), "bad_index")
    return v


def integer(v: Any, name: str, lo: int, hi: int, default: int | None = None) -> int:
    if v is None or v == "":
        if default is None:
            raise bad(f"{name} is required")
        return default
    if isinstance(v, bool):
        raise bad(f"{name} must be an integer")
    if isinstance(v, str):
        if not re.fullmatch(r"-?\d{1,15}", v):
            raise bad(f"{name} must be an integer")
        v = int(v)
    if isinstance(v, float):
        if not math.isfinite(v) or v != int(v):
            raise bad(f"{name} must be an integer")
        v = int(v)
    if not isinstance(v, int):
        raise bad(f"{name} must be an integer")
    if not lo <= v <= hi:
        raise bad(f"{name} must be between {lo} and {hi}")
    return v


def time_range(frm: Any, to: Any, now: float, default_s: int = config.DEFAULT_RANGE_S) -> tuple[int, int]:
    """Unix seconds, start inclusive and end exclusive. Missing values default to the last `default_s`."""
    ceiling = int(now) + config.FUTURE_SLACK_S
    end = integer(to, "to", 1, 4_102_444_800, default=int(now) + 1)
    start = integer(frm, "from", 0, 4_102_444_800, default=end - default_s)
    if end > ceiling:
        raise bad("to is in the future", "bad_range")
    if start >= end:
        raise bad("from must be before to", "bad_range")
    if end - start > config.MAX_RANGE_S:
        raise bad(f"time range is limited to {config.MAX_RANGE_S // 86_400} days", "bad_range")
    return start, end


def utc_day(v: Any, now: float) -> tuple[str, int, int, bool]:
    """(date, start, end, complete) for a `YYYY-MM-DD` UTC day; the last finished day when none is given.
    The day that is still running ends now and is not complete."""
    today = int(now) // 86_400
    if v is None or v == "":
        day = today - 1
    else:
        if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            raise bad("date must be YYYY-MM-DD", "bad_date")
        try:
            day = (datetime.date.fromisoformat(v) - datetime.date(1970, 1, 1)).days
        except ValueError:
            raise bad("date must be YYYY-MM-DD", "bad_date") from None
        if day > today:
            raise bad("date is in the future", "bad_date")
        if day < today - config.REPORT_MAX_AGE_DAYS:
            raise bad(f"date is more than {config.REPORT_MAX_AGE_DAYS} days ago", "bad_date")
    start = day * 86_400
    complete = day < today
    return (datetime.date(1970, 1, 1) + datetime.timedelta(days=day)).isoformat(), start, start + 86_400 if complete else int(now) + 1, complete


def query_string(v: Any) -> str:
    if v is None:
        return "*"
    if not isinstance(v, str):
        raise bad("query must be a string", "bad_query")
    q = v.strip()
    if len(q) > config.MAX_QUERY_LEN:
        raise bad(f"query is limited to {config.MAX_QUERY_LEN} characters", "bad_query")
    if any(ord(c) < 32 and c not in "\t\n\r" for c in q):
        raise bad("query contains control characters", "bad_query")
    return q or "*"


def field_name(v: Any) -> str:
    if not isinstance(v, str) or not config.FIELD_RE.match(v):
        raise bad("invalid field name", "bad_field")
    return v


def field_list(v: Any, name: str = "fields", limit: int = config.MAX_FACET_FIELDS) -> list[str]:
    if not isinstance(v, list) or not v:
        raise bad(f"{name} must be a non-empty list")
    if len(v) > limit:
        raise bad(f"{name} is limited to {limit} entries")
    return list(dict.fromkeys(field_name(f) for f in v))


def sort_order(v: Any) -> str:
    """Only the timestamp is sortable; the client picks a direction, never a field."""
    if v in (None, "", "desc", "-timestamp"):
        return "desc"
    if v in ("asc", "timestamp", "+timestamp"):
        return "asc"
    raise bad("sort must be 'desc' or 'asc'", "bad_sort")


def ip_address(v: Any) -> str:
    """Canonical text form. Anything that is not exactly an address is rejected, so the value can be
    quoted into a query."""
    if not isinstance(v, str) or not re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", v):  # no zone ids, no whitespace
        raise bad("invalid address", "bad_ip")
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise bad("invalid address", "bad_ip") from None


def json_object(raw: bytes, limit: int = config.MAX_BODY_BYTES) -> dict[str, Any]:
    if len(raw) > limit:
        raise ApiError(413, "too_large", "request body too large")
    try:
        body = json.loads(raw or b"{}")
    except (ValueError, RecursionError):
        raise bad("body must be JSON") from None
    if not isinstance(body, dict):
        raise bad("body must be a JSON object")
    return body


def only_keys(body: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(body) - allowed)
    if extra:
        raise bad("unknown parameter: " + ", ".join(k[:40] for k in extra[:5]))


def quote(value: str) -> str:
    """A Quickwit phrase literal."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
