"""The only code that talks to Quickwit. It can issue exactly three kinds of request: readiness,
describe and search, and only against the allowlisted indexes. There is no generic request method
on purpose: Quickwit has no auth, so nothing here may be able to reach its ingest, delete or
index-management APIs.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from . import config
from .validation import ApiError

log = logging.getLogger("console.quickwit")

SORT_BY = {"desc": "timestamp", "asc": "-timestamp"}  # Quickwit sorts descending unless prefixed with "-"


class Quickwit:
    def __init__(self, base_url: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(config.QW_TIMEOUT_S, connect=config.QW_CONNECT_TIMEOUT_S),
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=config.QW_CONCURRENCY * 2),
        )
        self._sem = asyncio.Semaphore(config.QW_CONCURRENCY)

    async def aclose(self) -> None:
        await self._client.aclose()

    @staticmethod
    def _index(index: str) -> str:
        if index not in config.INDEXES:
            raise ApiError(400, "bad_index", "index is not allowlisted")
        return index

    async def _send(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        try:
            async with self._sem:
                r = await self._client.request(method, path, json=body)
        except httpx.TimeoutException:
            raise ApiError(504, "quickwit_timeout", "Quickwit did not answer in time") from None
        except httpx.HTTPError as e:
            log.warning("quickwit unreachable: %s", type(e).__name__)
            raise ApiError(502, "quickwit_unreachable", "Quickwit is unreachable") from None
        if r.status_code >= 400:
            raise ApiError(400 if r.status_code == 400 else 502, "quickwit_error", _error_message(r))
        try:
            return r.json()
        except ValueError:
            raise ApiError(502, "quickwit_error", "Quickwit returned a non-JSON response") from None

    async def ready(self) -> bool:
        try:
            return (await self._send("GET", "/health/readyz")) is True
        except ApiError:
            return False

    async def describe(self, index: str) -> dict[str, Any]:
        d = await self._send("GET", f"/api/v1/indexes/{self._index(index)}/describe")
        return d if isinstance(d, dict) else {}

    async def search(
        self,
        index: str,
        *,
        query: str = "*",
        start: int | None = None,
        end: int | None = None,
        max_hits: int = 0,
        offset: int = 0,
        sort: str = "desc",
        aggs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "query": query or "*",
            "max_hits": max(0, min(int(max_hits), config.MAX_HITS)),
            "start_offset": max(0, min(int(offset), config.MAX_OFFSET)),
            "sort_by": SORT_BY[sort],
        }
        if start is not None:
            body["start_timestamp"] = int(start)
        if end is not None:
            body["end_timestamp"] = int(end)
        if aggs:
            body["aggs"] = aggs
        d = await self._send("POST", f"/api/v1/{self._index(index)}/search", body)
        if not isinstance(d, dict):
            raise ApiError(502, "quickwit_error", "unexpected Quickwit response")
        hits = d.get("hits")
        d["hits"] = [h for h in hits if isinstance(h, dict)] if isinstance(hits, list) else []
        if not isinstance(d.get("num_hits"), int):
            d["num_hits"] = len(d["hits"])
        if not isinstance(d.get("aggregations"), dict):
            d["aggregations"] = {}
        return d


def _error_message(r: httpx.Response) -> str:
    """Quickwit's own message, bounded. It is shown to the analyst as text."""
    try:
        msg = r.json().get("message")
    except (ValueError, AttributeError):
        msg = None
    if not isinstance(msg, str) or not msg:
        msg = f"Quickwit answered {r.status_code}"
    return msg[:400]


def buckets(aggs: dict[str, Any], name: str) -> list[dict[str, Any]]:
    b = aggs.get(name, {}).get("buckets") if isinstance(aggs.get(name), dict) else None
    return [x for x in b if isinstance(x, dict)] if isinstance(b, list) else []


def metric(node: dict[str, Any], name: str) -> float | None:
    v = node.get(name, {}).get("value") if isinstance(node.get(name), dict) else None
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
