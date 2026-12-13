"""Endpoint logic: turns validated requests into bounded Quickwit searches and shapes the answers.

Every query string sent to Quickwit here is either the analyst's own (search, facets), a hunt from
disk, one a model wrote from the analyst's question (`ask`: checked like a typed one, and run here
only to count), or built from constants plus values that passed `validation` (addresses are parsed
and quoted), or the bait needle queries of `_cowrie_bait`. Those last ones are seed-derived: Quickwit's error
text can quote a query back, so their errors are replaced by a fixed message before they travel.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import itertools
import json
import logging
import re
import time
from typing import Any, Awaitable, Callable, Iterable

from . import analyst as model
from . import brief, config, fields, health, hunts, ownaddr, report, scoring, trafficmap, tripwires
from .analyst import Analyst
from .config import INDEXES, LOG_TYPE_BY_INDEX, Settings
from .events import Event, as_list, as_str, event_id, flatten_keys, get, iso, leaves, log_type, normalise_epoch, parse_ts, protocol, sort_events, summary, surface, ts
from .geo import Geo
from .quickwit import Quickwit, buckets, metric
from .scoring import BaitContext
from .validation import ApiError, bad, field_list, index_name, integer, ip_address, only_keys, query_string, quote, sort_order, time_range, utc_day

BAIT_QUERY = "bait.kind:* OR bait.used:*"
SERVED_QUERY = "bait.served:*"
COWRIE_TEXT_QUERY = 'eventid:"cowrie.login.success" OR eventid:"cowrie.login.failed" OR eventid:"cowrie.command.input"'
BAIT_SEARCH_FAILED = "the bait token search failed (Quickwit's message is withheld: it can quote the tokens searched for)"
NO_HITS: dict[str, Any] = {"hits": [], "num_hits": 0, "aggregations": {}}
SURICATA = "deckhead-suricata"  # the only index that sees a sensor's own outbound traffic

log = logging.getLogger("console.service")


def pick_interval(range_s: int) -> tuple[int, str]:
    for step, name in config.INTERVALS:
        if range_s / step <= config.MAX_HISTOGRAM_BUCKETS:
            return step, name
    return config.INTERVALS[-1]


def _histogram(aggs: dict[str, Any], name: str) -> list[dict[str, Any]]:
    out = []
    for b in buckets(aggs, name)[: config.MAX_HISTOGRAM_BUCKETS + 2]:
        t = normalise_epoch(float(b["key"])) if isinstance(b.get("key"), (int, float)) else None
        if t is not None:
            out.append({"t": int(t), "count": int(b.get("doc_count") or 0)})
    return out


def _terms(aggs: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [{"value": b.get("key_as_string", b.get("key")), "count": int(b.get("doc_count") or 0)} for b in buckets(aggs, name)]


def _valid_ip(v: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(v)) if isinstance(v, str) else None
    except ValueError:
        return None


def _ip_clause(ips: Iterable[str], field: str = "src_ip") -> str:
    return "(" + " OR ".join(f"{field}:{quote(ip)}" for ip in ips) + ")"


def own_clause(own: dict[str, tuple[str, ...]]) -> str:
    """Matches a sensor's own outbound traffic: events it logged with one of its addresses as the source.
    Per sensor on purpose: an address that is one sensor's own is still a source anywhere else. Empty
    when nothing was learned."""
    parts = [f"(sensor:{quote(s)} AND {_ip_clause(ips)})" for s, ips in sorted(own.items()) if ips]
    return "(" + " OR ".join(parts) + ")" if parts else ""


def started_clause(own: dict[str, tuple[str, ...]]) -> str:
    """Matches what a sensor started itself: its own traffic without its answers to visitors, which leave
    from the port the visitor connected to. Empty when nothing was learned."""
    clause = own_clause(own)
    return f"{clause} AND NOT src_port:<{config.REPLY_SRC_PORT_BELOW}" if clause else ""


def inbound(index: str, own: str, query: str = "*") -> str:
    """`query` without the sensors' own outbound traffic. Only Suricata logs any."""
    if index != SURICATA or not own:
        return query
    return f"NOT {own}" if query == "*" else f"{query} AND NOT {own}"


class TtlCache:
    """Remembers answers for a short time. Callers that ask for a key while it is being built wait for
    that one build instead of starting their own."""

    def __init__(self, entries: int) -> None:
        self.entries = entries
        self._done: dict[tuple[Any, ...], tuple[float, Any]] = {}
        self._building: dict[tuple[Any, ...], asyncio.Future[Any]] = {}

    async def get(self, key: tuple[Any, ...], build: Callable[[], Awaitable[Any]], ttl: float) -> Any:
        hit = self._done.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        flight = self._building.get(key)
        if flight is None:
            flight = self._building[key] = asyncio.ensure_future(build())
            flight.add_done_callback(lambda f: self._settle(key, f))
        # shielded: one caller going away must not cancel the build the others wait for
        return await asyncio.shield(flight)

    def peek(self, key: tuple[Any, ...], max_age: float) -> Any:
        """A finished answer built at most `max_age` seconds ago, else None. Starts nothing."""
        hit = self._done.get(key)
        return hit[1] if hit and time.monotonic() - hit[0] < max_age else None

    def _settle(self, key: tuple[Any, ...], flight: asyncio.Future[Any]) -> None:
        self._building.pop(key, None)
        if flight.cancelled() or flight.exception() is not None:
            return  # every waiter is given the error; nothing is remembered
        self._done.pop(key, None)
        while len(self._done) >= self.entries:
            self._done.pop(min(self._done, key=lambda k: self._done[k][0]))
        self._done[key] = (time.monotonic(), flight.result())


def _top(values: list[tuple[str, float | None]], limit: int = 20) -> list[dict[str, Any]]:
    acc: dict[str, dict[str, Any]] = {}
    for v, t in values:
        if not v:
            continue
        a = acc.setdefault(v, {"value": v[:512], "count": 0, "first": t, "last": t})
        a["count"] += 1
        if t is not None:
            a["first"] = t if a["first"] is None else min(a["first"], t)
            a["last"] = t if a["last"] is None else max(a["last"], t)
    rows = sorted(acc.values(), key=lambda a: (-a["count"], a["value"]))[:limit]
    return [{**a, "first": iso(a["first"]), "last": iso(a["last"])} for a in rows]


def fingerprints(events: list[Event]) -> dict[str, list[dict[str, Any]]]:
    """Client fingerprints seen for one source. Values are attacker-controlled strings."""
    cols: dict[str, list[tuple[str, float | None]]] = {
        k: [] for k in ("ja4", "ja3", "hassh", "ssh_client", "user_agent", "tls_sni", "mcp_client", "llm_model")
    }
    for e in events:
        t, lt = ts(e), log_type(e)
        if lt == "suricata":
            cols["ja4"].append((as_str(get(e, "tls.ja4")), t))
            cols["ja3"].append((as_str(get(e, "tls.ja3.hash")), t))
            cols["tls_sni"].append((as_str(get(e, "tls.sni")), t))
            cols["hassh"].append((as_str(get(e, "ssh.client.hassh.hash")), t))
            cols["ssh_client"].append((as_str(get(e, "ssh.client.software_version")), t))
            cols["user_agent"].append((as_str(get(e, "http.http_user_agent")), t))
        elif lt == "cowrie":
            cols["hassh"].append((as_str(e.get("hassh")), t))
            if e.get("eventid") == "cowrie.client.version":
                cols["ssh_client"].append((as_str(e.get("version")), t))
        elif lt == "decoy":
            cols["user_agent"].append((as_str(get(e, "user_agent.original")), t))
            name = as_str(get(e, "mcp.client_name"))
            if name:
                cols["mcp_client"].append((f"{name} {as_str(get(e, 'mcp.client_version'))}".strip(), t))
            cols["llm_model"].append((as_str(get(e, "llm.model")), t))
    return {k: _top(v) for k, v in cols.items()}


def timeline(events: list[Event], limit: int = config.TIMELINE_MAX) -> list[dict[str, Any]]:
    return [
        {
            "ts": iso(ts(e)), "log_type": log_type(e), "sensor": as_str(e.get("sensor")), "surface": surface(e),
            "id": event_id(e), "summary": summary(e), "bait": as_str(get(e, "bait.kind")) or None,
            "tags": [as_str(t)[:40] for t in as_list(e.get("tags"))[:8]],
        }
        for e in events[:limit]
    ]  # fmt: skip


class Service:
    def __init__(
        self,
        qw: Quickwit,
        settings: Settings,
        bait_ctx: BaitContext,
        placements: dict[str, dict[str, str]],
        clock: Callable[[], float] = time.time,
        geo: Geo | None = None,
        analyst: Analyst | None = None,
    ) -> None:
        self.analyst = analyst or Analyst("", "", "")
        self.qw, self.settings, self.bait, self.placements, self.clock = qw, settings, bait_ctx, placements, clock
        self.geo = geo or Geo(None, None, ("no geolocation database was opened",))
        self._cache = TtlCache(64)
        self._scores = TtlCache(config.SCORE_CACHE_ENTRIES)
        self._readings = TtlCache(config.EVENT_CACHE_ENTRIES)  # the model's readings of single events
        self._background: set[asyncio.Future[Any]] = set()  # builds nobody waits for (see _ranged)
        self._own: tuple[float, dict[str, tuple[str, ...]]] | None = None  # (learned at, sensor -> own addresses)
        self._own_refresh: asyncio.Future[dict[str, tuple[str, ...]]] | None = None

    # ------------------------------------------------------------------ helpers
    async def _cached(self, key: tuple[Any, ...], build: Callable[[], Awaitable[Any]], ttl: float = config.CACHE_TTL_S) -> Any:
        return await self._cache.get(key, build, ttl)

    def _grid(self, start: int, end: int) -> tuple[int, int, int]:
        """(start, end, grid step). A range that ends now is moved forward onto a grid, so that requests
        a few seconds apart ask for the same range (see config.RANGE_LIVE_S). Step 0: used as given."""
        span = end - start
        if end < int(self.clock()) - config.RANGE_LIVE_S or span < config.RANGE_GRID_MIN_SPAN_S:
            return start, end, 0
        step = min(config.RANGE_GRID_MAX_S, max(config.RANGE_GRID_MIN_S, span // config.RANGE_GRID_PARTS))
        shift = -end % step
        return start + shift, end + shift, step

    def _covered(self, end: int) -> int:
        """The end an answer reports: nothing later than the clock was there to be counted."""
        return min(end, int(self.clock()) + 1)

    async def _ranged(self, kind: str, frm: Any, to: Any, n: int, build: Callable[[int, int, int, float], Awaitable[Any]]) -> Any:
        """The answer of `build(start, end, n, ttl)` for a client's range, from the cache when it can be.
        The client's range is validated here and nowhere further down: the grid may put its end a few
        seconds past what `time_range` accepts."""
        start, end, step = self._grid(*time_range(frm, to, self.clock()))
        ttl = max(config.CACHE_TTL_S, float(step))
        key = (kind, start, end, n)

        def fresh() -> Awaitable[Any]:
            return self._cached(key, lambda: build(start, end, n, ttl), ttl)

        if not step or self._cache.peek(key, ttl) is not None:
            return await fresh()
        # The grid moved since the last answer. If there is one for a grid point just behind, it is served
        # now and the new one is built for the next request (config.RANGE_STALE_S).
        reach = min(config.RANGE_STALE_S, (end - start) // config.RANGE_STALE_PARTS)
        for back in range(step, reach + 1, step):
            earlier = self._cache.peek((kind, start - back, end - back, n), reach + ttl)
            if earlier is not None:
                task = asyncio.ensure_future(fresh())
                self._background.add(task)  # the loop only holds tasks weakly
                task.add_done_callback(self._background.discard)
                task.add_done_callback(lambda t: t.cancelled() or t.exception())  # a failure is the next request's to report
                return earlier
        return await fresh()

    # ------------------------------------------------------------------ the sensors' own addresses
    async def own_addresses(self) -> dict[str, tuple[str, ...]]:
        """sensor -> the addresses that are its own (ownaddr.py). Learned on first use, then again in
        the background every OWN_TTL_S; a failed attempt keeps what was known and is retried soon."""
        if self._own and time.monotonic() - self._own[0] < config.OWN_TTL_S:
            return self._own[1]
        if self._own_refresh is None:
            self._own_refresh = asyncio.ensure_future(self._refresh_own())
        if self._own:
            return self._own[1]  # a little stale, while the refresh runs
        return await asyncio.shield(self._own_refresh)

    async def _refresh_own(self) -> dict[str, tuple[str, ...]]:
        known = self._own[1] if self._own else {}
        try:
            known = await self._learn_own()
            learned = time.monotonic()
        except Exception as e:  # never fatal: the views work without it, as they did before
            if isinstance(e, ApiError):
                log.warning("own addresses not learned: %s %d", e.code, e.status)
            else:
                log.exception("own addresses not learned")
            learned = time.monotonic() - config.OWN_TTL_S + config.CACHE_TTL_S
        finally:
            self._own_refresh = None
        self._own = (learned, known)
        return known

    async def _learn_own(self) -> dict[str, tuple[str, ...]]:
        end = int(self.clock()) + 1
        start = end - config.OWN_LOOKBACK_S
        aggs = {"sensors": {"terms": {"field": "sensor", "size": config.MAX_SENSORS},
                            "aggs": {"dests": {"terms": {"field": "dest_ip", "size": config.OWN_DEST_BUCKETS},
                                               "aggs": {"sources": {"cardinality": {"field": "src_ip"}}}}}}}  # fmt: skip
        recent, month = await asyncio.gather(
            self.qw.search(SURICATA, start=end - config.OWN_RECENT_S, end=end, aggs=aggs),
            self.qw.search(SURICATA, start=start, end=end, aggs=aggs),
        )
        witnesses = ownaddr.witnessed(recent["aggregations"], month["aggregations"])
        for sensor in ownaddr.contested(witnesses):
            log.warning("own addresses of %s not learned: more than %d candidates", sensor, config.OWN_MAX_ADDRESSES)
            del witnesses[sensor]
        if not witnesses:
            return {}
        # cowrie and decoy write addresses in canonical form, Suricata does not always: ask for both spellings
        names = sorted({x for seen in witnesses.values() for a in seen for x in (a, ownaddr.unicast(a)) if x})

        async def honeypot(index: str) -> set[str]:
            d = await self.qw.search(index, query=_ip_clause(names), start=start, end=end,
                                     aggs={"ips": {"terms": {"field": "src_ip", "size": len(names)}}})  # fmt: skip
            return {ip for b in buckets(d["aggregations"], "ips") if (ip := _valid_ip(b.get("key")))}

        async def clients(sensor: str) -> set[str]:
            seen = sorted(witnesses[sensor])
            if len(seen) < 2:
                return set()
            query = f"sensor:{quote(sensor)} AND {_ip_clause(seen)} AND {_ip_clause(seen, 'dest_ip')}"
            aggs = {"ips": {"terms": {"field": "src_ip", "size": len(seen)},
                            "aggs": {"dests": {"terms": {"field": "dest_ip", "size": len(seen)}}}}}  # fmt: skip
            d = await self.qw.search(SURICATA, query=query, start=start, end=end, aggs=aggs)
            return {b["key"] for b in buckets(d["aggregations"], "ips") if b.get("key") in witnesses[sensor]
                    and any(x.get("key") != b["key"] for x in buckets(b, "dests"))}  # fmt: skip

        order = sorted(witnesses)
        cowrie, decoy, *per_sensor = await asyncio.gather(honeypot("deckhead-cowrie"), honeypot("deckhead-decoy"), *(clients(s) for s in order))
        return ownaddr.decide(witnesses, cowrie | decoy, dict(zip(order, per_sensor)))

    async def _each_index(self, fn: Callable[[str], Awaitable[Any]]) -> tuple[dict[str, Any], dict[str, str]]:
        """Run `fn` per index; a failing index is reported, not fatal."""
        res = await asyncio.gather(*(fn(i) for i in INDEXES), return_exceptions=True)
        ok: dict[str, Any] = {}
        errors: dict[str, str] = {}
        for index, r in zip(INDEXES, res):
            if isinstance(r, ApiError):
                errors[index] = r.message
            elif isinstance(r, BaseException):
                raise r
            else:
                ok[index] = r
        return ok, errors

    async def _source_events(
        self, ip: str, start: int, end: int, per_index: int, with_bait: bool, own: str = ""
    ) -> tuple[list[Event], dict[str, int], dict[str, str]]:
        """`own`: the clause of `own_clause`, to leave a sensor's own outbound traffic out (the ranking does)."""
        clause = f"src_ip:{quote(ip)}"

        async def one(index: str) -> tuple[list[Event], int]:
            d = await self.qw.search(index, query=inbound(index, own, clause), start=start, end=end, max_hits=per_index, sort="asc")
            hits = d["hits"]
            if index == "deckhead-decoy" and with_bait and d["num_hits"] > len(hits):
                # Bait events must never fall outside the sample: they carry most of the score.
                extra = await self.qw.search(index, query=f"{clause} AND ({BAIT_QUERY} OR {SERVED_QUERY})",
                                             start=start, end=end, max_hits=per_index, sort="asc")  # fmt: skip
                seen = {as_str(get(h, "event.id")) for h in hits}
                hits = hits + [h for h in extra["hits"] if as_str(get(h, "event.id")) not in seen]
            for h in hits:
                h["_index"] = index
            if index == "deckhead-cowrie" and with_bait and self.bait.needles and d["num_hits"] > len(hits):
                # The same for SSH: a honey login must not fall outside the sample of a noisy source.
                found = await self._cowrie_bait(start, end, clause)
                hits = tripwires.merge_events(hits, (h for h in found["hits"] if tripwires.carries_bait(h, self.bait)))
            return hits, d["num_hits"]

        ok, errors = await self._each_index(one)
        events = sort_events(h for hits, _n in ok.values() for h in hits)
        return events, {i: n for i, (_h, n) in ok.items()}, errors

    async def _cowrie_bait(self, start: int, end: int, clause: str = "") -> dict[str, Any]:
        """Cowrie events that may carry bait, optionally only those matching `clause`.

        Two bounded lookups, merged without repeats:
        - targeted: Quickwit is asked for every needle of the fleet in the fields the resolver
          reads (`tripwires.cowrie_bait_queries`), newest `TRIPWIRE_MAX` per request. Volume cannot
          bury these, but it only finds a needle that is a whole password/username or whole tokens
          of a command line;
        - backstop: the newest `TRIPWIRE_COWRIE_SCAN` login and command events, for the caller to
          resolve client-side. This also finds substrings and upper-cased tokens, inside its window.
        Callers resolve the hits themselves; `ips` are the sources of the targeted matches (only
        without a clause). Never raises: `error` is a message that is safe to show."""
        queries, skipped = tripwires.cowrie_bait_queries(self.bait.needles, config.BAIT_QUERY_CHARS, config.BAIT_QUERY_MAX_REQUESTS)
        scope = f"{clause} AND " if clause else ""
        aggs = None if clause else {"ips": {"terms": {"field": "src_ip", "size": config.MAX_SOURCES}}}
        errors: list[str] = []

        async def targeted(q: str) -> dict[str, Any]:
            try:
                return await self.qw.search("deckhead-cowrie", query=f"{scope}({q})", start=start, end=end,
                                            max_hits=config.TRIPWIRE_MAX, sort="desc", aggs=aggs)  # fmt: skip
            except ApiError as e:
                log.warning("bait token search failed: %s %d", e.code, e.status)  # never e.message
                errors.append(BAIT_SEARCH_FAILED)
                return NO_HITS

        async def scan() -> dict[str, Any]:
            try:
                return await self.qw.search("deckhead-cowrie", query=f"{scope}({COWRIE_TEXT_QUERY})", start=start, end=end,
                                            max_hits=config.TRIPWIRE_COWRIE_SCAN, sort="desc")  # fmt: skip
            except ApiError as e:
                errors.append(e.message)
                return NO_HITS

        newest, *found = await asyncio.gather(scan(), *(targeted(q) for q in queries))
        for d in (newest, *found):
            for h in d["hits"]:
                h["_index"] = "deckhead-cowrie"
        direct = tripwires.merge_events(*(d["hits"] for d in found))
        ips = dict.fromkeys(ip for d in found for b in buckets(d["aggregations"], "ips") if (ip := _valid_ip(b.get("key"))))
        return {
            "hits": tripwires.merge_events(direct, newest["hits"]), "ips": list(ips), "error": errors[0] if errors else None,
            "scan": {"cowrie_candidates": newest["num_hits"], "cowrie_scanned": len(newest["hits"]),
                     "cowrie_targeted": len(direct), "cowrie_targeted_requests": len(queries),
                     "cowrie_targeted_truncated": any(d["num_hits"] > len(d["hits"]) for d in found),
                     "cowrie_needles_skipped": skipped},
        }  # fmt: skip

    async def _serve_stats(self, start: int, end: int) -> dict[str, Any]:
        """Who was served what over the whole range, from aggregations (no hits are fetched)."""
        aggs = {
            "placements": {"terms": {"field": "bait.served", "size": config.TRIPWIRE_PLACEMENTS_MAX},
                           "aggs": {"sources": {"cardinality": {"field": "src_ip"}}, "last": {"max": {"field": "timestamp"}}}},
            "sources": {"cardinality": {"field": "src_ip"}},
        }  # fmt: skip
        d = await self.qw.search("deckhead-decoy", query=SERVED_QUERY, start=start, end=end, aggs=aggs)
        per: dict[str, dict[str, Any]] = {}
        for b in buckets(d["aggregations"], "placements"):
            last, n = metric(b, "last"), metric(b, "sources")
            per[as_str(b.get("key"))[:96]] = {"served": int(b.get("doc_count") or 0), "served_sources": int(n or 0),
                                              "last_served": iso(normalise_epoch(last)) if last is not None else None}  # fmt: skip
        n = metric(d["aggregations"], "sources")
        return {"events": d["num_hits"], "sources": int(n) if n is not None else None, "placements": per}

    # ------------------------------------------------------------------ indexes
    async def indexes(self) -> dict[str, Any]:
        async def one(index: str) -> dict[str, Any]:
            desc, sample = await asyncio.gather(self.qw.describe(index), self.qw.search(index, max_hits=30))
            seen: set[str] = set()
            for h in sample["hits"]:
                flatten_keys(h, out=seen)
            known = fields.KNOWN_FIELDS[index]
            names = list(known) + sorted(f for f in seen if f not in known and config.FIELD_RE.match(f))[:300]
            return {
                "index": index, "log_type": LOG_TYPE_BY_INDEX[index], "ok": True,
                "docs": desc.get("num_published_docs"), "size_bytes": desc.get("size_published_splits"),
                "splits": desc.get("num_published_splits"), "min_timestamp": desc.get("min_timestamp"),
                "max_timestamp": desc.get("max_timestamp"), "fields": names,
                "default_columns": list(fields.DEFAULT_COLUMNS[index]), "facet_fields": list(fields.FACET_FIELDS[index]),
            }  # fmt: skip

        ok, errors = await self._each_index(one)
        out = []
        for index in INDEXES:
            out.append(ok.get(index) or {
                "index": index, "log_type": LOG_TYPE_BY_INDEX[index], "ok": False, "error": errors[index],
                "fields": list(fields.KNOWN_FIELDS[index]), "default_columns": list(fields.DEFAULT_COLUMNS[index]),
                "facet_fields": list(fields.FACET_FIELDS[index]),
            })  # fmt: skip
        a = self.analyst
        return {"indexes": out, "limits": {"max_hits": config.MAX_HITS, "max_offset": config.MAX_OFFSET,
                                           "max_range_s": config.MAX_RANGE_S, "max_query_len": config.MAX_QUERY_LEN,
                                           "max_question_len": config.ASK_TEXT_MAX},
                "analysis": {"enabled": a.enabled, "model": a.model or None, "problem": a.problem or None}}  # fmt: skip

    # ------------------------------------------------------------------ search
    async def _search(self, index: str, query: str, start: int, end: int, limit: int, offset: int, sort: str,
                      extra_aggs: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:  # fmt: skip
        step, interval = pick_interval(end - start)
        aggs = {"over_time": {"date_histogram": {"field": "timestamp", "fixed_interval": interval}}, **(extra_aggs or {})}
        d = await self.qw.search(index, query=query, start=start, end=end, max_hits=limit, offset=offset, sort=sort, aggs=aggs)
        took = d.get("elapsed_time_micros")
        return {
            "index": index, "query": query, "from": start, "to": end, "limit": limit, "offset": offset, "sort": sort,
            "count": d["num_hits"], "took_ms": round(took / 1000, 2) if isinstance(took, (int, float)) else None,
            "hits": d["hits"],
            "histogram": {"interval_s": step, "buckets": _histogram(d["aggregations"], "over_time")},
        }, d["aggregations"]  # fmt: skip

    async def search(self, body: dict[str, Any]) -> dict[str, Any]:
        only_keys(body, {"index", "query", "from", "to", "limit", "offset", "sort"})
        start, end = time_range(body.get("from"), body.get("to"), self.clock())
        out, _aggs = await self._search(
            index_name(body.get("index")), query_string(body.get("query")), start, end,
            integer(body.get("limit"), "limit", 0, config.MAX_HITS, default=50),
            integer(body.get("offset"), "offset", 0, config.MAX_OFFSET, default=0),
            sort_order(body.get("sort")),
        )  # fmt: skip
        return out

    async def facets(self, body: dict[str, Any]) -> dict[str, Any]:
        only_keys(body, {"index", "query", "from", "to", "fields", "size"})
        index, query = index_name(body.get("index")), query_string(body.get("query"))
        start, end = time_range(body.get("from"), body.get("to"), self.clock())
        names = field_list(body.get("fields"))
        size = integer(body.get("size"), "size", 1, config.MAX_FACET_SIZE, default=10)

        async def run(subset: list[str]) -> dict[str, Any]:
            aggs = {f"f{i}": {"terms": {"field": f, "size": size}} for i, f in enumerate(subset)}
            d = await self.qw.search(index, query=query, start=start, end=end, aggs=aggs)
            return {f: {"buckets": _terms(d["aggregations"], f"f{i}")} for i, f in enumerate(subset)}

        try:
            facets = await run(names)
        except ApiError as e:
            if e.status != 400 or len(names) == 1:
                raise
            # One field that is not a fast field fails the whole request: isolate it.
            res = await asyncio.gather(*(run([f]) for f in names), return_exceptions=True)
            facets = {}
            for f, r in zip(names, res):
                if isinstance(r, ApiError):
                    facets[f] = {"buckets": [], "error": r.message}
                elif isinstance(r, BaseException):
                    raise r
                else:
                    facets.update(r)
        return {"index": index, "from": start, "to": end, "facets": facets}

    # ------------------------------------------------------------------ what the analyst asks the model for by hand
    def _model(self) -> Analyst:
        if not self.analyst.enabled:
            raise ApiError(409, "analysis_off", self.analyst.problem or "no analysis endpoint is configured")
        return self.analyst

    @staticmethod
    def _model_error(e: model.AnalysisError) -> ApiError:
        if isinstance(e, model.BusyError):
            return ApiError(429, "analysis_busy", str(e))
        return ApiError(502, "analysis_failed", str(e))

    async def ask(self, body: dict[str, Any]) -> dict[str, Any]:
        """A query for the analyst's question, written by the model (analyst.py). Nothing recorded by a
        sensor is part of the request. The query is run once here, for its count only: one Quickwit
        refuses goes back to the model with the reason, and the analyst is told how much it matches."""
        only_keys(body, {"index", "text", "from", "to"})
        a, index = self._model(), index_name(body.get("index"))
        text = body.get("text")
        if not isinstance(text, str) or not config.ASK_TEXT_MIN <= len(text.strip()) <= config.ASK_TEXT_MAX:
            raise bad(f"text must be {config.ASK_TEXT_MIN} to {config.ASK_TEXT_MAX} characters", "bad_question")
        if any(ord(c) < 32 and c not in "\t\n\r" for c in text):
            raise bad("text contains control characters", "bad_question")
        start, end = time_range(body.get("from"), body.get("to"), self.clock())
        messages, schema = model.build_query_request(text.strip(), index, self.bait.needles)
        began = time.monotonic()

        async def check(content: str) -> dict[str, Any]:
            got = model.parse_query_reply(content)
            now = int(self.clock()) + 1  # a period the question named ends now, as the picker's presets do
            lo, hi = (now - got["range_s"], now) if got["range_s"] else (start, end)
            # the picker's name for it when it has one; any other period is shown as its `from` and `to`
            got["range"] = next((name for name, s in config.ASK_RANGES.items() if s == got["range_s"]), None)
            try:
                d = await self.qw.search(got["index"], query=got["query"], start=lo, end=hi)
            except ApiError as e:
                if e.status != 400:
                    raise
                raise model.ReplyError("Quickwit refused the query: " + model.clean(e.message, 200)) from None
            return {**got, "from": lo, "to": hi, "count": d["num_hits"]}

        try:
            got = await a.ask(messages, schema, "deckhead_query", check, max_tokens=config.ASK_MAX_TOKENS, timeout=config.ASK_TIMEOUT_S)
        except model.AnalysisError as e:
            raise self._model_error(e) from None
        return {**got, "model": a.model, "duration_s": round(time.monotonic() - began, 1)}

    async def analyse_event(self, body: dict[str, Any]) -> dict[str, Any]:
        """The model's reading of one event the analyst is looking at, with what its source did around
        it. The event is the document the browser was given by a search; what is sent of it, and what
        is withheld, is decided here and in analyst.py. A reading is reused for EVENT_CACHE_S."""
        only_keys(body, {"index", "event"})
        self._model()
        index, ev = index_name(body.get("index")), body.get("event")
        if not isinstance(ev, dict) or not ev:
            raise bad("event must be a non-empty JSON object", "bad_event")
        digest = hashlib.sha256(json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        return await self._readings.get((index, digest), lambda: self._analyse_event(index, ev), config.EVENT_CACHE_S)

    async def _analyse_event(self, index: str, ev: Event) -> dict[str, Any]:
        a = self.analyst
        ev = {k: v for k, v in ev.items() if isinstance(k, str) and not k.startswith("_")}
        pairs = leaves(ev)
        if not pairs:
            raise bad("event has no fields", "bad_event")
        ev["_index"] = index
        when, ip = ts(ev), _valid_ip(ev.get("src_ip"))
        before: list[str] = []
        after: list[str] = []
        if ip and when is not None and 0 < when <= self.clock() + config.FUTURE_SLACK_S:
            try:
                ctx = await self._context(ip, when, config.EVENT_CONTEXT)
            except ApiError:
                ctx = None  # the reading is of the event; its surroundings are a help, not a condition
            if ctx:
                mine = summary(ev)
                line = lambda r: f"{r['offset_s']:+.1f}s {r['log_type']} {r['summary']}" + (f" [bait:{r['bait']}]" if r.get("bait") else "")  # noqa: E731
                same = [r for r in ctx["at_events"] if not (r["log_type"] == log_type(ev) and r["summary"] == mine)]
                before = [line(r) for r in ctx["before"]]
                after = [line(r) for r in same[: config.EVENT_CONTEXT] + ctx["after"]]
        used = [u["placement"] + (f"@{u['planted_sensor']}" if u["planted_sensor"] else "") for u in tripwires.collect_uses([ev], self.bait, {})]
        own = sorted({u for ips in (await self.own_addresses()).values() for x in ips if (u := ownaddr.unicast(x))}, key=len, reverse=True)
        loaded, _errors = await asyncio.to_thread(hunts.load_dir, self.settings.hunts_dir)
        saved = [{"id": h.id, "title": h.title} for h in loaded.values()]
        messages, schema, sent = model.build_event_request(index, pairs, before, after, used, saved, self.bait.needles, own)
        began = time.monotonic()

        async def check(content: str) -> dict[str, Any]:
            return model.parse_event_reply(content, [h["id"] for h in saved])

        try:
            got = await a.ask(messages, schema, "deckhead_event", check, max_tokens=config.EVENT_MAX_TOKENS, timeout=config.EVENT_TIMEOUT_S)
        except model.AnalysisError as e:
            raise self._model_error(e) from None
        return {**got, "model": a.model, "generated_at": self.clock(), "duration_s": round(time.monotonic() - began, 1),
                "sent": {"fields": sent, "fields_total": len(pairs), "before": len(before), "after": len(after)}}  # fmt: skip

    # ------------------------------------------------------------------ hunts
    def hunts(self) -> dict[str, Any]:
        loaded, errors = hunts.load_dir(self.settings.hunts_dir)
        return {"hunts": [h.public() for h in loaded.values()], "errors": errors}

    async def run_hunt(self, body: dict[str, Any]) -> dict[str, Any]:
        only_keys(body, {"id", "from", "to", "limit", "offset"})
        hid = body.get("id")
        if not isinstance(hid, str) or not config.HUNT_ID_RE.match(hid):
            raise bad("invalid hunt id", "bad_hunt")
        loaded, _errors = hunts.load_dir(self.settings.hunts_dir)
        hunt = loaded.get(hid)
        if hunt is None:
            raise ApiError(404, "unknown_hunt", "no such hunt")
        start, end = time_range(body.get("from"), body.get("to"), self.clock(), default_s=hunt.window_s)
        aggs: dict[str, Any] = {}
        if hunt.group_by:
            node: dict[str, Any] = {"terms": {"field": hunt.group_by[0], "size": 25}}
            if len(hunt.group_by) > 1:
                node["aggs"] = {"sub": {"terms": {"field": hunt.group_by[1], "size": 10}}}
            aggs["groups"] = node
        out, got = await self._search(
            hunt.index, hunt.query, start, end,
            integer(body.get("limit"), "limit", 0, config.MAX_HITS, default=100),
            integer(body.get("offset"), "offset", 0, config.MAX_OFFSET, default=0), "desc", aggs,
        )  # fmt: skip
        if hunt.group_by:
            out["groups"] = [
                {"value": b.get("key"), "count": int(b.get("doc_count") or 0), "sub": _terms(b, "sub")}
                for b in buckets(got, "groups")
            ]
        if hunt.annotate == "bait":
            for h in out["hits"]:
                h["_index"] = hunt.index
                serves: tripwires.ServeMap = {}
                h["_bait"] = [f"{u['placement']}" + (f"@{u['planted_sensor']}" if u["planted_sensor"] else "")
                              for u in tripwires.collect_uses([h], self.bait, serves)]  # fmt: skip
        out["hunt"] = hunt.public()
        return out

    # ------------------------------------------------------------------ the Overview's signals and their analysis
    async def brief(self) -> dict[str, Any]:
        """The findings worth a look first (brief.py), each with the model's reading of it when there is one.
        Asking for the brief is also what keeps the analysis current: a run starts here when one is due."""
        found = await self._cached(("brief",), self._brief)
        ids = [f["id"] for f in found["findings"]]
        if self.analyst.due(ids):
            self.analyst.start(lambda: self._analysis_input(found))
        return {**found, "findings": [{**f, "analysis": self.analyst.for_finding(f["id"])} for f in found["findings"]],
                "analysis": self.analyst.status()}  # fmt: skip

    async def analyse(self) -> dict[str, Any]:
        """Start a run by hand. Refused while one runs or within ANALYST_RETRY_S of the last start."""
        a = self.analyst
        if not a.enabled:
            raise ApiError(409, "analysis_off", a.problem or "no analysis endpoint is configured")
        if a.running:
            raise ApiError(409, "analysis_running", "an analysis is already running")
        if a.started is not None and self.clock() - a.started < config.ANALYST_RETRY_S:
            raise ApiError(429, "analysis_too_soon", "the last analysis started less than five minutes ago")
        found = await self._cached(("brief",), self._brief)
        if not found["findings"]:
            raise ApiError(409, "nothing_to_analyse", "there are no findings to analyse")
        a.start(lambda: self._analysis_input(found))
        return {"analysis": a.status()}

    async def _brief(self) -> dict[str, Any]:
        errors: dict[str, str] = {}

        async def part(name: str, call: Awaitable[Any]) -> Any:
            try:
                d = await call
            except ApiError as e:
                errors[name] = e.message
                return None
            for index, message in (d.get("errors") or {}).items() if isinstance(d, dict) else ():
                errors.setdefault(index, message)
            return d

        ov, fleet, src, trip, clusters, hl = await asyncio.gather(
            part("overview", self.overview()), part("fleet", self.fleet()), part("sources", self.sources(None, None, config.DEFAULT_SOURCES)),
            part("tripwires", self.tripwires(None, None)), part("clusters", self._ssh_clusters()), self.health(),
        )  # fmt: skip
        titles = {d.id: d.title for d in scoring.SIGNALS.values()}
        findings, total = brief.build(sources=src, tripwires=trip, fleet=fleet, overview=ov, clusters=clusters, signal_titles=titles,
                                      health=hl)  # fmt: skip
        end = int(self.clock()) + 1
        return {"from": end - 86_400, "to": end, "findings": findings, "total": total, "errors": errors}

    async def _ssh_clusters(self) -> list[dict[str, Any]]:
        """The busiest SSH client fingerprints of the last 24 h and how many sources share each: one
        botnet looks like hundreds of unrelated addresses until they are grouped by what they run."""
        end = int(self.clock()) + 1
        top = lambda f: {"terms": {"field": f, "size": 1}}  # noqa: E731
        aggs = {"hassh": {"terms": {"field": "hassh", "size": config.BRIEF_CLUSTERS},
                          "aggs": {"sources": {"cardinality": {"field": "src_ip"}}, "sensors": {"terms": {"field": "sensor", "size": 20}}}}}  # fmt: skip
        d = await self.qw.search("deckhead-cowrie", query="hassh:*", start=end - 86_400, end=end, aggs=aggs)
        out = []
        for b in buckets(d["aggregations"], "hassh"):
            n, hassh = metric(b, "sources"), as_str(b.get("key"))
            if n is None or n < config.BRIEF_CLUSTER_MIN_SOURCES or not re.fullmatch(r"[0-9a-f]{32}", hassh):
                continue
            c: dict[str, Any] = {"hassh": hassh, "sources": int(n), "events": int(b.get("doc_count") or 0),
                                 "sensors": sorted(as_str(s.get("key")) for s in buckets(b, "sensors"))}  # fmt: skip
            # A fingerprint is on the key-exchange event only. What its sources log in with and call themselves
            # is on other events of the same addresses, so it is read from a sample of them.
            ips = await self.qw.search("deckhead-cowrie", query=f'hassh:"{hassh}"', start=end - 86_400, end=end,
                                       aggs={"ips": {"terms": {"field": "src_ip", "size": 50}}})  # fmt: skip
            members = [ip for x in buckets(ips["aggregations"], "ips") if (ip := _valid_ip(x.get("key")))]
            if members:
                common = await self.qw.search("deckhead-cowrie", query=_ip_clause(members), start=end - 86_400, end=end,
                                              aggs={k: top(k) for k in ("username", "password", "version")})  # fmt: skip
                for key in ("username", "password", "version"):
                    value = _terms(common["aggregations"], key)
                    if value and value[0]["value"] not in (None, ""):
                        c[key] = {"value": as_str(value[0]["value"])[:120], "count": value[0]["count"], "sampled": len(members)}
            out.append(c)
        return out

    async def _analysis_input(self, found: dict[str, Any]) -> dict[str, Any]:
        """What the model is given: the findings, and for the first few that are about one source a sample
        of what it did (its first and its latest events, as the one-line summaries the timeline shows)."""
        details: dict[str, list[str]] = {}
        about = [f for f in found["findings"] if f["subject"]["type"] == "source"][: config.ANALYST_DETAIL_SOURCES]

        async def sample(f: dict[str, Any]) -> None:
            try:
                d = await self.source(f["subject"]["value"], None, None)
            except ApiError:
                return
            rows = sorted(d["timeline"], key=lambda r: r["ts"] or "")
            head = config.ANALYST_EVENTS_PER_SOURCE // 3
            picked = rows[:head] + rows[head:][-(config.ANALYST_EVENTS_PER_SOURCE - head):] if len(rows) > config.ANALYST_EVENTS_PER_SOURCE else rows
            details[f["id"]] = [f"{r['ts']} {r['log_type']} {r['summary']}" + (f" [bait:{r['bait']}]" if r.get("bait") else "") for r in picked]

        await asyncio.gather(*(sample(f) for f in about))
        # a sensor's own address can be quoted in what a source sent it (a Host header, a command line)
        own = sorted({u for ips in (await self.own_addresses()).values() for a in ips if (u := ownaddr.unicast(a))}, key=len, reverse=True)
        for key, lines in details.items():
            for a in own:
                lines = [line.replace(a, "[sensor]") for line in lines]
            details[key] = lines
        loaded, _errors = await asyncio.to_thread(hunts.load_dir, self.settings.hunts_dir)
        return {"findings": found["findings"], "details": details, "window": (found["from"], found["to"]),
                "hunts": [{"id": h.id, "title": h.title} for h in loaded.values()], "needles": self.bait.needles}  # fmt: skip

    # ------------------------------------------------------------------ overview and fleet
    async def overview(self) -> dict[str, Any]:
        return await self._cached(("overview",), self._overview)

    async def _overview(self) -> dict[str, Any]:
        end = int(self.clock()) + 1
        start = end - 86_400
        own = own_clause(await self.own_addresses())

        async def one(index: str) -> dict[str, Any]:
            aggs = {
                "over_time": {"date_histogram": {"field": "timestamp", "fixed_interval": "15m"}},
                "sources": {"cardinality": {"field": "src_ip"}},
            }
            # events and the series are everything the sensors logged; a sensor is not one of its own sources
            d, counted = await asyncio.gather(
                self.qw.search(index, start=start, end=end, aggs=aggs),
                self.qw.search(index, query=inbound(index, own), start=start, end=end, aggs={"sources": aggs["sources"]})
                if inbound(index, own) != "*" else asyncio.sleep(0, None),
            )  # fmt: skip
            n = metric((counted or d)["aggregations"], "sources")
            return {"events": d["num_hits"], "sources": int(n) if n is not None else None,
                    "series": _histogram(d["aggregations"], "over_time")}  # fmt: skip

        async def trip() -> int | None:
            try:
                return (await self.qw.search("deckhead-decoy", query=BAIT_QUERY, start=start, end=end))["num_hits"]
            except ApiError:
                return None

        async def served() -> dict[str, Any] | None:
            try:
                d = await self.qw.search("deckhead-decoy", query=SERVED_QUERY, start=start, end=end,
                                         aggs={"sources": {"cardinality": {"field": "src_ip"}}})  # fmt: skip
            except ApiError:
                return None
            n = metric(d["aggregations"], "sources")
            return {"events": d["num_hits"], "sources": int(n) if n is not None else None}

        (ok, errors), hits, bait_served = await asyncio.gather(self._each_index(one), trip(), served())
        return {"from": start, "to": end, "interval_s": 900, "tripwire_hits": hits, "bait_served": bait_served, "errors": errors,
                "indexes": {i: ok.get(i) for i in INDEXES}}  # fmt: skip

    async def fleet(self) -> dict[str, Any]:
        return await self._cached(("fleet",), self._fleet)

    async def _fleet(self) -> dict[str, Any]:
        now = self.clock()
        end = int(now) + 1

        async def one(index: str) -> dict[str, dict[str, Any]]:
            def aggs(with_last: bool) -> dict[str, Any]:
                node: dict[str, Any] = {"terms": {"field": "sensor", "size": config.MAX_SENSORS}}
                if with_last:
                    node["aggs"] = {"last": {"max": {"field": "timestamp"}}}
                return {"sensors": node}

            wide, day, hour = await asyncio.gather(
                self.qw.search(index, start=end - config.FLEET_LOOKBACK_S, end=end, aggs=aggs(True)),
                self.qw.search(index, start=end - 86_400, end=end, aggs=aggs(False)),
                self.qw.search(index, start=end - 3_600, end=end, aggs=aggs(False)),
            )
            out: dict[str, dict[str, Any]] = {}
            for b in buckets(wide["aggregations"], "sensors"):
                last = metric(b, "last")
                out[as_str(b.get("key"))] = {"last": normalise_epoch(last) if last is not None else None, "events_1h": 0, "events_24h": 0}
            for key, d in (("events_24h", day), ("events_1h", hour)):
                for b in buckets(d["aggregations"], "sensors"):
                    out.setdefault(as_str(b.get("key")), {"last": None, "events_1h": 0, "events_24h": 0})[key] = int(b.get("doc_count") or 0)
            return out

        async def outbound() -> dict[str, dict[str, Any]] | None:
            """Per sensor: what it started itself in the last 24 h. None when Suricata cannot be asked."""
            if not own:
                return {}
            aggs = {"sensors": {"terms": {"field": "sensor", "size": config.MAX_SENSORS},
                                "aggs": {"ports": {"terms": {"field": "dest_port", "size": config.OUTBOUND_TOP_PORTS}}}}}  # fmt: skip
            try:
                d = await self.qw.search(SURICATA, query=started_clause(own), start=end - 86_400, end=end, aggs=aggs)
            except ApiError:
                return None
            return {as_str(b.get("key")): {"events_24h": int(b.get("doc_count") or 0),
                                           "top_ports": [{"port": int(p["key"]), "count": int(p.get("doc_count") or 0)}
                                                         for p in buckets(b, "ports") if isinstance(p.get("key"), (int, float))]}
                    for b in buckets(d["aggregations"], "sensors")}  # fmt: skip

        own = await self.own_addresses()
        (ok, errors), sent = await asyncio.gather(self._each_index(one), outbound())
        configured = set(self.settings.sensor_ids)
        seen = {s for per in ok.values() for s in per if config.SENSOR_ID_RE.match(s)}
        rows = []
        for sensor in sorted(configured | seen):
            types: dict[str, Any] = {}
            newest: float | None = None
            for index in INDEXES:
                lt = LOG_TYPE_BY_INDEX[index]
                if index not in ok:
                    types[lt] = {"status": "error"}
                    continue
                rec = ok[index].get(sensor)
                last = rec["last"] if rec else None
                age = round(now - last, 1) if last is not None else None
                status = "no_data" if last is None else "stale" if age is not None and age > config.FLEET_STALE_S else "ok"
                types[lt] = {"status": status, "last": iso(last), "age_s": age,
                             "events_1h": rec["events_1h"] if rec else 0, "events_24h": rec["events_24h"] if rec else 0}  # fmt: skip
                if last is not None:
                    newest = last if newest is None else max(newest, last)
            states = {t["status"] for t in types.values()}
            status = "no_data" if newest is None else "ok" if states == {"ok"} else "degraded"
            # `outbound` is null until the sensor's address is known: "not measured", which is not "none"
            rows.append({"sensor": sensor, "configured": sensor in configured, "status": status,
                         "last": iso(newest), "log_types": types, "own_addresses": list(own.get(sensor, ())),
                         "outbound": (sent.get(sensor) or {"events_24h": 0, "top_ports": []}) if sensor in own and sent is not None else None})  # fmt: skip
        return {"now": int(now), "lookback_s": config.FLEET_LOOKBACK_S, "stale_after_s": config.FLEET_STALE_S,
                "own_min_sources": config.OWN_MIN_SOURCES, "sensors": rows, "errors": errors}  # fmt: skip

    async def health(self) -> dict[str, Any]:
        """Alarm states and sensor fingerprints. One small local file, read on every call: no cache to go stale."""
        return await asyncio.to_thread(health.load, self.settings.health_file, self.settings.sensor_ids, self.clock())

    async def bait_check(self) -> dict[str, Any]:
        return await self._cached(("bait_check",), self._bait_check, config.BAIT_CHECK_TTL_S)

    async def _bait_check(self) -> dict[str, Any]:
        """Do BAIT_SEED and SENSOR_IDS agree with what the sensors log? See `tripwires.bait_check`."""
        fleet = await self.fleet()
        seen = None if len(fleet["errors"]) == len(INDEXES) else [r["sensor"] for r in fleet["sensors"] if r["status"] != "no_data"]
        witness: dict[str, list[int]] | None = None
        if self.bait.needles:
            end = int(self.clock()) + 1
            try:
                d = await self.qw.search("deckhead-decoy", query="bait.used:*", start=end - config.FLEET_LOOKBACK_S, end=end,
                                         max_hits=config.BAIT_CHECK_EVENTS, sort="desc")  # fmt: skip
                witness = tripwires.seed_witness(d["hits"], self.bait, self.settings.sensor_ids)
            except ApiError:
                pass
        return tripwires.bait_check(
            resolution=bool(self.bait.needles), problems=self.settings.sensor_id_problems, configured=self.settings.sensor_ids,
            seen=seen, seen_complete=not fleet["errors"], witness=witness, lookback_s=config.FLEET_LOOKBACK_S)  # fmt: skip

    # ------------------------------------------------------------------ sources
    async def sources(self, frm: Any, to: Any, limit: Any) -> dict[str, Any]:
        n = integer(limit, "limit", 1, config.MAX_SOURCES, default=config.DEFAULT_SOURCES)
        return await self._ranged("sources", frm, to, n, self._sources)

    async def _sources(self, start: int, end: int, limit: int, ttl: float = config.CACHE_TTL_S) -> dict[str, Any]:
        # A sensor's own outbound traffic is left out in the queries, not afterwards: it would take slots of the busiest-N cut.
        own = own_clause(await self.own_addresses())

        async def one(index: str) -> list[dict[str, Any]]:
            aggs = {"ips": {"terms": {"field": "src_ip", "size": config.MAX_SOURCES * 2},
                            "aggs": {"sensors": {"terms": {"field": "sensor", "size": 20}}}}}  # fmt: skip
            return buckets((await self.qw.search(index, query=inbound(index, own), start=start, end=end, aggs=aggs))["aggregations"], "ips")

        async def baited() -> list[str]:
            try:
                d = await self.qw.search("deckhead-decoy", query=BAIT_QUERY, start=start, end=end,
                                         aggs={"ips": {"terms": {"field": "src_ip", "size": config.MAX_SOURCES}}})  # fmt: skip
            except ApiError:
                return []
            return [ip for b in buckets(d["aggregations"], "ips") if (ip := _valid_ip(b.get("key")))]

        async def baited_ssh() -> list[str]:
            """Sources whose SSH logins or commands carry bait: cowrie events have no bait fields to query."""
            if not self.bait.needles:
                return []
            found = await self._cowrie_bait(start, end)
            resolved = [ip for h in found["hits"] if tripwires.carries_bait(h, self.bait) and (ip := _valid_ip(h.get("src_ip")))]
            return list(dict.fromkeys(resolved + found["ips"]))

        (ok, errors), decoy_ips, ssh_ips = await asyncio.gather(self._each_index(one), baited(), baited_ssh())
        # Serve-only sources are deliberately not promoted: scanners are served bait all day.
        # interleaved, so neither kind of bait use can crowd the other out of the cap
        mixed = (ip for pair in itertools.zip_longest(decoy_ips, ssh_ips) for ip in pair if ip)
        bait_ips = list(dict.fromkeys(mixed))[: config.MAX_SOURCES]
        acc: dict[str, dict[str, Any]] = {}

        def count(index: str, bs: list[dict[str, Any]]) -> None:
            for b in bs:
                ip = _valid_ip(b.get("key"))
                if ip is None:
                    continue
                a = acc.setdefault(ip, {"src_ip": ip, "events": 0, "events_by_log_type": {}, "sensors": set()})
                n = int(b.get("doc_count") or 0)
                a["events"] += n - a["events_by_log_type"].get(LOG_TYPE_BY_INDEX[index], 0)
                a["events_by_log_type"][LOG_TYPE_BY_INDEX[index]] = n
                a["sensors"].update(as_str(s.get("key")) for s in buckets(b, "sensors"))

        for index, bs in ok.items():
            count(index, bs)
        quiet = [ip for ip in bait_ips if ip not in acc or len(acc[ip]["events_by_log_type"]) < len(ok)]
        if quiet:
            # A bait user can be below every index's busiest-N cut (or below it in some): count it by name.
            async def named(index: str) -> list[dict[str, Any]]:
                aggs = {"ips": {"terms": {"field": "src_ip", "size": len(quiet)},
                                "aggs": {"sensors": {"terms": {"field": "sensor", "size": 20}}}}}  # fmt: skip
                d = await self.qw.search(index, query=inbound(index, own, _ip_clause(quiet)), start=start, end=end, aggs=aggs)
                return buckets(d["aggregations"], "ips")

            more, more_errors = await self._each_index(named)
            errors.update(more_errors)
            for index, bs in more.items():
                count(index, bs)
        by_volume = sorted(acc, key=lambda ip: -acc[ip]["events"])[:limit]
        # Agents are often low-volume: anything that touched bait is ranked regardless of volume.
        candidates = list(dict.fromkeys([ip for ip in bait_ips if ip in acc] + by_volume))[: config.MAX_SOURCES]
        bait_set = set(bait_ips)

        async def scored(ip: str, with_bait: bool) -> dict[str, Any]:
            evs, _counts, errs = await self._source_events(ip, start, end, config.SOURCE_EVENTS_PER_INDEX, with_bait, own)
            res = scoring.score_source(evs, self.bait)
            return {
                "protocols": sorted({protocol(e) for e in evs}),
                "first_seen": res["features"]["first_seen"], "last_seen": res["features"]["last_seen"],
                "score": res["score"], "band": res["band"],
                "signals": [{"id": s["id"], "points": s["points"], "class": s["class"]} for s in res["signals"]],
                "analysed": len(evs), "partial": bool(errs),
            }  # fmt: skip

        async def score(ip: str) -> dict[str, Any]:
            # Scoring a source is the expensive part (it fetches its events) and does not depend on `limit`:
            # the Overview's 25 and the 50 of the Sources view and the map share it.
            with_bait = ip in bait_set
            r = await self._scores.get((ip, start, end, with_bait, own), lambda: scored(ip, with_bait), ttl)
            a = acc[ip]
            return {
                "src_ip": ip, "events": a["events"], "events_by_log_type": a["events_by_log_type"],
                "sensors": sorted(a["sensors"]), **{k: r[k] for k in ("protocols", "first_seen", "last_seen", "score", "band", "signals")},
                "sampled": r["analysed"] < a["events"], "partial": r["partial"],
            }  # fmt: skip

        rows = list(await asyncio.gather(*(score(ip) for ip in candidates)))
        rows.sort(key=lambda r: (-r["score"], -r["events"], r["src_ip"]))
        return {"from": start, "to": self._covered(end), "sources": rows, "distinct_listed": len(acc), "errors": errors,
                "bait_resolution": bool(self.bait.tokens), "bands": [{"min": lo, "band": b} for lo, b in scoring.BANDS]}  # fmt: skip

    async def source(self, ip: Any, frm: Any, to: Any) -> dict[str, Any]:
        addr = ip_address(ip)
        start, end = time_range(frm, to, self.clock())
        return await self._cached(("source", addr, start, end), lambda: self._source(addr, start, end))

    async def _source(self, ip: str, start: int, end: int) -> dict[str, Any]:
        # Asked for by address, a sensor's own traffic is shown in full; `own_address_of` says what it is.
        (evs, counts, errors), own = await asyncio.gather(
            self._source_events(ip, start, end, config.DETAIL_EVENTS_PER_INDEX, True), self.own_addresses())
        res = scoring.score_source(evs, self.bait)
        # Serves that happened before the window still explain a use inside it.
        try:
            earlier = (await self.qw.search(
                "deckhead-decoy", query=f"src_ip:{quote(ip)} AND {SERVED_QUERY}", start=max(0, start - config.SERVE_LOOKBACK_S),
                end=start, max_hits=config.MAX_HITS, sort="asc"))["hits"] if start > 0 else []  # fmt: skip
        except ApiError:
            earlier = []
        for h in earlier:
            h["_index"] = "deckhead-decoy"
        serves = tripwires.collect_serves(earlier + evs)
        return {
            "src_ip": ip, "from": start, "to": end, "counts": counts, "errors": errors,
            "own_address_of": sorted(s for s, ips in own.items() if ip in {ownaddr.unicast(a) for a in ips}),
            "analysed_events": len(evs), "truncated": any(n > config.DETAIL_EVENTS_PER_INDEX for n in counts.values()),
            **res,
            "timeline": timeline(evs), "timeline_truncated": len(evs) > config.TIMELINE_MAX,
            "fingerprints": fingerprints(evs),
            "bait": {"resolution": bool(self.bait.tokens), "served": tripwires.served_summary(evs, self.placements),
                     "used": tripwires.collect_uses(evs, self.bait, serves)[:200]},
        }  # fmt: skip

    # ------------------------------------------------------------------ the daily report
    async def report(self, date: Any) -> dict[str, Any]:
        """One UTC day's agent-likely sources as report.py allows them to be shared, with the same
        report as Markdown. The last finished day when no date is given."""
        day, start, end, complete = utc_day(date, self.clock())
        ttl = config.REPORT_TTL_S if complete else config.REPORT_LIVE_TTL_S
        return await self._cached(("report", day, complete), lambda: self._report(day, start, end, complete), ttl)

    async def _report(self, day: str, start: int, end: int, complete: bool) -> dict[str, Any]:
        own = await self.own_addresses()
        clause = own_clause(own)

        async def total(index: str) -> dict[str, Any]:
            d = await self.qw.search(index, query=inbound(index, clause), start=start, end=end, aggs={"sources": {"cardinality": {"field": "src_ip"}}})
            n = metric(d["aggregations"], "sources")
            return {"events": d["num_hits"], "sources": int(n) if n is not None else None}

        (totals, errors), ranked = await asyncio.gather(self._each_index(total), self._sources(start, end, config.MAX_SOURCES, config.REPORT_TTL_S))
        errors = {**errors, **ranked["errors"]}
        # Everything the ranking called strong or likely is looked at in full; the report lists what still is.
        wanted = [r["src_ip"] for r in ranked["sources"] if r["band"] in report.BANDS]
        hidden = sorted({u for ips in own.values() for a in ips if (u := ownaddr.unicast(a))}, key=len, reverse=True)

        async def entry(ip: str) -> dict[str, Any] | None:
            try:
                d = await self._cached(("source", ip, start, end), lambda: self._source(ip, start, end))
            except ApiError as e:
                errors.setdefault("sources", e.message)
                return None
            if d["own_address_of"]:
                return None  # a sensor's own address is not a source, and naming it would place the sensor
            return report.source_entry(d, self.geo.lookup(ip), self.bait.needles, hidden)

        entries = [e for e in await asyncio.gather(*(entry(ip) for ip in wanted)) if e]
        out = report.build(
            date=day, window=(start, start + 86_400), complete=complete, generated_at=iso(self.clock()) or "",
            sensors=len(self.settings.sensor_ids), totals={LOG_TYPE_BY_INDEX[i]: totals[i] for i in INDEXES if i in totals},
            ranked=ranked, entries=entries, geo=self.geo.info(), errors=errors)  # fmt: skip
        return {**out, "markdown": report.markdown(out)}

    # ------------------------------------------------------------------ what a source did around one moment
    async def context(self, ip: Any, at: Any, n: Any) -> dict[str, Any]:
        addr = ip_address(ip)
        when = parse_ts(at) if isinstance(at, str) and len(at) <= 40 else None
        if when is None or not 0 < when <= self.clock() + config.FUTURE_SLACK_S:
            raise bad("at must be a timestamp that is not in the future")
        count = integer(n, "n", 1, config.CONTEXT_MAX, default=config.CONTEXT_DEFAULT)
        return await self._cached(("context", addr, when, count), lambda: self._context(addr, when, count))

    async def _context(self, ip: str, when: float, n: int) -> dict[str, Any]:
        """The `n` events of one source before and after `when`, from all three logs. Asked for by
        address, like the source page, so nothing is left out."""
        clause, second, span = f"src_ip:{quote(ip)}", int(when), config.CONTEXT_WINDOW_S
        # Whole seconds are all Quickwit bounds by, so both sides read the second of the event itself
        # and the split is made here. The margin keeps a busy second from crowding out its neighbours.
        fetch = min(config.MAX_HITS, n + 50)

        async def one(index: str) -> list[Event]:
            before, after = await asyncio.gather(
                self.qw.search(index, query=clause, start=max(0, second - span), end=second + 1, max_hits=fetch, sort="desc"),
                self.qw.search(index, query=clause, start=second, end=second + span + 1, max_hits=fetch, sort="asc"))
            hits = before["hits"] + after["hits"]
            for h in hits:
                h["_index"] = index
            return hits

        ok, errors = await self._each_index(one)
        events = sort_events(tripwires.merge_events(*ok.values()))
        eps = 0.0006  # the caller's timestamp went through millisecond text
        earlier = [e for e in events if (ts(e) or 0.0) < when - eps]
        later = [e for e in events if (ts(e) or 0.0) > when + eps]
        same = [e for e in events if abs((ts(e) or 0.0) - when) <= eps]

        def rows(evs: list[Event]) -> list[dict[str, Any]]:
            return [{**r, "offset_s": round((ts(e) or when) - when, 3)} for r, e in zip(timeline(evs), evs)]

        return {
            "src_ip": ip, "at": iso(when), "n": n, "window_s": span, "errors": errors,
            "before": rows(earlier[-n:]), "at_events": rows(same[: config.CONTEXT_MAX]), "after": rows(later[:n]),
            "more_before": len(earlier) > n, "more_after": len(later) > n,
        }

    # ------------------------------------------------------------------ traffic map
    async def map(self, frm: Any, to: Any, limit: Any) -> dict[str, Any]:
        n = integer(limit, "limit", 1, config.MAP_MAX_ASNS, default=config.MAP_DEFAULT_ASNS)
        return await self._ranged("map", frm, to, n, self._map)

    async def _map(self, start: int, end: int, asn_limit: int, ttl: float = config.CACHE_TTL_S) -> dict[str, Any]:
        """Where the traffic came from, by country and network. Three aggregation requests (one per
        index), no hits fetched; addresses are looked up in the local databases, never sent anywhere."""
        cap = config.MAP_MAX_SOURCES
        per_sensor = {"sensors": {"terms": {"field": "sensor", "size": config.MAP_SENSORS_PER_SOURCE}}}
        # without the sensors' own outbound traffic: a sensor is where flows end, never a source of its own
        own = own_clause(await self.own_addresses())

        async def one(index: str) -> dict[str, Any]:
            aggs = {"ips": {"terms": {"field": "src_ip", "size": cap}, "aggs": per_sensor},
                    "sensors": {"terms": {"field": "sensor", "size": config.MAX_SENSORS}}}  # fmt: skip
            return (await self.qw.search(index, query=inbound(index, own), start=start, end=end, aggs=aggs))["aggregations"]

        async def ranked() -> dict[str, Any] | ApiError | None:
            """The same scoring the Sources view shows for this range (and its cache entry)."""
            if not self.geo.available:
                return None  # nothing to colour
            try:  # the range was validated (and put on the grid) by `map`: not again, it would not be the same range
                return await self._cached(("sources", start, end, config.MAX_SOURCES),
                                          lambda: self._sources(start, end, config.MAX_SOURCES, ttl), ttl)  # fmt: skip
            except ApiError as e:
                return e

        (ok, errors), ranking = await asyncio.gather(self._each_index(one), ranked())
        counts: dict[str, trafficmap.Counts] = {}

        def take(index: str, bs: list[dict[str, Any]]) -> None:
            """Sets (never adds to) what `index` saw of each address in `bs`."""
            got: dict[str, tuple[int, dict[str, int]]] = {}
            for b in bs:
                ip = _valid_ip(b.get("key"))
                if ip is None:
                    continue
                n, sensors = got.get(ip, (0, {}))
                for x in buckets(b, "sensors"):
                    sid = as_str(x.get("key"))
                    if config.SENSOR_ID_RE.match(sid):
                        sensors[sid] = sensors.get(sid, 0) + int(x.get("doc_count") or 0)
                got[ip] = (n + int(b.get("doc_count") or 0), sensors)
            for ip, rec in got.items():
                counts.setdefault(ip, {})[index] = rec

        truncated = False
        sensor_events: dict[str, int] = {}
        for index, aggs in ok.items():
            bs = buckets(aggs, "ips")
            take(index, bs)
            other = aggs["ips"].get("sum_other_doc_count") if isinstance(aggs.get("ips"), dict) else None
            truncated = truncated or (other > 0 if isinstance(other, int) and not isinstance(other, bool) else len(bs) >= cap)
            for b in buckets(aggs, "sensors"):
                sid = as_str(b.get("key"))
                sensor_events[sid] = sensor_events.get(sid, 0) + int(b.get("doc_count") or 0)

        scored: dict[str, tuple[str, int]] = {}
        if isinstance(ranking, ApiError):
            errors.setdefault("scoring", ranking.message)
        elif ranking is not None:
            scored = {r["src_ip"]: (r["band"], r["score"]) for r in ranking["sources"]}
            for index, message in ranking["errors"].items():
                errors.setdefault(index, message)
        if truncated and scored:
            # A scored source is often quiet: below the busiest-N cut it would vanish from the map. Count those by name.
            names = list(scored)

            async def named(index: str) -> list[dict[str, Any]]:
                aggs = {"ips": {"terms": {"field": "src_ip", "size": len(names)}, "aggs": per_sensor}}
                d = await self.qw.search(index, query=inbound(index, own, _ip_clause(names)), start=start, end=end, aggs=aggs)
                return buckets(d["aggregations"], "ips")

            more, more_errors = await self._each_index(named)
            for index, message in more_errors.items():
                errors.setdefault(index, message)
            for index, bs in more.items():
                take(index, bs)

        # a few thousand lookups in pure Python: off the event loop
        shaped = await asyncio.to_thread(trafficmap.build, counts, scored, self.geo, asn_limit)
        if self.geo.message:
            errors["geo"] = self.geo.message
        return {"from": start, "to": self._covered(end), "sensors": trafficmap.sensors(self.settings.sensor_ids, sensor_events),
                **{k: shaped[k] for k in ("nodes", "asns", "unlocated")}, "truncated": truncated, "totals": shaped["totals"],
                "geo_db": self.geo.info(), "errors": errors}  # fmt: skip

    # ------------------------------------------------------------------ tripwires
    async def tripwires(self, frm: Any, to: Any) -> dict[str, Any]:
        start, end = time_range(frm, to, self.clock())
        return await self._cached(("tripwires", start, end), lambda: self._tripwires(start, end))

    async def _tripwires(self, start: int, end: int) -> dict[str, Any]:
        errors: dict[str, str] = {}

        async def fetch(query: str, limit: int, lo: int = start, hi: int = end) -> dict[str, Any]:
            try:
                d = await self.qw.search("deckhead-decoy", query=query, start=lo, end=hi, max_hits=limit, sort="desc")
            except ApiError as e:
                errors["deckhead-decoy"] = e.message
                return NO_HITS
            for h in d["hits"]:
                h["_index"] = "deckhead-decoy"
            return d

        async def serve_stats() -> dict[str, Any]:
            try:
                return await self._serve_stats(start, end)
            except ApiError as e:
                errors["deckhead-decoy"] = e.message
                return {"events": None, "sources": None, "placements": {}}

        scan_cowrie = bool(self.bait.needles)
        no_cowrie = {"hits": [], "error": None, "scan": {"cowrie_candidates": 0, "cowrie_scanned": 0, "cowrie_targeted": 0,
                                                         "cowrie_targeted_requests": 0, "cowrie_targeted_truncated": False,
                                                         "cowrie_needles_skipped": 0}}  # fmt: skip
        decoy, cowrie, stats, check = await asyncio.gather(
            fetch(BAIT_QUERY, config.TRIPWIRE_MAX),
            self._cowrie_bait(start, end) if scan_cowrie else asyncio.sleep(0, no_cowrie),
            serve_stats(), self.bait_check(),
        )  # fmt: skip
        if cowrie["error"]:
            errors["deckhead-cowrie"] = cowrie["error"]
        used = decoy["hits"] + cowrie["hits"]
        rows = tripwires.collect_uses(used, self.bait, {})
        ips = list(dict.fromkeys(ip for r in rows if (ip := _valid_ip(r["src_ip"]))))[: config.SERVE_LOOKUP_IPS]
        if ips:
            # second pass with the serve map; the first only found which sources to look up
            query = f"{SERVED_QUERY} AND {_ip_clause(ips)}"
            served, lookback = await asyncio.gather(
                fetch(query, config.MAX_HITS),
                fetch(query, config.MAX_HITS, max(0, start - config.SERVE_LOOKBACK_S), start) if start > 0 else asyncio.sleep(0, NO_HITS),
            )
            rows = tripwires.collect_uses(used, self.bait, tripwires.collect_serves(served["hits"] + lookback["hits"]))
        return {
            "from": start, "to": end, "rows": rows[: config.TRIPWIRE_MAX], "errors": errors,
            **tripwires.breakdown(rows, stats["placements"], self.placements),
            "funnel": {"served_events": stats["events"], "served_sources": stats["sources"],
                       "uses": len(rows), "use_sources": len({r["src_ip"] for r in rows})},
            "placements": [{"placement": n, **p} for n, p in sorted(self.placements.items())],
            "scan": {"decoy_matched": decoy["num_hits"], "decoy_fetched": len(decoy["hits"]), **cowrie["scan"],
                     "bait_resolution": scan_cowrie},
            "bait_check": check,
        }  # fmt: skip
