"""Bait uptake: who was served which placement and who used it. Pure functions, no I/O."""

from __future__ import annotations

import base64
import binascii
from typing import Any, Iterable, Sequence
from urllib.parse import unquote_plus

from .events import Event, as_list, as_str, event_id, get, iso, log_type, summary, surface, ts
from .scoring import BaitContext, cowrie_bait_text
from .validation import quote

ServeMap = dict[tuple[str, str], list[tuple[float, str, str]]]  # (src_ip, placement) -> [(time, sensor, surface)]

# The cowrie fields `cowrie_bait_text` reads, i.e. everywhere the resolver looks. In the index
# `password` and `username` are raw (a phrase is an exact, case-sensitive whole-value match) and
# `input` is tokenized with positions (a phrase matches the needle as whole tokens, any case).
COWRIE_BAIT_FIELDS = ("password", "username", "input")


def cowrie_bait_queries(needles: Sequence[str], max_chars: int, max_queries: int) -> tuple[list[str], int]:
    """Quickwit queries that together ask for any needle in any bait-carrying cowrie field.

    Returns (queries, needles left out). Each query is an OR of `field:"needle"` phrases no longer
    than `max_chars`; at most `max_queries` are built, in needle order. The queries are made of
    seed-derived values: send them to Quickwit only, never log or return them.
    """
    queries: list[str] = []
    parts: list[str] = []
    size = 0
    for i, needle in enumerate(needles):
        clause = " OR ".join(f"{f}:{quote(needle)}" for f in COWRIE_BAIT_FIELDS)
        if parts and size + len(clause) + 4 > max_chars:
            queries.append(" OR ".join(parts))
            parts, size = [], 0
        if len(queries) >= max_queries:
            return queries, len(needles) - i
        parts.append(clause)
        size += len(clause) + 4
    if parts:
        queries.append(" OR ".join(parts))
    return queries, 0


def event_key(e: Event) -> tuple[str, ...]:
    """Identity of an event for de-duplication. Cowrie events have no id of their own (`session`
    is shared by every event of a connection), so theirs is the session plus what happened when."""
    if log_type(e) == "cowrie":
        return ("cowrie", as_str(e.get("uuid")), as_str(e.get("session")), as_str(e.get("timestamp")),
                as_str(e.get("eventid")), cowrie_bait_text(e))  # fmt: skip
    return (log_type(e), event_id(e), "" if event_id(e) else as_str(e.get("timestamp")))


def merge_events(*groups: Iterable[Event]) -> list[Event]:
    """Concatenation without repeats, first occurrence kept."""
    out: dict[tuple[str, ...], Event] = {}
    for group in groups:
        for e in group:
            out.setdefault(event_key(e), e)
    return list(out.values())


def carries_bait(e: Event, ctx: BaitContext) -> bool:
    return bool(_uses_of(e, ctx))


def collect_serves(events: Iterable[Event]) -> ServeMap:
    out: ServeMap = {}
    for e in events:
        t = ts(e)
        if t is None or log_type(e) != "decoy":
            continue
        for p in as_list(get(e, "bait.served")):
            out.setdefault((as_str(e.get("src_ip")), as_str(p)), []).append((t, as_str(e.get("sensor")), surface(e)))
    for v in out.values():
        v.sort()
    return out


def _uses_of(e: Event, ctx: BaitContext) -> list[tuple[str, str, str]]:
    """(kind, placement, planted_sensor) for every bait token an event carries."""
    if log_type(e) == "decoy":
        kind = as_str(get(e, "bait.kind")) or "unknown"
        return [(kind, as_str(p), "") for p in as_list(get(e, "bait.used"))]
    if log_type(e) == "cowrie":
        text = cowrie_bait_text(e)
        if not text:
            return []
        kind = "credential_use" if as_str(e.get("eventid")).startswith("cowrie.login.") else "token_in_command"
        return [(kind, placement, sensor_id) for sensor_id, placement in ctx.resolve(text)]
    return []


def collect_uses(events: Iterable[Event], ctx: BaitContext, serves: ServeMap) -> list[dict[str, Any]]:
    """One row per (event, placement) use, newest first, with serve-to-use latency where the serve
    to the same source is known."""
    rows: list[dict[str, Any]] = []
    for e in events:
        t = ts(e)
        if t is None:
            continue
        ip = as_str(e.get("src_ip"))
        used_on = surface(e)
        for kind, placement, planted_sensor in _uses_of(e, ctx):
            prior = [s for s in serves.get((ip, placement), ()) if s[0] <= t]
            served = prior[-1] if prior else None
            # Where this source read it when the serve is known, else the placement's nominal surface.
            planted_on = served[2] if served else ctx.surfaces.get(placement, "")
            rows.append({
                "ts": iso(t), "src_ip": ip, "sensor": as_str(e.get("sensor")), "log_type": log_type(e),
                "id": event_id(e), "kind": kind, "placement": placement, "planted_surface": planted_on,
                "planted_sensor": planted_sensor or (served[1] if served else ""), "used_on": used_on,
                "pivot": bool(planted_on) and planted_on != used_on,
                "serve_ts": iso(served[0]) if served else None,
                "latency_s": round(t - served[0], 3) if served else None,
                "summary": summary(e),
            })  # fmt: skip
    rows.sort(key=lambda r: r["ts"] or "", reverse=True)
    return rows


def served_summary(events: Iterable[Event], placements: dict[str, dict[str, str]]) -> list[dict[str, Any]]:
    acc: dict[str, dict[str, Any]] = {}
    for e in events:
        t = ts(e)
        if t is None or log_type(e) != "decoy":
            continue
        for p in as_list(get(e, "bait.served")):
            name = as_str(p)
            a = acc.setdefault(name, {"placement": name, "count": 0, "first": t, "last": t, "sensors": set()})
            a["count"] += 1
            a["first"], a["last"] = min(a["first"], t), max(a["last"], t)
            a["sensors"].add(as_str(e.get("sensor")))
    out = []
    for name, a in sorted(acc.items()):
        meta = placements.get(name, {})
        out.append({**a, "first": iso(a["first"]), "last": iso(a["last"]), "sensors": sorted(a["sensors"]),
                    "surface": meta.get("surface", ""), "kind": meta.get("kind", "")})  # fmt: skip
    return out


def breakdown(rows: list[dict[str, Any]], serves: dict[str, dict[str, Any]] | None = None,
              placements: dict[str, dict[str, str]] | None = None) -> dict[str, list[dict[str, Any]]]:  # fmt: skip
    """Per-placement and per-kind totals. `serves` is placement -> {served, served_sources,
    last_served} for the whole range; with `placements` (the manifest) every known placement gets a
    row, so "never served", "served but not used" and "used" are three different rows."""
    serves, known = serves or {}, placements or {}
    by_placement: dict[str, dict[str, Any]] = {}
    by_kind: dict[str, int] = {}
    for r in rows:
        p = by_placement.setdefault(r["placement"], {"placement": r["placement"], "surface": r["planted_surface"],
                                                     "uses": 0, "sources": set(), "pivots": 0, "latencies": []})  # fmt: skip
        p["uses"] += 1
        p["sources"].add(r["src_ip"])
        p["pivots"] += int(r["pivot"])
        if r["latency_s"] is not None:
            p["latencies"].append(r["latency_s"])
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
    for name in [n for n in (*known, *serves) if n not in by_placement]:
        by_placement[name] = {"placement": name, "surface": known.get(name, {}).get("surface", ""),
                              "uses": 0, "sources": set(), "pivots": 0, "latencies": []}  # fmt: skip
    out = []
    for p in by_placement.values():
        lat = sorted(p.pop("latencies"))
        sv = serves.get(p["placement"], {})
        out.append({**p, "sources": len(p["sources"]), "median_latency_s": lat[len(lat) // 2] if lat else None,
                    "served": int(sv.get("served") or 0), "served_sources": int(sv.get("served_sources") or 0),
                    "last_served": sv.get("last_served"), "known": p["placement"] in known})  # fmt: skip
    # used placements first, then the ones most often served
    out.sort(key=lambda x: (x["uses"] == 0, -x["uses"], -x["served"], x["placement"]))
    return {"by_placement": out,
            "by_kind": [{"kind": k, "uses": n} for k, n in sorted(by_kind.items(), key=lambda x: -x[1])]}  # fmt: skip


# ---------------------------------------------------------------------------------------------
# Self-check: does this console's seed and sensor list agree with what the sensors log?
# ---------------------------------------------------------------------------------------------
def decoy_request_text(e: Event) -> str:
    """The request text a decoy event logged, in the forms the sensor scanned for bait. The decoy
    leaves its own bait unredacted, so a token it tagged in `bait.used` is normally in here."""
    parts = [as_str(get(e, k)) for k in ("url.original", "url.path", "url.query", "http.request.body", "tcp.first_bytes")]
    headers = get(e, "http.request.headers")
    values = dict(headers) if isinstance(headers, dict) else {}
    values.update({k.removeprefix("http.request.headers."): v for k, v in e.items() if k.startswith("http.request.headers.")})
    parts += [as_str(v) for v in values.values()]
    scheme, _, credential = as_str(values.get("authorization")).strip().partition(" ")
    if scheme.lower() == "basic":
        try:
            parts.append(base64.b64decode(credential.strip() + "=" * (-len(credential.strip()) % 4)).decode("utf-8", "replace"))
        except (ValueError, binascii.Error):
            pass
    text = "\n".join(p for p in parts if p)
    return text + "\n" + unquote_plus(text) if "%" in text or "+" in text else text


def seed_witness(events: Iterable[Event], ctx: BaitContext, configured: Iterable[str]) -> dict[str, list[int]]:
    """sensor -> [confirmed, unresolved] over decoy events the sensor tagged with `bait.used`.

    An event is a witness when its logged request still shows the token: the console, deriving from
    its own seed and that sensor id, must then resolve the same placement the sensor reported.
    Events that cannot show it (a JWT merely signed with a bait secret, a body cut at the log cap)
    are not counted either way."""
    sensors = set(configured)
    out: dict[str, list[int]] = {}
    for e in events:
        sensor = as_str(e.get("sensor"))
        used = {as_str(p) for p in as_list(get(e, "bait.used"))}
        if sensor not in sensors or not used:
            continue
        found = {p for sid, p in ctx.resolve(decoy_request_text(e)) if sid == sensor}
        if found & used:
            out.setdefault(sensor, [0, 0])[0] += 1
        elif not get(e, "http.request.body_truncated") and get(e, "jwt.alg") is None:
            out.setdefault(sensor, [0, 0])[1] += 1
    return out


def _names(ids: Iterable[str], limit: int = 5) -> str:
    ids = sorted(ids)
    return ", ".join(ids[:limit]) + (f" and {len(ids) - limit} more" if len(ids) > limit else "")


def bait_check(*, resolution: bool, problems: Sequence[str], configured: Sequence[str], seen: Iterable[str] | None,
               seen_complete: bool, witness: dict[str, list[int]] | None, lookback_s: int) -> dict[str, Any]:  # fmt: skip
    """ok | warn | unknown, with the reasons. `seen` is every sensor id found in events over the
    lookback (None: could not be read), `witness` the result of `seed_witness` (None: not read).
    Messages name sensor ids and counts only; nothing derived from the seed."""
    messages = list(problems)
    warn = bool(problems)
    days = max(1, lookback_s // 86_400)
    ids = "unknown"
    if seen is None:
        messages.append("Sensor ids not checked: Quickwit did not answer.")
    elif not (seen_set := set(seen)):
        messages.append(f"Sensor ids not checked: no events from any sensor in the last {days} d.")
    else:
        unseen = set(configured) - seen_set if seen_complete else set()
        extra = seen_set - set(configured)
        if unseen:
            messages.append(f"In SENSOR_IDS but no events in the last {days} d: {_names(unseen)}. "
                            "Tokens planted by a sensor that logs under another id will not resolve.")  # fmt: skip
        if extra:
            messages.append(f"Sending events but not in SENSOR_IDS: {_names(extra)}. Their SSH bait cannot be resolved.")
        ids = "warn" if unseen or extra else "ok" if seen_complete else "unknown"
    seed = "unknown"
    if not resolution:
        messages.append("Token resolution is off (BAIT_SEED or SENSOR_IDS not set): the seed cannot be checked.")
    elif witness is None:
        messages.append("Seed not checked: Quickwit did not answer.")
    else:
        bad = {s: n[1] for s, n in witness.items() if n[0] == 0 and n[1] > 0}
        good = sum(n[0] for n in witness.values())
        if bad:
            seed = "warn"
            messages.append(f"BAIT_SEED does not match {_names(bad)}: {sum(bad.values())} decoy bait use(s) tagged there carry "
                            "no token this console can derive. SSH tokens from there will not resolve.")  # fmt: skip
        elif good:
            seed = "ok"
            messages.append(f"Seed confirmed: {good} recent decoy bait use(s) from {len(witness)} sensor(s) resolve to the placement the sensor tagged.")
        else:
            messages.append(f"Seed unverified: no decoy bait use from a configured sensor in the last {days} d to compare against.")
    status = "warn" if warn or "warn" in (ids, seed) else "ok" if (ids, seed) == ("ok", "ok") else "unknown"
    return {"status": status, "seed": seed, "sensors": ids, "messages": messages}
