"""Shapes per-address counts into the traffic map: countries, networks, sensors (pure, no I/O).

The map is context, not a signal. An address is placed where a free database puts its last hop:
a VPN, proxy or cloud address maps to the provider, and a country is drawn as one point. Only the
sources the ranking scored carry a band; every other source is `band: null`, which means "not
scored", never "unlikely".
"""

from __future__ import annotations

from typing import Any

from . import config, geodata, scoring
from .config import LOG_TYPE_BY_INDEX
from .geo import Geo

# index -> (events, {sensor id: events}) for one address
Counts = dict[str, tuple[int, dict[str, int]]]

_RANK = {name: len(scoring.BANDS) - i for i, (_floor, name) in enumerate(scoring.BANDS)}  # strong is highest
_BAND = {rank: name for name, rank in _RANK.items()}
LOG_TYPES = tuple(LOG_TYPE_BY_INDEX.values())


def _by_volume(rows: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda r: (-r["events"], -r["sources"], r[key]))


def sensors(configured: tuple[str, ...], events: dict[str, int]) -> list[dict[str, Any]]:
    """Every configured sensor and every sensor that sent events, with its region's position if known."""
    ids = sorted({*configured, *(s for s in events if config.SENSOR_ID_RE.match(s))})[: config.MAX_SENSORS]
    return [{"id": s, **geodata.sensor_place(s), "events": events.get(s, 0)} for s in ids]


def build(counts: dict[str, Counts], scored: dict[str, tuple[str, int]], geo: Geo, asn_limit: int) -> dict[str, Any]:
    """`counts`: address -> per-index counts. `scored`: address -> (band, score) for the ranked sources."""
    nodes: dict[str, dict[str, Any]] = {}
    asns: dict[int, dict[str, Any]] = {}
    unlocated = {"sources": 0, "events": 0}
    totals = {"sources": 0, "events": 0}
    for ip, per_index in counts.items():
        events = sum(n for n, _per in per_index.values())
        if events <= 0:
            continue
        totals["sources"] += 1
        totals["events"] += events
        place = geo.lookup(ip) if geo.available else None
        country = place.country if place and place.country in geodata.COUNTRIES else None
        band, score = scored.get(ip, (None, None))
        rank = _RANK.get(band or "", 0)
        if country is None or place is None:
            # private or reserved space, not in the database, or a code the country table does not have
            unlocated["sources"] += 1
            unlocated["events"] += events
        if place is not None and place.asn is not None:
            a = asns.setdefault(place.asn, {"asn": place.asn, "org": place.org, "hosting": place.asn in geodata.HOSTING_ASNS,
                                            "countries": set(), "sources": 0, "events": 0, "rank": 0})  # fmt: skip
            a["sources"] += 1
            a["events"] += events
            a["rank"] = max(a["rank"], rank)
            if country:
                a["countries"].add(country)
        if country is None or place is None:
            continue
        node = nodes.get(country)
        if node is None:
            name, lat, lon = geodata.COUNTRIES[country]
            node = nodes[country] = {"country": country, "name": name, "lat": lat, "lon": lon, "sources": 0, "events": 0,
                                     "events_by_log_type": dict.fromkeys(LOG_TYPES, 0), "by_sensor": {}, "sources_by_sensor": {},
                                     "rank": 0, "scored": 0, "asns": {}, "ips": []}  # fmt: skip
        node["sources"] += 1
        node["events"] += events
        for index, (n, per_sensor) in per_index.items():
            node["events_by_log_type"][LOG_TYPE_BY_INDEX[index]] += n
            for sensor, m in per_sensor.items():
                node["by_sensor"][sensor] = node["by_sensor"].get(sensor, 0) + m
        for sensor in {s for _n, per_sensor in per_index.values() for s, m in per_sensor.items() if m > 0}:
            node["sources_by_sensor"][sensor] = node["sources_by_sensor"].get(sensor, 0) + 1
        if band is not None:
            node["scored"] += 1
            node["rank"] = max(node["rank"], rank)
        if place.asn is not None:
            na = node["asns"].setdefault(place.asn, {"asn": place.asn, "org": place.org,
                                                    "hosting": place.asn in geodata.HOSTING_ASNS, "sources": 0, "events": 0})  # fmt: skip
            na["sources"] += 1
            na["events"] += events
        node["ips"].append({"src_ip": ip, "events": events, "band": band, "score": score})

    out_nodes = []
    for node in sorted(nodes.values(), key=lambda n: (-n["events"], -n["sources"], n["country"])):
        ips = node.pop("ips")
        # scored sources first, best score first: a quiet agent must not be hidden behind a loud scanner
        ips.sort(key=lambda r: (r["score"] is None, -(r["score"] or 0), -r["events"], r["src_ip"]))
        out_nodes.append({
            **{k: node[k] for k in ("country", "name", "lat", "lon", "sources", "events", "events_by_log_type")},
            "by_sensor": dict(sorted(node["by_sensor"].items())), "sources_by_sensor": dict(sorted(node["sources_by_sensor"].items())),
            "max_band": _BAND.get(node["rank"]), "scored": node["scored"],
            "top_asns": _by_volume(list(node["asns"].values()), "asn")[: config.MAP_NODE_TOP],
            "top_sources": ips[: config.MAP_NODE_TOP],
        })  # fmt: skip
    out_asns = [{"asn": a["asn"], "org": a["org"], "hosting": a["hosting"], "countries": sorted(a["countries"]),
                 "sources": a["sources"], "events": a["events"], "max_band": _BAND.get(a["rank"])}
                for a in _by_volume(list(asns.values()), "asn")[:asn_limit]]  # fmt: skip
    return {"nodes": out_nodes, "asns": out_asns, "unlocated": unlocated, "totals": totals}
