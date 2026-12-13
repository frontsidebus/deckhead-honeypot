"""The Overview's signals: which findings of the last 24 hours deserve a look first. Pure, no I/O.

A finding is something the other views already compute (a bait use, a high-scoring source, a sensor
that needs attention, an alarm that is firing, a sensor whose fingerprint changed) or one of two
things only looked for here (a cluster of sources sharing an SSH
client fingerprint, a surge in one log). Each carries the facts behind it and pivots into the views
that show the evidence. What a finding *means* is not decided here: see analyst.py.

Every string that came from an event (a username, a client banner, a request line) is attacker-written.
It is kept as plain text in `facts` and rendered as text by the UI.
"""

from __future__ import annotations

from datetime import datetime, timezone
from statistics import median
from typing import Any, Iterable, Mapping

from . import config

SEVERITIES = ("high", "medium", "low")
PORT_NAMES = {53: "DNS", 80: "HTTP", 123: "NTP", 443: "HTTPS"}


def _fact(label: str, value: Any) -> dict[str, str]:
    return {"label": label, "value": str(value)}


def _source_pivot(ip: str) -> dict[str, Any]:
    return {"label": "source detail", "view": "sources", "arg": ip, "params": {"r": "24h"}}


def _search_pivot(label: str, index: str, query: str) -> dict[str, Any]:
    return {"label": label, "view": "search", "arg": None, "params": {"i": index, "q": query, "r": "24h"}}


def _hunt_pivot(hunt_id: str, label: str) -> dict[str, Any]:
    return {"label": label, "view": "hunts", "arg": hunt_id, "params": {}}


def _when(epoch: Any) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(epoch, int) else "unknown"


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _bait_uses(rows: Iterable[Mapping[str, Any]], scored: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    by_ip: dict[str, list[Mapping[str, Any]]] = {}
    for r in rows:
        if r.get("src_ip"):
            by_ip.setdefault(str(r["src_ip"]), []).append(r)
    out = []
    for ip, uses in by_ip.items():
        placements = sorted({str(u.get("placement") or "") for u in uses} - {""})
        kinds = sorted({str(u.get("kind") or "") for u in uses} - {""})
        pivots = [u for u in uses if u.get("pivot")]
        latencies = sorted(float(u["latency_s"]) for u in uses if isinstance(u.get("latency_s"), (int, float)))
        facts = [
            _fact("bait uses", len(uses)),
            _fact("placements", ", ".join(placements[:4]) + (" …" if len(placements) > 4 else "")),
            _fact("kind of use", ", ".join(kinds)),
            _fact("sensors", ", ".join(sorted({str(u.get("sensor") or "") for u in uses} - {""}))),
            _fact("first use", min(str(u.get("ts") or "") for u in uses)),
        ]
        if latencies:
            facts.append(_fact("fastest serve to use", f"{latencies[0]:.1f} s"))
        if pivots:
            p = pivots[0]
            facts.append(_fact("carried across surfaces", f"{p.get('planted_surface')} to {p.get('used_on')}"))
        s = scored.get(ip)
        if s:
            facts.append(_fact("agent-likelihood", f"{s.get('score')} ({s.get('band')})"))
        title = f"{ip} used bait {_plural(len(uses), 'time')}" + (", carrying it from one surface to another" if pivots else "")
        out.append({
            "id": f"bait:{ip}", "kind": "bait_use", "severity": "high", "rank": 90 + min(len(uses), 5) + (3 if pivots else 0),
            "title": title, "subject": {"type": "source", "value": ip}, "facts": facts,
            "pivots": [_source_pivot(ip), {"label": "tripwires", "view": "tripwires", "arg": None, "params": {"r": "24h"}}],
        })  # fmt: skip
    return out


def _agent_sources(sources: Iterable[Mapping[str, Any]], skip: set[str], titles: Mapping[str, str]) -> list[dict[str, Any]]:
    out = []
    for s in sources:
        ip, band = str(s.get("src_ip") or ""), s.get("band")
        if not ip or ip in skip or band not in ("strong", "likely"):
            continue
        score = int(s.get("score") or 0)
        sigs = [x for x in s.get("signals") or [] if isinstance(x, Mapping)]
        lead = [titles.get(str(x.get("id")), str(x.get("id"))) for x in sigs[:4]]
        facts = [
            _fact("agent-likelihood", f"{score} ({band})"),
            _fact("leading signals", "; ".join(lead) or "none"),
            _fact("events", f"{int(s.get('events') or 0):,}"),
            _fact("protocols", ", ".join(s.get("protocols") or []) or "unknown"),
            _fact("sensors", ", ".join(s.get("sensors") or [])),
        ]
        out.append({
            "id": f"source:{ip}", "kind": "agent_source", "severity": "high" if band == "strong" else "medium",
            "rank": 40 + score * 39 // 100,  # always below a sensor finding (80)
            "title": f"{ip} behaves like an automated agent (score {score}, {band})",
            "subject": {"type": "source", "value": ip}, "facts": facts, "pivots": [_source_pivot(ip)],
        })  # fmt: skip
    return out


def _sensors(fleet: Mapping[str, Any]) -> list[dict[str, Any]]:
    out = []
    for s in fleet.get("sensors") or []:
        sensor = str(s.get("sensor") or "")
        sent = s.get("outbound") or {}
        odd = [p for p in sent.get("top_ports") or [] if p.get("port") not in config.BRIEF_EXPECTED_OUTBOUND_PORTS]
        if odd:
            ports = ", ".join(f"{p['port']} ({int(p.get('count') or 0):,})" for p in odd)
            addrs = [str(a) for a in s.get("own_addresses") or []]
            query = "(" + " OR ".join(f'src_ip:"{a}"' for a in addrs) + ")" if addrs else f"sensor:{sensor}"
            out.append({
                "id": f"outbound:{sensor}", "kind": "sensor_outbound", "severity": "high", "rank": 95,
                "title": f"{sensor} sent traffic to ports a sensor has no reason to use",
                "subject": {"type": "sensor", "value": sensor},
                "facts": [_fact("unexpected destination ports (events)", ports),
                          _fact("outbound events 24h", f"{int(sent.get('events_24h') or 0):,}"),
                          _fact("expected ports", ", ".join(f"{p} {PORT_NAMES[p]}" for p in sorted(config.BRIEF_EXPECTED_OUTBOUND_PORTS)))],
                "pivots": [_search_pivot("its outbound events", "deckhead-suricata",
                                         f"{query} AND NOT src_port:<{config.REPLY_SRC_PORT_BELOW} AND NOT "
                                         + " AND NOT ".join(f"dest_port:{p}" for p in sorted(config.BRIEF_EXPECTED_OUTBOUND_PORTS)))],
            })  # fmt: skip
        if s.get("status") in ("degraded", "no_data") and s.get("configured", True):
            types = s.get("log_types") or {}
            quiet = [f"{lt} {t.get('status', 'error').replace('_', ' ')}" for lt, t in sorted(types.items()) if t.get("status") != "ok"]
            out.append({
                "id": f"sensor:{sensor}", "kind": "sensor_health", "severity": "medium", "rank": 80,
                "title": f"{sensor} is not sending everything it should",
                "subject": {"type": "sensor", "value": sensor},
                "facts": [_fact("log types affected", ", ".join(quiet) or "all"), _fact("last event", s.get("last") or "none in 7 days")],
                "pivots": [_search_pivot("its latest events", "deckhead-suricata", f"sensor:{sensor}")],
            })  # fmt: skip
    return out


def _health(health: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Alarms that are firing and sensors that no longer look the way they did when they were built.
    A credential tripwire outranks everything: it is the one signal a taken-over sensor cannot forge or hide."""
    out = []
    for a in (health.get("alarms") or {}).get("items") or []:
        if a.get("state") != "ALARM":
            continue
        name, trip = str(a.get("name") or ""), bool(a.get("tripwire"))
        out.append({
            "id": f"alarm:{name}", "kind": "credential_tripwire" if trip else "pipeline_alarm",
            "severity": "high" if trip else "medium", "rank": 99 if trip else 85,
            "title": f"A sensor's AWS identity was used in a way no sensor uses it ({name})" if trip else f"The alarm {name} is firing",
            "subject": {"type": "alarm", "value": name},
            "facts": [_fact("alarm", name), _fact("what it means", a.get("description") or "no description"),
                      _fact("in alarm since", _when(a.get("since")))],
            "pivots": [],
        })  # fmt: skip
    for sensor, s in sorted((health.get("sensors") or {}).items()):
        if s.get("status") not in ("changed", "invalid"):
            continue
        changed = s.get("status") == "changed"
        items = s.get("items") or {}
        facts = [_fact("what differs from its baseline", ", ".join(s.get("changed") or [])) if changed else _fact("problem", s.get("problem") or "unknown"),
                 _fact("baseline taken", s.get("baseline_at") or "unknown"), _fact("booted", s.get("boot_at") or "unknown"),
                 _fact("last report", s.get("at") or "unknown")]  # fmt: skip
        if "listening" in items:
            facts.append(_fact("listening TCP ports", ", ".join(str(p) for p in items["listening"]) or "none"))
        if "sshd_running" in items:
            facts.append(_fact("SSH server running", "yes" if items["sshd_running"] else "no"))
        out.append({
            "id": f"integrity:{sensor}", "kind": "sensor_changed", "severity": "high", "rank": 96,
            "title": f"{sensor} no longer looks the way it did when it was built" if changed else f"{sensor} sent a fingerprint report that cannot be read",
            "subject": {"type": "sensor", "value": sensor}, "facts": facts,
            "pivots": [_search_pivot("its latest events", "deckhead-suricata", f"sensor:{sensor}")],
        })  # fmt: skip
    return out


def _clusters(clusters: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in clusters:
        n, hassh = int(c.get("sources") or 0), str(c.get("hassh") or "")
        if n < config.BRIEF_CLUSTER_MIN_SOURCES or not hassh:
            continue
        facts = [_fact("sources", f"{n:,}"), _fact("events", f"{int(c.get('events') or 0):,}"), _fact("HASSH", hassh)]
        for label, key in (("most used username", "username"), ("most used password", "password"), ("most common client banner", "version")):
            v = c.get(key)
            if isinstance(v, Mapping) and v.get("value"):
                facts.append(_fact(label, f"{v['value']} ({int(v.get('count') or 0):,} events among {int(v.get('sampled') or 0)} of its sources)"))
        if c.get("sensors"):
            facts.append(_fact("sensors", ", ".join(c["sensors"])))
        out.append({
            "id": f"cluster:{hassh}", "kind": "ssh_cluster", "severity": "medium", "rank": 55 + min(15, n // 20),
            "title": f"{n:,} sources share one SSH client fingerprint",
            "subject": {"type": "cluster", "value": hassh}, "facts": facts,
            "pivots": [_search_pivot("its events", "deckhead-cowrie", f'hassh:"{hassh}"'), _hunt_pivot("hassh-by-ssh-client", "hunt: HASSH by client")],
        })  # fmt: skip
    return out


def _surges(overview: Mapping[str, Any]) -> list[dict[str, Any]]:
    out = []
    step = int(overview.get("interval_s") or 900)
    cutoff = int(overview.get("to") or 0) // step * step  # the bucket after this is still filling
    for index, d in (overview.get("indexes") or {}).items():
        hours = [0] * 23
        for b in (d or {}).get("series") or []:
            k = (cutoff - 1 - int(b.get("t") or 0)) // 3600
            if 0 <= k < len(hours) and int(b.get("t") or 0) < cutoff:
                hours[k] += int(b.get("count") or 0)
        last, base = hours[0], median(hours[1:])
        if base > 0 and last >= config.BRIEF_SURGE_MIN_EVENTS and last >= config.BRIEF_SURGE_FACTOR * base:
            lt = config.LOG_TYPE_BY_INDEX.get(index, index)
            out.append({
                "id": f"surge:{lt}", "kind": "volume_surge", "severity": "low", "rank": 50,
                "title": f"{lt} volume is {last / max(base, 1):.1f} times its usual hour",
                "subject": {"type": "log", "value": lt},
                "facts": [_fact("events in the last full hour", f"{last:,}"), _fact("median hour before it", f"{int(base):,}")],
                "pivots": [{"label": "the last hour", "view": "search", "arg": None, "params": {"i": index, "q": "*", "r": "1h"}}],
            })  # fmt: skip
    return out


def build(
    *,
    sources: Mapping[str, Any] | None,
    tripwires: Mapping[str, Any] | None,
    fleet: Mapping[str, Any] | None,
    overview: Mapping[str, Any] | None,
    clusters: Iterable[Mapping[str, Any]] | None,
    signal_titles: Mapping[str, str],
    health: Mapping[str, Any] | None = None,
    limit: int = config.BRIEF_MAX_FINDINGS,
) -> tuple[list[dict[str, Any]], int]:
    """(the `limit` highest-ranked findings, how many there were). An input that could not be read is None
    and simply contributes nothing; the caller reports why."""
    ranked = (sources or {}).get("sources") or []
    scored = {str(s.get("src_ip")): s for s in ranked}
    found = _bait_uses((tripwires or {}).get("rows") or [], scored)
    found += _agent_sources(ranked, {f["subject"]["value"] for f in found}, signal_titles)
    found += _sensors(fleet or {}) + _health(health or {}) + _clusters(clusters or []) + _surges(overview or {})
    found.sort(key=lambda f: (-f["rank"], f["id"]))
    return found[:limit], len(found)
