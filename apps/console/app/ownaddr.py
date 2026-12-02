"""Which addresses are a sensor's own, decided from what its Suricata logged (pure, no I/O).

Suricata watches the whole interface, so a sensor's own outbound traffic (DNS, log shipping, NTP,
package mirrors) is indexed with `src_ip` = the sensor. Nothing in the console's configuration names
that address, so it is learned from the one role only the sensor has: it is the *destination* of
flows from many different sources. An attacker that floods a sensor is a top source, never that;
a host the sensor itself connects to (a resolver, a download a cowrie session asked for) is a
destination of one source only.

The evidence, all of it required:

1. at least `OWN_MIN_SOURCES` distinct sources sent traffic to the address on that sensor, in the
   last `OWN_RECENT_S` or the last `OWN_LOOKBACK_S` (a "witnessed" destination);
2. the address is unicast (broadcast and multicast are destinations of many neighbours too);
3. it is not the source of a single cowrie or decoy event in the window. Those are accepted TCP
   connections: a sensor does not connect to its own honeypots, an attacker does, and a source
   address cannot be forged through a handshake;
4. it sent nothing to another witnessed destination of the same sensor. A sensor does not connect
   to itself; whoever does is its client. This also covers an address a rebuilt sensor gave up
   and somebody else was handed;
5. the sensor has at most `OWN_MAX_ADDRESSES` witnessed destinations. More than that is not what a
   sensor looks like, and nothing is learned for it.

Every doubt resolves towards "not the sensor's own": the address then stays in the source lists,
which is what the console did before. What is left open: Suricata decodes tunnels (GRE, IP-in-IP,
Teredo), so someone who sends forged inner packets controls both addresses of those events. Such
packets can add a witnessed destination but cannot remove the real one or the sender's own flows
towards it, which is what rule 4 looks at; and they do nothing for a sender that ever completed a
connection to a honeypot (rule 3). Hiding an address would take forged tunnel traffic that also
pushes the sensor's real address out of its `OWN_DEST_BUCKETS` busiest destinations, from a
source that only ever scanned.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from . import config
from .quickwit import buckets, metric

_BROADCAST = ipaddress.ip_address("255.255.255.255")


def unicast(v: Any) -> str | None:
    """The canonical form of an address that can belong to one interface, else None."""
    try:
        a = ipaddress.ip_address(v) if isinstance(v, str) else None
    except ValueError:
        return None
    if a is None or a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local or a == _BROADCAST:
        return None
    return str(a)


def witnessed(*answers: dict[str, Any]) -> dict[str, dict[str, int]]:
    """sensor -> {destination: distinct sources}, for the destinations enough sources connected to.
    `answers` are the aggregations of the evidence windows (sensor > dest_ip > cardinality(src_ip)).
    Addresses stay spelled as Suricata logged them (IPv6 may not be compressed): the fields are matched
    as whole strings, so that spelling is the one a query has to use."""
    out: dict[str, dict[str, int]] = {}
    for aggs in answers:
        for sb in buckets(aggs, "sensors"):
            sensor = sb.get("key")
            if not isinstance(sensor, str) or not config.SENSOR_ID_RE.match(sensor):
                continue
            for db in buckets(sb, "dests"):
                addr, n = db.get("key"), metric(db, "sources")
                if unicast(addr) is not None and n is not None and n >= config.OWN_MIN_SOURCES:
                    seen = out.setdefault(sensor, {})
                    seen[addr] = max(seen.get(addr, 0), int(n))
    return out


def contested(witnesses: dict[str, dict[str, int]]) -> list[str]:
    return sorted(s for s, w in witnesses.items() if len(w) > config.OWN_MAX_ADDRESSES)


def decide(witnesses: dict[str, dict[str, int]], honeypot_sources: set[str], clients: dict[str, set[str]]) -> dict[str, tuple[str, ...]]:
    """sensor -> its own addresses. `honeypot_sources`: witnessed addresses (canonical form) that are
    a source in cowrie or decoy; `clients`: sensor -> witnessed addresses that sent to another one."""
    out: dict[str, tuple[str, ...]] = {}
    for sensor, seen in witnesses.items():
        if len(seen) > config.OWN_MAX_ADDRESSES:
            continue
        own = tuple(sorted(a for a in seen if unicast(a) not in honeypot_sources and a not in clients.get(sensor, set())))
        if own:
            out[sensor] = own
    return out
