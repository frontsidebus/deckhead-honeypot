"""A sensor's own address: learned from Suricata, left out of every source figure, reported as outbound.

Suricata watches the whole interface, so the sensor's DNS lookups, log shipping and NTP are indexed
with the sensor as `src_ip`. The tests build that traffic and the ways somebody could try to pass an
attacker's address off as a sensor's.
"""

from __future__ import annotations

import asyncio
import logging

import pytest
from conftest import NOW, SENSORS, run
from deckhead_console import config, ownaddr
from deckhead_console.main import create_app
from deckhead_console.service import SURICATA, inbound, own_clause
from synth import cowrie, decoy, suricata

NYC, LI = SENSORS
OWN = {NYC: "203.0.113.200", LI: "203.0.113.201"}
RESOLVER = "10.255.0.2"
BUCKET = "192.0.2.80"  # where the logs are shipped
ATTACKER = "198.51.100.200"


def visitors(sensor: str, n: int = 30, t: float = NOW - 3_600, to: str | None = None, first: int = 10) -> list[dict]:
    """`n` different sources, one inbound flow each."""
    return [suricata(t + i, "flow", f"198.51.100.{first + i}", sensor, dest_ip=to or OWN[sensor], dest_port=22) for i in range(n)]


def chatter(sensor: str, t: float = NOW - 3_000, own: str | None = None) -> list[dict]:
    """What a sensor sends itself: 40 lookups, 25 uploads, 5 time syncs."""
    a = own or OWN[sensor]
    return (
        [suricata(t + i, "dns", a, sensor, dest_ip=RESOLVER, dest_port=53, proto="UDP") for i in range(40)]
        + [suricata(t + 50 + i, "tls", a, sensor, dest_ip=BUCKET, dest_port=443) for i in range(25)]
        + [suricata(t + 90 + i, "flow", a, sensor, dest_ip="192.0.2.123", dest_port=123, proto="UDP") for i in range(5)]
    )


@pytest.fixture
def fleet(fake):
    for sensor in SENSORS:
        fake.add(SURICATA, *visitors(sensor), *chatter(sensor))
    return fake


def learned(client) -> dict:
    return {r["sensor"]: r["own_addresses"] for r in client.get("/api/v1/fleet").json()["sensors"]}


def listed(client, qs: str = "") -> list[str]:
    return [r["src_ip"] for r in client.get("/api/v1/sources?limit=50" + qs).json()["sources"]]


# ------------------------------------------------------------------ learning
def test_learns_each_sensors_address_from_its_inbound_flows(client, fleet):
    assert learned(client) == {NYC: [OWN[NYC]], LI: [OWN[LI]]}
    aggs = [b["aggs"] for i, b in fleet.searches() if i == SURICATA and "dests" in str(b.get("aggs"))][:2]
    assert all(a["sensors"]["aggs"]["dests"]["terms"] == {"field": "dest_ip", "size": config.OWN_DEST_BUCKETS} for a in aggs)
    assert all(a["sensors"]["aggs"]["dests"]["aggs"] == {"sources": {"cardinality": {"field": "src_ip"}}} for a in aggs)
    # every sensor's worst case stays far below Quickwit's bucket limit
    assert config.MAX_SENSORS * (1 + config.OWN_DEST_BUCKETS) < config.QW_BUCKET_LIMIT


def test_nothing_is_learned_without_enough_distinct_sources(client, fake):
    fake.add(SURICATA, *visitors(NYC, n=config.OWN_MIN_SOURCES - 1), *chatter(NYC))
    assert learned(client) == {NYC: [], LI: []}
    assert OWN[NYC] in listed(client)  # as before the fix: shown, not hidden on thin evidence


def test_many_flows_from_few_sources_are_not_evidence(client, fake):
    # 500 flows towards an address, but from three sources only
    fake.add(SURICATA, *(suricata(NOW - 4_000 + i, "flow", f"198.51.100.{i % 3}", NYC, dest_ip=OWN[NYC]) for i in range(500)))
    assert learned(client)[NYC] == []


def test_a_destination_of_the_sensors_own_traffic_is_never_its_address(client, fleet):
    # the resolver is the busiest destination of all, and only the sensor ever talks to it
    fleet.add(SURICATA, *(suricata(NOW - 5_000 + i, "dns", OWN[NYC], NYC, dest_ip=RESOLVER, dest_port=53) for i in range(400)))
    assert learned(client)[NYC] == [OWN[NYC]]


@pytest.mark.parametrize("target", ["255.255.255.255", "224.0.0.251", "ff02::1", "0.0.0.0", "127.0.0.1", "169.254.169.254", "fe80::1", "not-an-address"])
def test_broadcast_multicast_and_local_destinations_are_ignored(client, fleet, target):
    fleet.add(SURICATA, *visitors(NYC, n=60, to=target, first=100))
    assert learned(client)[NYC] == [OWN[NYC]]


def test_a_rebuilt_sensor_has_its_old_and_its_new_address(client, fake):
    old, new = "203.0.113.50", "203.0.113.60"
    fake.add(SURICATA, *visitors(NYC, t=NOW - 12 * 86_400, to=old), *chatter(NYC, t=NOW - 12 * 86_400 + 500, own=old))
    fake.add(SURICATA, *visitors(NYC, t=NOW - 1_800, to=new), *chatter(NYC, t=NOW - 1_500, own=new))
    assert learned(client)[NYC] == [old, new]
    assert not {old, new} & set(listed(client)) and not {old, new} & set(listed(client, f"&from={int(NOW) - 13 * 86_400}&to={int(NOW) - 11 * 86_400}"))


def test_a_new_address_is_learned_within_the_hour_despite_a_busy_month(client, fake, monkeypatch):
    """The month's busiest destinations can be full of upload endpoints; the last day is asked separately."""
    monkeypatch.setattr(config, "OWN_DEST_BUCKETS", 3)
    for k in range(4):  # four endpoints, each busier over the month than the new address is yet
        fake.add(SURICATA, *(suricata(NOW - 20 * 86_400 + i, "tls", "203.0.113.50", NYC, dest_ip=f"192.0.2.{90 + k}", dest_port=443) for i in range(40 + k)))
    fake.add(SURICATA, *visitors(NYC, n=26, t=NOW - 1_200, to="203.0.113.60"))
    assert learned(client)[NYC] == ["203.0.113.60"]


def test_an_address_is_still_known_after_suricata_was_silent_for_days(client, fake):
    fake.add(SURICATA, *visitors(NYC, t=NOW - 9 * 86_400), *chatter(NYC, t=NOW - 9 * 86_400 + 400))
    fake.add("deckhead-decoy", decoy(NOW - 60, ATTACKER, NYC))
    assert learned(client)[NYC] == [OWN[NYC]]
    assert set(listed(client, f"&from={int(NOW) - 10 * 86_400}&to={int(NOW)}")) == {ATTACKER, *(f"198.51.100.{10 + i}" for i in range(30))}


def test_ipv6_addresses_are_matched_as_suricata_spells_them(client, fake):
    spelled = "2001:0db8:0000:0000:0000:0000:0000:0001"  # Suricata can log IPv6 uncompressed; the field is matched as a whole string
    fake.add(SURICATA, *visitors(NYC, to=spelled), *chatter(NYC, own=spelled))
    assert learned(client)[NYC] == [spelled]
    assert listed(client) == [f"198.51.100.{10 + i}" for i in range(30)]
    assert client.get("/api/v1/sources/2001:db8::1").json()["own_address_of"] == [NYC]


# ------------------------------------------------------------------ adversarial: an attacker must never be "own"
def test_an_attacker_that_floods_one_sensor_is_a_source_not_its_address(client, fleet):
    fleet.add(SURICATA, *(suricata(NOW - 2_000 + i * 0.1, "flow", ATTACKER, NYC, dest_ip=OWN[NYC], dest_port=22) for i in range(3_000)))
    assert learned(client) == {NYC: [OWN[NYC]], LI: [OWN[LI]]}
    top = max(client.get("/api/v1/sources?limit=50").json()["sources"], key=lambda r: r["events"])
    assert top["src_ip"] == ATTACKER and top["events"] == 3_000


def test_forged_sources_aimed_at_an_attackers_address_do_not_hide_it(client, fleet):
    """Forged packets (Suricata decodes tunnels) can make any address the destination of many sources.
    The attacker's own flows towards the sensor's real address cannot be forged away."""
    fleet.add(SURICATA, *visitors(NYC, n=200, to=ATTACKER, first=20))  # forged: 200 "sources" towards the attacker
    fleet.add(SURICATA, *(suricata(NOW - 900 + i, "flow", ATTACKER, NYC, dest_ip=OWN[NYC], dest_port=22) for i in range(40)))  # the real scan
    assert learned(client)[NYC] == [OWN[NYC]]
    assert ATTACKER in listed(client) and OWN[NYC] not in listed(client)


def test_forged_flows_in_both_directions_leave_both_addresses_listed(client, fleet):
    """Forged "sensor -> attacker" packets too: now nothing tells the two apart, so neither is taken for the sensor."""
    fleet.add(SURICATA, *visitors(NYC, n=200, to=ATTACKER, first=20))
    fleet.add(SURICATA, suricata(NOW - 900, "flow", ATTACKER, NYC, dest_ip=OWN[NYC]), suricata(NOW - 899, "flow", OWN[NYC], NYC, dest_ip=ATTACKER))
    assert learned(client) == {NYC: [], LI: [OWN[LI]]}
    assert {ATTACKER, OWN[NYC]} <= set(listed(client))


@pytest.mark.parametrize("index", ["deckhead-cowrie", "deckhead-decoy"])
def test_an_address_that_connected_to_a_honeypot_is_never_a_sensors_own(client, fake, index):
    """Even with the real address unknown (a sensor in its first minutes) and forged evidence for the attacker."""
    fake.add(SURICATA, *visitors(NYC, n=200, to=ATTACKER))
    fake.add(index, cowrie(NOW - 20 * 86_400, "cowrie.session.connect", ATTACKER, LI) if index.endswith("cowrie") else decoy(NOW - 20 * 86_400, ATTACKER, LI))
    assert learned(client) == {NYC: [], LI: []}


def test_too_many_candidates_for_one_sensor_teach_nothing(client, fleet, caplog):
    for k in range(config.OWN_MAX_ADDRESSES):
        fleet.add(SURICATA, *visitors(NYC, n=40, to=f"203.0.113.{100 + k}", first=20))
    with caplog.at_level(logging.WARNING, logger="console.service"):
        assert learned(client) == {NYC: [], LI: [OWN[LI]]}
    assert any(NYC in r.getMessage() and "candidates" in r.getMessage() for r in caplog.records)
    assert not any("203.0.113." in r.getMessage() for r in caplog.records)  # ids and counts only


def test_one_sensors_address_is_still_a_source_on_another_sensor(client, fleet):
    """Sensors do not talk to each other. If one's address turns up at another, that is a source there."""
    fleet.add(SURICATA, *(suricata(NOW - 700 + i, "flow", OWN[NYC], LI, dest_ip=OWN[LI], dest_port=22) for i in range(7)))
    assert learned(client) == {NYC: [OWN[NYC]], LI: [OWN[LI]]}
    row = next(r for r in client.get("/api/v1/sources?limit=50").json()["sources"] if r["src_ip"] == OWN[NYC])
    assert row["events"] == 7 and row["sensors"] == [LI]  # its 70 events on its own sensor are not counted


def test_the_decision_rules_one_by_one():
    w = {"s1": {"203.0.113.1": 900, "203.0.113.2": 40}, "s2": {"203.0.113.3": 30}}
    assert ownaddr.decide(w, set(), {}) == {"s1": ("203.0.113.1", "203.0.113.2"), "s2": ("203.0.113.3",)}
    assert ownaddr.decide(w, {"203.0.113.2"}, {}) == {"s1": ("203.0.113.1",), "s2": ("203.0.113.3",)}
    assert ownaddr.decide(w, set(), {"s1": {"203.0.113.2"}, "s2": {"203.0.113.1"}}) == {"s1": ("203.0.113.1",), "s2": ("203.0.113.3",)}
    assert ownaddr.decide(w, {"203.0.113.3"}, {"s1": {"203.0.113.1", "203.0.113.2"}}) == {}
    many = {"s1": {f"203.0.113.{i}": 99 for i in range(config.OWN_MAX_ADDRESSES + 1)}}
    assert ownaddr.contested(many) == ["s1"] and ownaddr.decide(many, set(), {}) == {}

    def agg(sensor, *dests):
        return {"sensors": {"buckets": [{"key": sensor, "dests": {"buckets": [{"key": k, "doc_count": 5, "sources": {"value": n}} for k, n in dests]}}]}}

    assert ownaddr.witnessed(agg("s1", ("203.0.113.1", 25), ("203.0.113.2", 24.0)), agg("s1", ("203.0.113.1", 80), ("203.0.113.9", None)),
                             agg("Bad Sensor!", ("203.0.113.4", 99)), {}) == {"s1": {"203.0.113.1": 80}}  # fmt: skip
    assert config.OWN_MIN_SOURCES >= 20 and config.OWN_LOOKBACK_S == config.MAX_RANGE_S


# ------------------------------------------------------------------ what the views show
def test_own_addresses_are_left_out_of_sources_in_the_query(client, fleet):
    d = client.get("/api/v1/sources?limit=50").json()
    assert sorted(r["src_ip"] for r in d["sources"]) == sorted(f"198.51.100.{10 + i}" for i in range(30))
    assert d["distinct_listed"] == 30 and all(r["events"] == 2 and r["sensors"] == [NYC, LI] for r in d["sources"])
    asked = [b["query"] for i, b in fleet.searches() if i == SURICATA and "ips" in b.get("aggs", {}) and b["aggs"]["ips"]["terms"]["size"] == config.MAX_SOURCES * 2]
    assert asked == [f'NOT ((sensor:"{NYC}" AND (src_ip:"{OWN[NYC]}")) OR (sensor:"{LI}" AND (src_ip:"{OWN[LI]}")))']
    # the per-source event fetches leave it out too; the other indexes are asked as before
    fetches = [(i, b["query"]) for i, b in fleet.searches() if b["max_hits"] == config.SOURCE_EVENTS_PER_INDEX]
    assert all(("AND NOT ((sensor:" in q) == (i == SURICATA) for i, q in fetches) and len(fetches) == 90


def test_own_addresses_do_not_take_slots_of_the_busiest_cut(client, fleet, monkeypatch):
    monkeypatch.setattr(config, "MAX_SOURCES", 15)  # the cut is 30 addresses per index: exactly the visitors
    d = client.get("/api/v1/sources?limit=15").json()
    assert d["distinct_listed"] == 30 and not set(OWN.values()) & {r["src_ip"] for r in d["sources"]}


def test_overview_counts_sources_without_the_sensors_and_keeps_every_event(client, fleet):
    d = client.get("/api/v1/overview").json()["indexes"][SURICATA]
    assert d["sources"] == 30 and d["events"] == 2 * (30 + 70) and sum(b["count"] for b in d["series"]) == 200


def test_fleet_reports_outbound_events_and_ports_per_sensor(client, fleet):
    fleet.add(SURICATA, *(suricata(NOW - 100 + i, "flow", OWN[NYC], NYC, dest_ip="192.0.2.99", dest_port=6667) for i in range(3)),
              suricata(NOW - 30 * 3_600, "dns", OWN[NYC], NYC, dest_ip=RESOLVER, dest_port=53),  # older than a day
              # its answers to visitors, logged with the sensor as the source: not something it started
              *(suricata(NOW - 200 + i, "anomaly", OWN[NYC], NYC, dest_ip=ATTACKER, src_port=22, dest_port=47_006) for i in range(9)),
              suricata(NOW - 150, "flow", OWN[NYC], NYC, dest_ip="192.0.2.99", src_port=45_678, dest_port=53))
    rows = {r["sensor"]: r for r in client.get("/api/v1/fleet").json()["sensors"]}
    assert rows[NYC]["own_addresses"] == [OWN[NYC]]
    assert rows[NYC]["outbound"] == {"events_24h": 74, "top_ports": [{"port": 53, "count": 41}, {"port": 443, "count": 25},
                                                                    {"port": 123, "count": 5}, {"port": 6667, "count": 3}]}  # fmt: skip
    assert rows[LI]["outbound"]["events_24h"] == 70 and len(rows[LI]["outbound"]["top_ports"]) <= config.OUTBOUND_TOP_PORTS
    assert rows[NYC]["log_types"]["suricata"]["events_24h"] == 30 + 74 + 9  # fleet health still counts everything the sensor logged


def test_fleet_outbound_is_null_until_the_address_is_known(client, fake):
    fake.add(SURICATA, *visitors(NYC), *chatter(NYC))
    fake.add("deckhead-decoy", decoy(NOW - 60, sensor="do-sfo3-09"))
    rows = {r["sensor"]: r for r in client.get("/api/v1/fleet").json()["sensors"]}
    assert rows[NYC]["outbound"]["events_24h"] == 70
    for other in (LI, "do-sfo3-09"):
        assert rows[other]["own_addresses"] == [] and rows[other]["outbound"] is None  # not measured, which is not zero


def test_fleet_outbound_is_zero_for_a_known_sensor_that_sent_nothing_today(client, fake):
    fake.add(SURICATA, *visitors(NYC, t=NOW - 3 * 86_400), *chatter(NYC, t=NOW - 3 * 86_400))
    row = next(r for r in client.get("/api/v1/fleet").json()["sensors"] if r["sensor"] == NYC)
    assert row["outbound"] == {"events_24h": 0, "top_ports": []}


def test_source_detail_of_a_sensors_address_shows_its_traffic_and_says_what_it_is(client, fleet):
    d = client.get(f"/api/v1/sources/{OWN[NYC]}").json()
    assert d["own_address_of"] == [NYC] and d["counts"][SURICATA] == 70 and d["analysed_events"] == 70
    assert client.get("/api/v1/sources/198.51.100.10").json()["own_address_of"] == []


def test_bait_users_and_other_indexes_are_unaffected(client, fleet, placements, tok):
    from synth import AGENT_IP, agent_scenario
    for index, docs in agent_scenario(NOW - 3_000, tok, placements).items():
        fleet.add(index, *docs)
    rows = client.get("/api/v1/sources?limit=50").json()["sources"]
    assert rows[0]["src_ip"] == AGENT_IP and rows[0]["band"] == "strong" and rows[0]["events_by_log_type"] == {"cowrie": 8, "decoy": 30, "suricata": 3}


# ------------------------------------------------------------------ the clause
def test_the_clause_is_scoped_per_sensor_and_quoted():
    assert own_clause({}) == "" and own_clause({"s": ()}) == ""
    c = own_clause({"b": ("203.0.113.2",), "a": ("203.0.113.1", "2001:db8::1")})
    assert c == '((sensor:"a" AND (src_ip:"203.0.113.1" OR src_ip:"2001:db8::1")) OR (sensor:"b" AND (src_ip:"203.0.113.2")))'
    assert inbound(SURICATA, c) == "NOT " + c and inbound(SURICATA, c, '(src_ip:"x")') == '(src_ip:"x") AND NOT ' + c
    assert inbound("deckhead-cowrie", c) == "*" and inbound(SURICATA, "") == "*" and inbound(SURICATA, "", "q") == "q"


# ------------------------------------------------------------------ refresh and failure
def service(fake, settings):
    return create_app(settings, transport=fake.transport(), clock=lambda: NOW).state.service


def test_learning_is_reused_then_refreshed_in_the_background(fleet, settings):
    svc = service(fleet, settings)

    async def go():
        first = await svc.own_addresses()
        n = len(fleet.requests)
        assert await svc.own_addresses() == first and len(fleet.requests) == n  # within OWN_TTL_S: no request
        fleet.add(SURICATA, *visitors(NYC, to="203.0.113.77", t=NOW - 600), *chatter(NYC, own="203.0.113.77", t=NOW - 500))
        svc._own = (svc._own[0] - config.OWN_TTL_S - 1, svc._own[1])  # let it expire
        stale = await svc.own_addresses()
        assert stale == first and svc._own_refresh is not None  # answered at once from what is known
        await svc._own_refresh
        return first, await svc.own_addresses()

    first, second = run(go())
    assert first == {NYC: (OWN[NYC],), LI: (OWN[LI],)} and second[NYC] == (OWN[NYC], "203.0.113.77")


def test_a_failed_refresh_keeps_what_was_known_and_retries_soon(fleet, settings, caplog):
    svc = service(fleet, settings)

    async def go():
        first = await svc.own_addresses()
        fleet.fail_index = SURICATA
        svc._own = (svc._own[0] - config.OWN_TTL_S - 1, svc._own[1])
        await svc.own_addresses()
        await svc._own_refresh
        assert await svc.own_addresses() == first and svc._own_refresh is None  # kept, and not asked again right away
        import time
        assert config.OWN_TTL_S - (time.monotonic() - svc._own[0]) < config.CACHE_TTL_S + 1  # due again within CACHE_TTL_S
        return first

    with caplog.at_level(logging.WARNING, logger="console.service"):
        assert run(go()) == {NYC: (OWN[NYC],), LI: (OWN[LI],)}
    assert any("own addresses not learned" in r.getMessage() for r in caplog.records)


def test_views_work_when_the_addresses_cannot_be_learned(client, fake):
    fake.add("deckhead-decoy", decoy(NOW - 60, ATTACKER, NYC))
    fake.fail_index = SURICATA
    assert listed(client) == [ATTACKER]
    assert client.get("/api/v1/overview").json()["indexes"]["deckhead-decoy"]["sources"] == 1
    fleet = client.get("/api/v1/fleet").json()
    assert all(r["own_addresses"] == [] and r["outbound"] is None for r in fleet["sensors"])
    assert fleet["own_min_sources"] == config.OWN_MIN_SOURCES  # what the fleet table says "not learned yet" waits for


def test_a_failing_honeypot_index_means_nothing_new_is_learned(client, fleet):
    """Rule 3 cannot be checked without cowrie: an unchecked address is not taken for a sensor's own."""
    fleet.fail_index = "deckhead-cowrie"
    assert learned(client) == {NYC: [], LI: []}


def test_concurrent_first_requests_learn_once(fleet, settings):
    svc = service(fleet, settings)

    async def go():
        return await asyncio.gather(*(svc.own_addresses() for _ in range(5)))

    answers = run(go())
    assert all(a == answers[0] for a in answers) and answers[0][NYC] == (OWN[NYC],)
    assert sum(1 for i, b in fleet.searches() if "dests" in str(b.get("aggs")) and "sources" in str(b.get("aggs"))) == 2  # the two windows, once
