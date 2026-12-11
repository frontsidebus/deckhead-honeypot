"""The traffic map: the MMDB reader, address lookups, the static tables and GET /api/v1/map.

The databases are generated here (mmdb_writer.py) from documentation ranges only. Those ranges are
"unlocated" in production, so the tests that need a located address hand the app a `Geo` whose
unroutable list leaves them out; one test checks the production list instead.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import replace

import pytest
from conftest import NOW, SENSORS
from deckhead_console import config, geodata, scoring
from deckhead_console.config import Settings
from deckhead_console.geo import ATTRIBUTION, NOWHERE, UNROUTABLE, Geo, Place, clean_org, open_geo
from deckhead_console.main import create_app
from deckhead_console.mmdb import MmdbError, Reader
from mmdb_writer import asn, build, country
from starlette.testclient import TestClient
from synth import AGENT_IP, HUMAN_IP, SCANNER_IP, agent_scenario, cowrie, decoy, human_scenario, scanner_scenario, suricata

T0 = NOW - 3_000
DOC_RANGES = {"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}
TEST_UNROUTABLE = tuple(n for n in UNROUTABLE if str(n) not in DOC_RANGES)
LONG_ORG = "Example\x00 Hosting  <b>" + "x" * 200

COUNTRY_NETS = {
    "198.51.100.0/25": country("DE", "Germany"), "198.51.100.128/25": country("FR", "France"),
    "203.0.113.0/24": country("NL", "Netherlands"), "192.0.2.0/25": country("US", "United States"),
    "192.0.2.128/26": country("ZZ"),  # DB-IP's "unknown": not in the country table
    "2001:db8::/32": country("JP", "Japan"),
}  # fmt: skip
ASN_NETS = {
    "198.51.100.0/25": asn(64500, "Example Transit GmbH"), "198.51.100.128/25": asn(64501, LONG_ORG),
    "203.0.113.0/24": asn(14061, "DigitalOcean, LLC"),  # a real hosting AS number on a documentation network
    "192.0.2.0/25": asn(64496, "Example Access Networks"), "192.0.2.128/26": asn(64497, "Example Nowhere"),
    "2001:db8::/32": asn(64502, "Example v6"),
}  # fmt: skip
# 192.0.2.192/26 is in neither database.


@pytest.fixture(scope="module")
def dbs() -> tuple[bytes, bytes]:
    return build(COUNTRY_NETS, "DBIP-Country-Lite"), build(ASN_NETS, "DBIP-ASN-Lite (compat=GeoLite2-ASN)")


@pytest.fixture
def geo(dbs) -> Geo:
    return Geo(Reader(dbs[0]), Reader(dbs[1]), unroutable=TEST_UNROUTABLE)


@pytest.fixture
def mclient(fake, settings, geo):
    with TestClient(create_app(settings, transport=fake.transport(), clock=lambda: NOW, geo=geo)) as c:
        yield c


@pytest.fixture
def loaded(fake, placements, tok):
    for scenario in (agent_scenario(T0, tok, placements), scanner_scenario(T0 - 600), human_scenario(T0 - 900)):
        for index, docs in scenario.items():
            fake.add(index, *docs)
    return fake


def node(d: dict, code: str) -> dict:
    return next(n for n in d["nodes"] if n["country"] == code)


# ------------------------------------------------------------------ the MMDB reader
@pytest.mark.parametrize("record_size", [24, 28, 32])
@pytest.mark.parametrize("pointers", [True, False])
def test_reader_finds_networks_in_every_record_size(record_size, pointers):
    r = Reader(build(COUNTRY_NETS, "DBIP-Country-Lite", pointers=pointers, record_size=record_size))
    assert r.database_type == "DBIP-Country-Lite" and r.build_epoch == 1_793_500_000
    assert r.get("198.51.100.7")["country"]["iso_code"] == "DE"
    assert r.get("198.51.100.127")["country"]["iso_code"] == "DE" and r.get("198.51.100.128")["country"]["iso_code"] == "FR"
    assert r.get("203.0.113.255")["country"] == {"geoname_id": 2, "is_in_european_union": False, "iso_code": "NL",
                                                 "names": {"en": "Netherlands"}}  # fmt: skip
    assert r.get("2001:db8::1")["country"]["iso_code"] == "JP" and r.get("2001:db8:ffff::9")["country"]["iso_code"] == "JP"
    assert r.get("::ffff:198.51.100.7")["country"]["iso_code"] == "DE"  # an IPv4-mapped address is its IPv4 address
    for missing in ("192.0.2.200", "198.51.101.1", "10.0.0.1", "2001:db9::1", "::1", "255.255.255.255"):
        assert r.get(missing) is None, missing


def test_reader_decodes_the_value_types():
    rec = {"s": "héllo", "n16": 513, "n32": 70_000, "n64": 2**40, "zero": 0, "t": True, "f": False, "d": 2.5,
           "list": ["abc", "abc", 7], "long": "y" * 300, "nested": {"a": {"b": {"c": "deep"}}}}  # fmt: skip
    r = Reader(build({"192.0.2.0/24": rec}, "DBIP-Country-Lite"))
    assert r.get("192.0.2.9") == rec


def test_reader_rejects_what_is_not_a_database(dbs):
    good = dbs[0]
    for bad in (b"", b"not a database", good[:200], good.replace(b"MaxMind.com", b"MinMax.com!")):
        with pytest.raises(MmdbError):
            Reader(bad)
    with pytest.raises(ValueError):
        Reader(good).get("not-an-address")


def test_reader_survives_a_corrupted_data_section(dbs):
    good = bytearray(dbs[0])
    r0 = Reader(bytes(good))
    start = r0._data_start
    for fill in (0x00, 0x20, 0x27, 0xFF, 0xE1):  # zero bytes, pointers to itself and far away, huge maps
        bad = bytes(good[:start]) + bytes([fill]) * (bytes(good).rfind(b"\xab\xcd\xefMaxMind.com") - start) + bytes(good[bytes(good).rfind(b"\xab\xcd\xefMaxMind.com") :])
        r = Reader(bad)
        for ip in ("198.51.100.7", "203.0.113.9", "2001:db8::1"):
            r.get(ip)  # anything but an exception or a hang


# ------------------------------------------------------------------ lookups
def test_lookup_gives_country_network_and_clipped_org(geo):
    assert geo.lookup(AGENT_IP) == Place("DE", 64500, "Example Transit GmbH")
    assert geo.lookup(SCANNER_IP) == Place("NL", 14061, "DigitalOcean, LLC")
    assert geo.lookup("2001:db8::7") == Place("JP", 64502, "Example v6")
    assert geo.lookup("::ffff:198.51.100.7") == geo.lookup(AGENT_IP)
    org = geo.lookup("198.51.100.200").org
    assert len(org) == config.GEO_ORG_MAX_CHARS and org.startswith("Example  Hosting  <b>x") and not any(ord(c) < 32 for c in org)
    assert geo.lookup("192.0.2.130") == Place("ZZ", 64497, "Example Nowhere")
    assert geo.lookup("192.0.2.200") == NOWHERE and geo.lookup("garbage") == NOWHERE and geo.lookup("") == NOWHERE
    assert geo.info() == {"name": "DB-IP Lite", "build": "2026-11", "attribution": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}


def test_lookups_are_cached_with_a_bound(geo):
    for _ in range(3):
        geo.lookup(AGENT_IP)
    info = geo.lookup.cache_info()
    assert info.hits == 2 and info.misses == 1 and info.maxsize == config.GEO_CACHE_ENTRIES


def test_private_reserved_and_documentation_space_is_never_located(dbs):
    everywhere = build({"0.0.0.0/0": country("US"), "::/1": country("US"), "8000::/1": country("US")}, "DBIP-Country-Lite")
    g = Geo(Reader(everywhere), Reader(dbs[1]))  # the production unroutable list
    for ip in ("10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1",
               "100.127.255.255", "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1", "224.0.0.1", "240.0.0.1",
               "0.0.0.0", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "2001:db8::1",
               "ff02::1", "::ffff:10.0.0.1", "::ffff:192.0.2.1"):  # fmt: skip
        assert g.lookup(ip) == NOWHERE, ip
    for ip in ("100.63.255.255", "100.128.0.1", "172.32.0.1", "198.20.0.1", "2001:db9::1", "2600::1"):
        assert g.lookup(ip).country == "US", ip


def test_clean_org():
    assert clean_org("  Acme\tNet\r\n ") == "Acme Net" and clean_org(None) == "" and clean_org(7) == "" and clean_org("x" * 500) == "x" * 80


def test_open_geo_reads_files_and_never_raises(tmp_path, dbs, caplog):
    c, a = tmp_path / "dbip-country-lite.mmdb", tmp_path / "dbip-asn-lite.mmdb"
    c.write_bytes(dbs[0])
    a.write_bytes(dbs[1])
    g = open_geo(c, a)
    assert g.available and g.message is None and g.info()["build"] == "2026-11"
    assert g.lookup(AGENT_IP) == NOWHERE  # a documentation address, with the production list

    missing = open_geo(tmp_path / "nope.mmdb", tmp_path / "nope-asn.mmdb")
    assert not missing.available and missing.info() is None and missing.lookup("198.51.100.7") == NOWHERE
    assert "is not installed" in missing.message and "nope.mmdb" in missing.message and str(tmp_path) not in missing.message

    a.write_bytes(b"garbage")
    half = open_geo(c, a)
    assert half.available and "network (ASN) database could not be read" in half.message

    # the files swapped, or some other vendor's database: the DB-IP attribution would be wrong
    assert not open_geo(a, c).available
    c.write_bytes(build(COUNTRY_NETS, "GeoLite2-Country"))
    other = open_geo(c, tmp_path / "nope-asn.mmdb")
    assert not other.available and "not a DB-IP Lite database" in other.message
    (tmp_path / "dir.mmdb").mkdir()
    assert not open_geo(tmp_path / "dir.mmdb", a).available


def test_settings_take_the_database_paths_from_the_environment():
    d = Settings.from_env({})
    assert str(d.geo_country_db) == "/opt/deckhead/geo/dbip-country-lite.mmdb" and str(d.geo_asn_db) == "/opt/deckhead/geo/dbip-asn-lite.mmdb"
    s = Settings.from_env({"GEO_COUNTRY_DB": "/x/c.mmdb", "GEO_ASN_DB": "/x/a.mmdb"})
    assert str(s.geo_country_db) == "/x/c.mmdb" and str(s.geo_asn_db) == "/x/a.mmdb"
    assert Settings.from_env({"GEO_COUNTRY_DB": ""}).geo_country_db == d.geo_country_db


# ------------------------------------------------------------------ static tables
def test_country_table_is_complete_and_well_formed():
    assert 245 <= len(geodata.COUNTRIES) <= 260
    for code, (name, lat, lon) in geodata.COUNTRIES.items():
        assert len(code) == 2 and code.isalpha() and code.isupper(), code
        assert isinstance(name, str) and 2 < len(name) <= 60, code
        assert -90 <= lat <= 90 and -180 <= lon <= 180, code
    assert geodata.COUNTRIES["US"][0] == "United States" and "ZZ" not in geodata.COUNTRIES
    lat, lon = geodata.COUNTRIES["DE"][1:]
    assert 47 < lat < 55 and 6 < lon < 15
    assert geodata.COUNTRIES["AU"][1] < 0 < geodata.COUNTRIES["AU"][2] and geodata.COUNTRIES["BR"][2] < 0


def test_sensor_ids_resolve_to_their_region():
    assert geodata.sensor_place("do-nyc3-01") == {"provider": "digitalocean", "region": "nyc3", "lat": 40.75, "lon": -73.98}
    assert geodata.sensor_place("li-us-east-01") == {"provider": "linode", "region": "us-east", "lat": 40.7, "lon": -74.17}
    assert geodata.sensor_place("li-us-iad-2-07")["region"] == "us-iad-2" and geodata.sensor_place("li-us-iad-2-07")["lat"] == 38.9
    assert geodata.sensor_place("li-ap-south-12")["lat"] == geodata.sensor_place("do-sgp1-01")["lat"]
    # An AWS sensor id has a region with dashes and a digit of its own (aws-<region>-<nn>).
    assert geodata.sensor_place("aws-us-east-1-01") == {"provider": "aws", "region": "us-east-1", "lat": 38.9, "lon": -77.01}
    assert geodata.sensor_place("aws-eu-central-1-02")["lat"] == geodata.sensor_place("do-fra1-01")["lat"]
    assert geodata.sensor_place("aws-ap-southeast-2-01")["region"] == "ap-southeast-2"
    for unknown, provider, region in (("do-mars1-01", "digitalocean", "mars1"), ("aws-mars-north-1-01", "aws", "mars-north-1"),
                                      ("hz-fsn1-01", "hz", "fsn1"),
                                      ("li-nyc3-01", "linode", "nyc3"), ("weird", "weird", ""), ("do-01", "digitalocean", "")):  # fmt: skip
        assert geodata.sensor_place(unknown) == {"provider": provider, "region": region, "lat": None, "lon": None}, unknown
    do = "nyc1 nyc3 sfo2 sfo3 ams3 sgp1 lon1 fra1 tor1 blr1 syd1".split()
    li = "us-east us-central us-west us-southeast ca-central eu-west eu-central ap-south ap-northeast ap-southeast ap-west".split()
    aws = "us-east-1 us-east-2 us-west-1 us-west-2 ca-central-1 sa-east-1 eu-west-1 eu-west-2 eu-west-3 eu-central-1 eu-north-1".split()
    aws += "ap-south-1 ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-southeast-1 ap-southeast-2".split()  # the regions that need no opt-in
    for prefix, slugs in (("do", do), ("li", li), ("aws", aws)):
        for slug in slugs:
            place = geodata.sensor_place(f"{prefix}-{slug}-01")
            assert place["lat"] is not None and -90 <= place["lat"] <= 90 and -180 <= place["lon"] <= 180, slug
    for (prefix, slug), (city, lat, lon) in geodata.REGIONS.items():
        assert prefix in geodata.PROVIDERS and config.SENSOR_ID_RE.match(f"{prefix}-{slug}-01") and city
        assert prefix != "aws" or re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]", slug), "an AWS region name, as the fleet stack requires"
        assert -90 <= lat <= 90 and -180 <= lon <= 180


def test_hosting_list_is_short():
    assert 20 <= len(geodata.HOSTING_ASNS) <= 60
    assert all(isinstance(a, int) and 0 < a < 2**32 and name for a, name in geodata.HOSTING_ASNS.items())
    assert 14061 in geodata.HOSTING_ASNS and 64500 not in geodata.HOSTING_ASNS


# ------------------------------------------------------------------ the endpoint
@pytest.mark.parametrize("ahead", [1, 30, 250, 298, 300])
@pytest.mark.parametrize("span", [86_400, 7 * 86_400, 31 * 86_400])
def test_map_is_scored_when_the_browser_clock_is_ahead(fake, settings, geo, loaded, ahead, span):
    """`to` may be up to FUTURE_SLACK_S ahead of the server and the grid moves it further: the range is
    validated once, where it arrives, and the ranking inside the map takes it as it is."""
    clock = NOW + 7  # off the grid, so the grid does move the end
    with TestClient(create_app(settings, transport=fake.transport(), clock=lambda: clock, geo=geo)) as c:
        to = int(clock) + ahead
        d = c.get(f"/api/v1/map?from={to - span}&to={to}").json()
        assert d["errors"] == {} and any(n["max_band"] for n in d["nodes"])
        assert d["to"] == int(clock) + 1 and d["from"] % 60 == 0  # what it covers: up to the server's now
        assert c.get(f"/api/v1/map?from={to + 1 - span}&to={to + 1}").status_code == (400 if ahead == 300 else 200)


def test_map_groups_sources_by_country(mclient, loaded):
    r = mclient.get("/api/v1/map")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    d = r.json()
    assert list(d) == ["from", "to", "sensors", "nodes", "asns", "unlocated", "truncated", "totals", "geo_db", "errors"]
    assert (d["from"], d["to"]) == (int(NOW) + 60 - 86_400, int(NOW) + 1) and d["truncated"] is False and d["errors"] == {}
    assert d["geo_db"] == {"name": "DB-IP Lite", "build": "2026-11", "attribution": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}
    assert [n["country"] for n in d["nodes"]] == ["NL", "DE", "US"]  # by events
    assert node(d, "NL") == {
        "country": "NL", "name": "Netherlands", "lat": geodata.COUNTRIES["NL"][1], "lon": geodata.COUNTRIES["NL"][2],
        "sources": 1, "events": 241, "events_by_log_type": {"cowrie": 1, "decoy": 240, "suricata": 0},
        "by_sensor": {"li-us-east-01": 241}, "sources_by_sensor": {"li-us-east-01": 1}, "max_band": "unlikely", "scored": 1,
        "top_asns": [{"asn": 14061, "org": "DigitalOcean, LLC", "hosting": True, "sources": 1, "events": 241}],
        "top_sources": [{"src_ip": SCANNER_IP, "events": 241, "band": "unlikely", "score": node(d, "NL")["top_sources"][0]["score"]}],
    }  # fmt: skip
    de = node(d, "DE")
    assert de["events"] == 41 and de["events_by_log_type"] == {"cowrie": 8, "decoy": 30, "suricata": 3}
    assert de["by_sensor"] == {"do-nyc3-01": 41} and de["max_band"] == "strong" and de["scored"] == 1
    assert de["top_sources"][0]["src_ip"] == AGENT_IP and de["top_sources"][0]["score"] >= 70
    assert de["top_asns"] == [{"asn": 64500, "org": "Example Transit GmbH", "hosting": False, "sources": 1, "events": 41}]
    us = node(d, "US")
    assert us["name"] == "United States" and us["events"] == 16 and us["top_sources"][0]["src_ip"] == HUMAN_IP
    assert d["asns"] == [
        {"asn": 14061, "org": "DigitalOcean, LLC", "hosting": True, "countries": ["NL"], "sources": 1, "events": 241, "max_band": "unlikely"},
        {"asn": 64500, "org": "Example Transit GmbH", "hosting": False, "countries": ["DE"], "sources": 1, "events": 41, "max_band": "strong"},
        {"asn": 64496, "org": "Example Access Networks", "hosting": False, "countries": ["US"], "sources": 1, "events": 16, "max_band": "unlikely"},
    ]  # fmt: skip
    assert d["unlocated"] == {"sources": 0, "events": 0} and d["totals"] == {"sources": 3, "events": 298}
    assert d["sensors"] == [
        {"id": "do-nyc3-01", "provider": "digitalocean", "region": "nyc3", "lat": 40.75, "lon": -73.98, "events": 57},
        {"id": "li-us-east-01", "provider": "linode", "region": "us-east", "lat": 40.7, "lon": -74.17, "events": 241},
    ]  # fmt: skip
    # the bands are the Sources view's, for the same range
    ranked = {s["src_ip"]: (s["band"], s["score"]) for s in mclient.get(f"/api/v1/sources?from={d['from']}&to={d['to']}&limit=50").json()["sources"]}
    for n in d["nodes"]:
        for s in n["top_sources"]:
            assert (s["band"], s["score"]) == ranked[s["src_ip"]]


def test_map_counts_per_sensor_and_lists_sensors_without_a_position(mclient, fake):
    fake.add("deckhead-decoy", *(decoy(NOW - 100 - i, AGENT_IP, sensor="do-nyc3-01") for i in range(3)),
             *(decoy(NOW - 200 - i, AGENT_IP, sensor="li-us-east-01") for i in range(2)),
             decoy(NOW - 300, "198.51.100.9", sensor="do-mars1-01"), decoy(NOW - 301, AGENT_IP, sensor="Bad Sensor!"))  # fmt: skip
    fake.add("deckhead-cowrie", cowrie(NOW - 50, "cowrie.session.connect", AGENT_IP, sensor="li-us-east-01"))
    fake.add("deckhead-suricata", suricata(NOW - 40, "flow", "2001:db8::7", sensor="do-mars1-01"))
    d = mclient.get("/api/v1/map").json()
    de = node(d, "DE")
    assert de["sources"] == 2 and de["events"] == 8 and de["events_by_log_type"] == {"cowrie": 1, "decoy": 7, "suricata": 0}
    assert de["by_sensor"] == {"do-mars1-01": 1, "do-nyc3-01": 3, "li-us-east-01": 3}  # the malformed sensor name is dropped
    # distinct addresses per sensor: the agent reached two, the other German address one; an address counts once however many indexes saw it
    assert de["sources_by_sensor"] == {"do-mars1-01": 1, "do-nyc3-01": 1, "li-us-east-01": 1}
    assert node(d, "JP")["by_sensor"] == {"do-mars1-01": 1} and node(d, "JP")["events_by_log_type"]["suricata"] == 1
    sensors = {s["id"]: s for s in d["sensors"]}
    assert set(sensors) == {*SENSORS, "do-mars1-01"}
    assert sensors["do-mars1-01"] == {"id": "do-mars1-01", "provider": "digitalocean", "region": "mars1", "lat": None, "lon": None, "events": 2}
    assert sensors["do-nyc3-01"]["events"] == 3 and sensors["li-us-east-01"]["events"] == 3


def own_traffic(sensor: str, own: str) -> list[dict]:
    """30 sources (German addresses) reach the sensor; the sensor itself sends 60 lookups and uploads."""
    return ([suricata(NOW - 3_600 + i, "flow", f"198.51.100.{10 + i}", sensor, dest_ip=own, dest_port=22) for i in range(30)]
            + [suricata(NOW - 3_000 + i, "dns", own, sensor, dest_ip="10.255.0.2", dest_port=53) for i in range(40)]
            + [suricata(NOW - 2_900 + i, "tls", own, sensor, dest_ip="192.0.2.80", dest_port=443) for i in range(20)])  # fmt: skip


def test_map_leaves_out_the_sensors_own_addresses(mclient, fake, monkeypatch):
    """The sensor's address is a Dutch hosting address here and its busiest "source" by far."""
    own = "203.0.113.200"
    fake.add("deckhead-suricata", *own_traffic("do-nyc3-01", own))
    monkeypatch.setattr(config, "MAP_MAX_SOURCES", 30)  # room for the 30 real sources and not one more
    d = mclient.get("/api/v1/map").json()
    assert [n["country"] for n in d["nodes"]] == ["DE"] and d["truncated"] is False
    de = node(d, "DE")
    assert de["sources"] == 30 and de["events"] == 30 and de["sources_by_sensor"] == {"do-nyc3-01": 30}
    assert d["totals"] == {"sources": 30, "events": 30} and d["unlocated"] == {"sources": 0, "events": 0}
    assert [a["asn"] for a in d["asns"]] == [64500]  # no hosting network for the sensor itself
    assert own not in json.dumps(d)
    assert {s["id"]: s["events"] for s in d["sensors"]} == {"do-nyc3-01": 30, "li-us-east-01": 0}  # what reached it, not what it sent
    asked = [b["query"] for i, b in fake.searches() if i == "deckhead-suricata" and "ips" in b.get("aggs", {}) and b["aggs"]["ips"]["terms"]["size"] == 30]
    assert asked == [f'NOT ((sensor:"do-nyc3-01" AND (src_ip:"{own}")))']


def test_map_named_lookup_after_truncation_leaves_them_out_too(mclient, fake, monkeypatch):
    own = "203.0.113.200"
    fake.add("deckhead-suricata", *own_traffic("do-nyc3-01", own))
    monkeypatch.setattr(config, "MAP_MAX_SOURCES", 5)
    d = mclient.get("/api/v1/map").json()
    assert d["truncated"] is True and own not in json.dumps(d)
    named = [b["query"] for i, b in fake.searches() if i == "deckhead-suricata" and b["query"].startswith("(src_ip:") and b["max_hits"] == 0]
    assert named and all(" AND NOT ((sensor:" in q for q in named)


def test_map_bands_are_null_for_sources_the_ranking_did_not_score(mclient, loaded):
    # 50 sources are scored per range: the scanner, the agent, the person and the 47 busiest of the rest
    for i in range(50):
        loaded.add("deckhead-decoy", decoy(T0 + i, f"192.0.2.{50 + i}"), decoy(T0 + 60 + i, f"192.0.2.{50 + i}"))
    for i in range(20):
        loaded.add("deckhead-decoy", decoy(T0 + 200 + i, f"198.51.100.{130 + i}"))
    d = mclient.get("/api/v1/map").json()
    fr = node(d, "FR")
    assert fr["sources"] == 20 and fr["scored"] == 0 and fr["max_band"] is None
    assert len(fr["top_sources"]) == config.MAP_NODE_TOP
    assert all(s["band"] is None and s["score"] is None for s in fr["top_sources"])  # null, never "unlikely"
    us = node(d, "US")
    assert us["sources"] == 51 and us["scored"] == 48 and us["max_band"] == "unlikely"
    assert all(s["band"] is not None for s in us["top_sources"])  # scored ones are listed first
    assert sum(n["scored"] for n in d["nodes"]) == config.MAX_SOURCES
    fr_asn = next(a for a in d["asns"] if a["asn"] == 64501)
    assert fr_asn["max_band"] is None and fr_asn["sources"] == 20 and len(fr_asn["org"]) == config.GEO_ORG_MAX_CHARS
    assert node(d, "DE")["max_band"] == "strong"
    assert {n["max_band"] for n in d["nodes"]} <= {None, *(b for _lo, b in scoring.BANDS)}


def test_map_unlocated_sources(mclient, fake):
    fake.add("deckhead-decoy", decoy(NOW - 10, "10.1.2.3"), decoy(NOW - 11, "10.1.2.3"),  # private
             decoy(NOW - 12, "192.0.2.200"),  # in neither database
             decoy(NOW - 13, "192.0.2.130"),  # a country code without a row in the table, but a network
             decoy(NOW - 14, "fe80::1"), decoy(NOW - 15, AGENT_IP), decoy(NOW - 16, "not-an-address"))  # fmt: skip
    d = mclient.get("/api/v1/map").json()
    assert d["unlocated"] == {"sources": 4, "events": 5} and d["totals"] == {"sources": 5, "events": 6}
    assert [n["country"] for n in d["nodes"]] == ["DE"]
    assert d["totals"]["sources"] == d["unlocated"]["sources"] + sum(n["sources"] for n in d["nodes"])
    assert d["totals"]["events"] == d["unlocated"]["events"] + sum(n["events"] for n in d["nodes"])
    nowhere = next(a for a in d["asns"] if a["asn"] == 64497)
    assert nowhere == {"asn": 64497, "org": "Example Nowhere", "hosting": False, "countries": [], "sources": 1, "events": 1,
                       "max_band": "unlikely"}  # fmt: skip
    assert d["sensors"][0]["events"] == 7  # every event that reached the sensor, located or not


def test_map_says_when_the_address_cap_was_hit_and_still_shows_scored_sources(mclient, loaded, monkeypatch):
    monkeypatch.setattr(config, "MAP_MAX_SOURCES", 2)
    d = mclient.get("/api/v1/map").json()
    assert d["truncated"] is True
    # the decoy index kept its two busiest addresses; the person (16 events, scored) was below the cut and is counted by name
    assert node(d, "US")["events"] == 16 and node(d, "US")["top_sources"][0]["src_ip"] == HUMAN_IP
    assert node(d, "NL")["events"] == 241 and node(d, "DE")["events_by_log_type"] == {"cowrie": 8, "decoy": 30, "suricata": 3}
    named = [b for _i, b in loaded.searches() if b["max_hits"] == 0 and b["query"].startswith("(src_ip:") and "sensors" in json.dumps(b["aggs"])]
    assert len(named) >= 3 and all(b["aggs"]["ips"]["terms"]["size"] <= config.MAX_SOURCES for b in named)


def test_map_without_truncation_asks_each_index_once(mclient, loaded):
    d = mclient.get("/api/v1/map?limit=100").json()
    assert d["truncated"] is False
    mine = [(i, b) for i, b in loaded.searches() if "ips" in b.get("aggs", {}) and b["aggs"]["ips"]["terms"]["size"] == config.MAP_MAX_SOURCES]
    assert sorted(i for i, _b in mine) == ["deckhead-cowrie", "deckhead-decoy", "deckhead-suricata"]
    for _i, b in mine:
        assert b["max_hits"] == 0 and b["query"] == "*" and b["end_timestamp"] - b["start_timestamp"] == 86_400
        assert b["aggs"]["ips"]["aggs"]["sensors"]["terms"] == {"field": "sensor", "size": config.MAP_SENSORS_PER_SOURCE}
        assert b["aggs"]["sensors"]["terms"]["size"] == config.MAX_SENSORS
    # every address on every sensor must still fit Quickwit's bucket limit (a real 0.9.3 answers 500 beyond it)
    assert config.MAP_MAX_SOURCES * (1 + config.MAP_SENSORS_PER_SOURCE) + config.MAX_SENSORS <= config.QW_BUCKET_LIMIT == 65_000
    assert 1_000 <= config.MAP_MAX_SOURCES <= 5_000
    n = len(loaded.requests)
    assert mclient.get("/api/v1/map?limit=100").json() == d and len(loaded.requests) == n  # cached


def test_map_reuses_what_the_overview_already_scored(mclient, loaded):
    def fetches() -> int:
        return sum(1 for _i, b in loaded.searches() if b["max_hits"] == config.SOURCE_EVENTS_PER_INDEX)

    mclient.get("/api/v1/sources?limit=25")  # what the Overview asks for
    n = fetches()
    d = mclient.get("/api/v1/map").json()  # ranks 50: the same three sources, scored already
    assert n == 9 and fetches() == n and node(d, "DE")["max_band"] == "strong"


def test_map_limit_bounds_the_network_list(mclient, loaded):
    d = mclient.get("/api/v1/map?limit=1").json()
    assert [a["asn"] for a in d["asns"]] == [14061] and len(d["nodes"]) == 3
    many = mclient.get("/api/v1/map?limit=100").json()
    assert len(many["asns"]) == 3


def test_map_lists_at_most_five_networks_and_sources_per_country(mclient, fake):
    fake.add("deckhead-decoy", *(decoy(NOW - 100 - i - 10 * j, f"192.0.2.{10 + i}") for i in range(9) for j in range(i + 1)))
    us = node(mclient.get("/api/v1/map").json(), "US")
    assert us["sources"] == 9 and len(us["top_sources"]) == 5 and len(us["top_asns"]) == 1
    assert [s["events"] for s in us["top_sources"]] == [9, 8, 7, 6, 5]  # all scored with nothing to find: busiest first


def test_map_has_no_per_address_data_outside_top_sources(mclient, loaded):
    d = mclient.get("/api/v1/map").json()
    for n in d["nodes"]:
        n.pop("top_sources")
    text = json.dumps(d)
    for ip in (AGENT_IP, SCANNER_IP, HUMAN_IP):
        assert ip not in text


@pytest.mark.parametrize("why", ["missing", "asn_only_missing"])
def test_map_without_a_database_still_answers(fake, settings, loaded, dbs, tmp_path, why):
    if why == "missing":
        s = replace(settings, geo_country_db=tmp_path / "none-c.mmdb", geo_asn_db=tmp_path / "none-a.mmdb")
        app = create_app(s, transport=fake.transport(), clock=lambda: NOW)
    else:
        g = Geo(Reader(dbs[0]), None, ("the network (ASN) database is not installed (x.mmdb): networks are not shown",), TEST_UNROUTABLE)
        app = create_app(settings, transport=fake.transport(), clock=lambda: NOW, geo=g)
    with TestClient(app) as c:
        r = c.get("/api/v1/map")
        assert r.status_code == 200
        d = r.json()
        if why == "missing":
            assert d["geo_db"] is None and d["nodes"] == [] and d["asns"] == []
            assert d["unlocated"] == d["totals"] == {"sources": 3, "events": 298}
            assert "country database is not installed" in d["errors"]["geo"] and str(tmp_path) not in d["errors"]["geo"]
            mine = [b for _i, b in fake.searches() if "ips" in b.get("aggs", {})]
            assert len(mine) == 3 and len(fake.searches()) == 5  # nothing to colour: the ranking is not run (the other two learn the sensors' addresses)
        else:
            assert d["geo_db"]["build"] == "2026-11" and [n["country"] for n in d["nodes"]] == ["NL", "DE", "US"]
            assert d["asns"] == [] and all(n["top_asns"] == [] for n in d["nodes"]) and "networks are not shown" in d["errors"]["geo"]
            assert node(d, "DE")["max_band"] == "strong"
        assert [s["id"] for s in d["sensors"]] == list(SENSORS) and d["sensors"][1]["events"] == 241
        # and nothing else minds
        assert c.get("/healthz").text == "ok" and c.get("/api/v1/sources").status_code == 200
        assert c.get("/api/v1/overview").status_code == 200 and c.get("/api/v1/me").status_code == 200


def test_map_default_app_has_no_database_and_starts(client, loaded):
    d = client.get("/api/v1/map").json()  # the default paths under /opt/deckhead/geo do not exist here
    assert d["geo_db"] is None and "geo" in d["errors"] and d["totals"]["sources"] == 3


def test_map_reports_a_failing_index_and_keeps_the_rest(mclient, loaded):
    loaded.fail_index = "deckhead-suricata"
    d = mclient.get("/api/v1/map").json()
    assert "could not find" in d["errors"]["deckhead-suricata"] and set(d["errors"]) == {"deckhead-suricata"}
    assert node(d, "DE")["events_by_log_type"] == {"cowrie": 8, "decoy": 30, "suricata": 0}


def test_map_survives_quickwit_refusing_the_aggregation(mclient, loaded):
    loaded.bucket_limit = 2  # what a real Quickwit does past 65,000 buckets: HTTP 500 for that index
    r = mclient.get("/api/v1/map")
    d = r.json()
    assert r.status_code == 200 and d["nodes"] == [] and d["totals"] == {"sources": 0, "events": 0}
    assert "bucket limit was exceeded" in d["errors"]["deckhead-decoy"] and d["geo_db"] is not None


def test_map_respects_the_time_range(mclient, loaded):
    d = mclient.get(f"/api/v1/map?from={int(T0) - 700}&to={int(T0) - 300}").json()
    assert (d["from"], d["to"]) == (int(T0) - 700, int(T0) - 300) and [n["country"] for n in d["nodes"]] == ["NL"]


@pytest.mark.parametrize("qs", ["limit=0", "limit=101", "limit=abc", "limit=1.5", "limit=-1", "from=abc", "to=abc", "from=10&to=5",
                                f"from=1&to={int(NOW)}", f"to={int(NOW) + 10_000}", f"from={int(NOW) - 32 * 86_400}&to={int(NOW)}"])  # fmt: skip
def test_map_query_validation(mclient, fake, qs):
    r = mclient.get(f"/api/v1/map?{qs}")
    assert r.status_code == 400 and set(r.json()["error"]) == {"code", "message"}
    assert fake.requests == []


def test_map_is_get_only_and_carries_the_security_headers(mclient, fake):
    assert mclient.post("/api/v1/map", json={}).status_code == 405
    r = mclient.get("/api/v1/map")
    assert "script-src 'self'" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    for method, path, _body in fake.requests:
        assert (method, path.rsplit("/", 1)[-1]) == ("POST", "search")


def test_map_org_names_travel_as_plain_bounded_text(mclient, fake):
    fake.add("deckhead-decoy", decoy(NOW - 10, "198.51.100.200"))
    raw = mclient.get("/api/v1/map").text
    org = json.loads(raw)["asns"][0]["org"]
    assert "<b>" in org and len(org) == 80 and "\x00" not in org and "\\u0000" not in raw  # text for textContent, control characters gone


def test_attribution_is_part_of_the_contract():
    assert ATTRIBUTION == {"name": "DB-IP Lite", "attribution": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}
    assert all(isinstance(ipaddress.ip_network(str(n)), (ipaddress.IPv4Network, ipaddress.IPv6Network)) for n in UNROUTABLE)
