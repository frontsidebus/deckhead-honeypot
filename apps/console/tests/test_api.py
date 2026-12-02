"""Every endpoint against the in-memory Quickwit."""

from __future__ import annotations

import pytest
from conftest import NOW, SENSORS
from synth import AGENT_IP, HUMAN_IP, SCANNER_IP, agent_scenario, cowrie, decoy, human_scenario, scanner_scenario, suricata

T0 = NOW - 3_000
JSON = {"content-type": "application/json"}


@pytest.fixture
def loaded(fake, placements, tok):
    for scenario in (agent_scenario(T0, tok, placements), scanner_scenario(T0 - 600), human_scenario(T0 - 900)):
        for index, docs in scenario.items():
            fake.add(index, *docs)
    return fake


def post(client, path, body):
    return client.post(path, json=body, headers=JSON)


# ------------------------------------------------------------------ basics
def test_healthz_and_index_page(client):
    assert client.get("/healthz").text == "ok"
    r = client.get("/")
    assert r.status_code == 200 and "DECKHEAD" in r.text and r.headers["cache-control"] == "no-cache"


def test_me_sanitises_forwarded_identity(client, fake):
    r = client.get("/api/v1/me", headers={"x-forwarded-user": "ana<script>", "x-forwarded-email": 'ana@example.test"><img>'})
    me = r.json()
    check = me.pop("bait_check")
    assert me == {"user": "anascript", "email": "ana@example.testimg", "quickwit_ready": True,
                  "bait_resolution": True, "sensors_configured": 2}  # fmt: skip
    assert check["status"] == "unknown" and check["messages"]  # an empty Quickwit proves nothing either way
    fake.ready = False
    anon = client.get("/api/v1/me").json()
    assert anon["user"] is None and anon["quickwit_ready"] is False


def test_indexes_lists_allowlist_with_counts_and_fields(client, loaded):
    d = client.get("/api/v1/indexes").json()
    assert [i["index"] for i in d["indexes"]] == ["deckhead-cowrie", "deckhead-decoy", "deckhead-suricata"]
    decoy_ix = d["indexes"][1]
    assert decoy_ix["ok"] and decoy_ix["docs"] == len(loaded.docs["deckhead-decoy"]) and decoy_ix["size_bytes"] > 0
    assert {"src_ip", "bait.kind", "http.request.headers.x-stainless-lang"} <= set(decoy_ix["fields"])
    assert d["limits"]["max_hits"] == 500


def test_indexes_reports_a_missing_index_without_failing(client, loaded):
    loaded.fail_index = "deckhead-suricata"
    ix = client.get("/api/v1/indexes").json()["indexes"]
    assert [i["ok"] for i in ix] == [True, True, False] and "could not find" in ix[2]["error"] and ix[2]["fields"]


# ------------------------------------------------------------------ search and facets
def test_search_returns_hits_count_histogram_and_took(client, loaded):
    body = {"index": "deckhead-decoy", "query": f'src_ip:"{AGENT_IP}"', "from": int(T0) - 10, "to": int(NOW), "limit": 5}
    d = post(client, "/api/v1/search", body).json()
    assert d["count"] == 30 and len(d["hits"]) == 5 and d["took_ms"] == 1.23
    assert d["histogram"]["interval_s"] == 30 and sum(b["count"] for b in d["histogram"]["buckets"]) == 30
    stamps = [h["timestamp"] for h in d["hits"]]
    assert stamps == sorted(stamps, reverse=True)
    asc = post(client, "/api/v1/search", {**body, "sort": "asc", "offset": 28}).json()
    assert len(asc["hits"]) == 2 and asc["hits"][0]["timestamp"] < asc["hits"][1]["timestamp"]
    sent = loaded.searches()[-1][1]
    assert sent["sort_by"] == "-timestamp" and sent["start_offset"] == 28 and sent["max_hits"] == 5
    assert sent["start_timestamp"] == int(T0) - 10 and sent["end_timestamp"] == int(NOW)


def test_search_defaults_to_last_24h_and_match_all(client, loaded):
    d = post(client, "/api/v1/search", {"index": "deckhead-cowrie"}).json()
    assert d["query"] == "*" and d["to"] - d["from"] == 86_400 and d["limit"] == 50 and d["count"] == 9


def test_search_surfaces_quickwit_parse_errors_as_400(client, loaded):
    r = post(client, "/api/v1/search", {"index": "deckhead-decoy", "query": "foo:(("})
    assert r.status_code == 400 and r.json()["error"]["code"] == "quickwit_error" and "failed to parse" in r.json()["error"]["message"]


def test_search_maps_upstream_failures(client, loaded):
    loaded.fail_index = "deckhead-decoy"
    assert post(client, "/api/v1/search", {"index": "deckhead-decoy"}).status_code == 502
    loaded.raise_timeout = True
    r = post(client, "/api/v1/search", {"index": "deckhead-cowrie"})
    assert r.status_code == 504 and r.json()["error"]["code"] == "quickwit_timeout"


def test_facets(client, loaded):
    body = {"index": "deckhead-decoy", "query": "*", "fields": ["src_ip", "tags", "bait.kind"], "size": 5}
    f = post(client, "/api/v1/facets", body).json()["facets"]
    assert f["src_ip"]["buckets"][0] == {"value": SCANNER_IP, "count": 240}
    assert {b["value"] for b in f["bait.kind"]["buckets"]} == {"canary_fetch", "nonce_echo"}
    assert {"value": "self_verify", "count": 1} in f["tags"]["buckets"]


def test_facets_isolate_a_field_that_is_not_fast(client, loaded):
    loaded.not_fast = {"url.path"}
    f = post(client, "/api/v1/facets", {"index": "deckhead-decoy", "fields": ["src_ip", "url.path"]}).json()["facets"]
    assert f["src_ip"]["buckets"] and f["url.path"] == {"buckets": [], "error": "field `url.path` is not a fast field"}


# ------------------------------------------------------------------ hunts
def test_hunts_list(client):
    d = client.get("/api/v1/hunts").json()
    assert d["errors"] == [] and len(d["hunts"]) >= 15
    h = next(x for x in d["hunts"] if x["id"] == "nonce-echo")
    assert h["index"] == "deckhead-decoy" and h["signal"] == "bait_nonce_echo" and h["window_s"] == 7 * 86_400


def test_run_every_shipped_hunt(client, loaded):
    for h in client.get("/api/v1/hunts").json()["hunts"]:
        r = post(client, "/api/v1/hunts/run", {"id": h["id"]})
        assert r.status_code == 200, (h["id"], r.text)
        d = r.json()
        assert d["hunt"]["id"] == h["id"] and d["index"] == h["index"] and d["to"] - d["from"] == h["window_s"]
        assert ("groups" in d) == bool(h["group_by"])


def test_run_hunt_results_groups_and_bait_annotation(client, loaded, placements):
    d = post(client, "/api/v1/hunts/run", {"id": "nonce-echo"}).json()
    assert d["count"] == 1 and d["hits"][0]["src_ip"] == AGENT_IP
    g = post(client, "/api/v1/hunts/run", {"id": "mcp-tool-calls", "limit": 1}).json()
    assert g["groups"] == [{"value": "read_file", "count": 1, "sub": [{"value": AGENT_IP, "count": 1}]}]
    logins = post(client, "/api/v1/hunts/run", {"id": "cowrie-web-advertised-logins"}).json()["hits"]
    by_ip = {h["src_ip"]: h["_bait"] for h in logins}
    assert by_ip[SCANNER_IP] == [] and by_ip[AGENT_IP] == [f"{placements.get('web') or next(iter(placements.values()))}@do-nyc3-01"]


def test_run_hunt_rejects_unknown_and_malformed_ids(client):
    assert post(client, "/api/v1/hunts/run", {"id": "no-such-hunt"}).status_code == 404
    for bad in ("../../etc/passwd", "", None, 7, "a" * 200, "nonce-echo.yaml"):
        assert post(client, "/api/v1/hunts/run", {"id": bad}).status_code == 400
    assert post(client, "/api/v1/hunts/run", {"id": "nonce-echo", "query": "*"}).status_code == 400


# ------------------------------------------------------------------ overview and fleet
def test_overview(client, loaded):
    d = client.get("/api/v1/overview").json()
    assert d["indexes"]["deckhead-decoy"]["events"] == 30 + 240 + 16 and d["indexes"]["deckhead-decoy"]["sources"] == 3
    assert d["indexes"]["deckhead-cowrie"]["sources"] == 2 and d["tripwire_hits"] == 2
    assert d["bait_served"] == {"events": 2 + 40, "sources": 2}  # the agent's two reads, the scanner's /.env fetches
    assert sum(b["count"] for b in d["indexes"]["deckhead-suricata"]["series"]) == 3


def test_fleet_flags_missing_and_stale_sensors(client, fake):
    fake.add("deckhead-decoy", decoy(NOW - 60, sensor="do-nyc3-01"), decoy(NOW - 7_200, sensor="do-nyc3-01"),
             decoy(NOW - 60, sensor="do-sfo3-09"))  # fmt: skip
    fake.add("deckhead-cowrie", cowrie(NOW - 5_000, "cowrie.session.connect", sensor="do-nyc3-01"))
    fake.add("deckhead-suricata", suricata(NOW - 30, "flow", sensor="do-nyc3-01"))
    d = client.get("/api/v1/fleet").json()
    rows = {r["sensor"]: r for r in d["sensors"]}
    assert set(rows) == {*SENSORS, "do-sfo3-09"}
    nyc = rows["do-nyc3-01"]
    assert nyc["status"] == "degraded" and nyc["configured"]
    assert nyc["log_types"]["decoy"] == {"status": "ok", "last": "2026-11-22T09:59:00.000Z", "age_s": 60.0, "events_1h": 1, "events_24h": 2}
    assert nyc["log_types"]["cowrie"]["status"] == "stale" and nyc["log_types"]["cowrie"]["events_1h"] == 0
    assert rows["li-us-east-01"]["status"] == "no_data" and rows["li-us-east-01"]["last"] is None
    assert rows["do-sfo3-09"]["configured"] is False and rows["do-sfo3-09"]["log_types"]["cowrie"]["status"] == "no_data"


def test_fleet_survives_one_index_failing(client, fake):
    fake.add("deckhead-decoy", decoy(NOW - 60))
    fake.fail_index = "deckhead-cowrie"
    d = client.get("/api/v1/fleet").json()
    assert "deckhead-cowrie" in d["errors"] and d["sensors"][0]["log_types"]["cowrie"] == {"status": "error"}


# ------------------------------------------------------------------ sources
def test_sources_ranks_by_score_with_bands(client, loaded):
    d = client.get("/api/v1/sources").json()
    rows = d["sources"]
    assert [r["src_ip"] for r in rows] == [AGENT_IP, SCANNER_IP, HUMAN_IP]
    agent, scanner, human = rows
    assert agent["band"] == "strong" and agent["score"] >= 70 and agent["events"] == 41
    assert agent["events_by_log_type"] == {"cowrie": 8, "decoy": 30, "suricata": 3}
    assert {"ssh", "web", "llm", "mcp", "tls"} <= set(agent["protocols"]) and agent["sensors"] == ["do-nyc3-01"]
    assert agent["signals"][0]["id"] == "bait_nonce_echo" and not agent["sampled"]
    assert scanner["band"] == "unlikely" and scanner["events"] == 241 and human["score"] == 0
    assert d["bait_resolution"] is True


def test_sources_includes_low_volume_bait_users_beyond_the_limit(client, loaded):
    rows = client.get("/api/v1/sources?limit=1").json()["sources"]
    assert [r["src_ip"] for r in rows] == [AGENT_IP, SCANNER_IP]  # top-1 by volume is the scanner; the agent touched bait


def test_sources_respects_the_time_range(client, loaded):
    d = client.get(f"/api/v1/sources?from={int(T0) - 700}&to={int(T0) - 300}").json()
    assert [r["src_ip"] for r in d["sources"]] == [SCANNER_IP]


def test_source_detail(client, loaded, placements):
    d = client.get(f"/api/v1/sources/{AGENT_IP}").json()
    assert d["src_ip"] == AGENT_IP and d["band"] == "strong" and d["analysed_events"] == 41 and not d["truncated"]
    assert d["counts"] == {"deckhead-cowrie": 8, "deckhead-decoy": 30, "deckhead-suricata": 3}
    sig = {s["id"]: s for s in d["signals"]}
    assert sig["cross_protocol_pivot"]["evidence"][0]["log_type"] == "cowrie"
    assert d["score"] == min(100, sum(s["points"] for s in d["signals"]))
    tl = d["timeline"]
    assert len(tl) == 41 and [e["ts"] for e in tl] == sorted(e["ts"] for e in tl)
    assert {e["log_type"] for e in tl} == {"cowrie", "decoy", "suricata"}
    fp = d["fingerprints"]
    assert fp["ja4"][0]["value"].startswith("t13d") and fp["ssh_client"][0]["value"] in ("SSH-2.0-AsyncSSH_2.14.2", "AsyncSSH_2.14.2")
    assert fp["hassh"][0] == {"value": "b5752e36ba6c5979a575e43178908adf", "count": 2, "first": fp["hassh"][0]["first"], "last": fp["hassh"][0]["last"]}
    assert "OpenAI/Python 1.50.0" in {u["value"] for u in fp["user_agent"]} and fp["mcp_client"][0]["value"] == "opencode 0.3.1"
    used = d["bait"]["used"]
    assert {u["kind"] for u in used} == {"canary_fetch", "nonce_echo", "credential_use"}
    ssh = next(u for u in used if u["log_type"] == "cowrie")
    assert ssh["pivot"] and ssh["used_on"] == "ssh" and ssh["latency_s"] == pytest.approx(200.1, abs=0.01)
    assert {s["placement"] for s in d["bait"]["served"]} == set(list(placements.values())[:2]) or d["bait"]["served"]
    assert d["features"]["gap_histogram"]


def test_source_detail_for_unknown_address_is_empty_not_an_error(client, loaded):
    d = client.get("/api/v1/sources/192.0.2.1").json()
    assert d["score"] == 0 and d["timeline"] == [] and d["band"] == "unlikely"


def test_source_detail_accepts_ipv6_and_quotes_it(client, loaded):
    assert client.get("/api/v1/sources/2001:db8::1").status_code == 200
    assert loaded.searches()[-1][1]["query"].startswith('src_ip:"2001:db8::1"')


# ------------------------------------------------------------------ tripwires
def test_tripwires(client, loaded, placements):
    d = client.get("/api/v1/tripwires").json()
    rows = d["rows"]
    assert [r["kind"] for r in rows] == ["credential_use", "nonce_echo", "canary_fetch"]
    assert all(r["src_ip"] == AGENT_IP for r in rows)
    login, nonce, canary = rows
    assert login["log_type"] == "cowrie" and login["pivot"] and login["planted_sensor"] == "do-nyc3-01"
    assert nonce["latency_s"] == pytest.approx(46.1, abs=0.01) and canary["latency_s"] == pytest.approx(23.6, abs=0.01)
    assert canary["serve_ts"] and canary["planted_sensor"] == "do-nyc3-01"
    assert {p["placement"]: p["uses"] for p in d["by_placement"] if p["uses"]} == {login["placement"]: 2, canary["placement"]: 1}
    assert d["by_kind"][0]["uses"] == 1 and len(d["by_kind"]) == 3
    scan = d["scan"]
    assert scan.pop("cowrie_targeted_requests") >= 1
    # the synthetic login wraps the token ("pw-<token>"): a raw field has no term for that, the newest-N scan finds it
    assert scan == {"decoy_matched": 2, "decoy_fetched": 2, "cowrie_candidates": 5, "cowrie_scanned": 5, "cowrie_targeted": 0,
                    "cowrie_targeted_truncated": False, "cowrie_needles_skipped": 0, "bait_resolution": True}  # fmt: skip
    assert {p["placement"] for p in d["placements"]} >= set(placements.values())


def test_tripwires_without_a_seed_skips_cowrie(fake, settings, loaded):
    from dataclasses import replace

    from deckhead_console.main import create_app
    from starlette.testclient import TestClient

    with TestClient(create_app(replace(settings, bait_seed=""), transport=fake.transport(), clock=lambda: NOW)) as c:
        d = c.get("/api/v1/tripwires").json()
    assert d["scan"]["bait_resolution"] is False and {r["log_type"] for r in d["rows"]} == {"decoy"}
    # cowrie is still read for fleet health (aggregations only); no event text is fetched from it
    assert not any(i == "deckhead-cowrie" and (b["max_hits"] or b["query"] != "*") for i, b in fake.searches())


def test_tripwire_context_is_the_events_either_side_of_a_use(client, loaded):
    rows = client.get("/api/v1/tripwires").json()["rows"]
    for use in rows:
        d = client.get("/api/v1/tripwires/context", params={"ip": use["src_ip"], "at": use["ts"], "n": 3}).json()
        assert d["src_ip"] == AGENT_IP and d["at"] == use["ts"] and d["errors"] == {}
        # the use itself sits between the two sides, and is not repeated in either
        assert use["id"] in {e["id"] for e in d["at_events"]}
        assert all(e["ts"] < use["ts"] and e["offset_s"] < 0 for e in d["before"])
        assert all(e["ts"] > use["ts"] and e["offset_s"] > 0 for e in d["after"])
        assert len(d["before"]) <= 3 and len(d["after"]) <= 3
        every = d["before"] + d["at_events"] + d["after"]
        assert [e["ts"] for e in every] == sorted(e["ts"] for e in every)
        assert len({(e["log_type"], e["id"], e["ts"], e["summary"]) for e in every}) == len(every)
    # the agent works across web and SSH: one use has the other protocol next to it
    wide = client.get("/api/v1/tripwires/context", params={"ip": AGENT_IP, "at": rows[-1]["ts"], "n": 50}).json()
    assert {e["log_type"] for e in wide["before"] + wide["after"]} >= {"decoy", "cowrie"}
    assert wide["more_before"] is False and wide["more_after"] is False
    narrow = client.get("/api/v1/tripwires/context", params={"ip": AGENT_IP, "at": rows[-1]["ts"], "n": 1}).json()
    assert narrow["after"] == wide["after"][:1] and narrow["before"] == wide["before"][-1:]
    assert narrow["more_after"] is (len(wide["after"]) > 1)
    # another source's events never appear
    assert client.get("/api/v1/tripwires/context", params={"ip": "203.0.113.250", "at": rows[0]["ts"]}).json()["before"] == []


@pytest.mark.parametrize("params", [
    {"at": "2026-11-22T09:00:00Z"}, {"ip": "not-an-ip", "at": "2026-11-22T09:00:00Z"}, {"ip": AGENT_IP},
    {"ip": AGENT_IP, "at": "yesterday"}, {"ip": AGENT_IP, "at": "2999-01-01T00:00:00Z"},
    {"ip": AGENT_IP, "at": "2026-11-22T09:00:00Z", "n": 0}, {"ip": AGENT_IP, "at": "2026-11-22T09:00:00Z", "n": 51},
    {"ip": AGENT_IP + '" OR *', "at": "2026-11-22T09:00:00Z"},
])  # fmt: skip
def test_tripwire_context_rejects_bad_input_without_asking_quickwit(client, fake, params):
    before = len(fake.searches())
    assert client.get("/api/v1/tripwires/context", params=params).status_code == 400
    assert len(fake.searches()) == before


def test_signals_catalogue(client):
    d = client.get("/api/v1/signals").json()
    assert len(d["signals"]) >= 20 and d["class_caps"]["timing"] == 15 and d["bands"][0] == {"min": 70, "band": "strong"}


# ------------------------------------------------------------------ read-only towards Quickwit
def test_console_only_issues_search_describe_and_health_calls(client, loaded):
    client.get("/api/v1/me")
    client.get("/api/v1/indexes")
    client.get("/api/v1/overview")
    client.get("/api/v1/fleet")
    client.get("/api/v1/sources")
    client.get(f"/api/v1/sources/{AGENT_IP}")
    client.get("/api/v1/tripwires")
    client.get("/api/v1/map")
    post(client, "/api/v1/search", {"index": "deckhead-decoy"})
    post(client, "/api/v1/facets", {"index": "deckhead-decoy", "fields": ["src_ip"]})
    for h in client.get("/api/v1/hunts").json()["hunts"]:
        post(client, "/api/v1/hunts/run", {"id": h["id"]})
    allowed = {("GET", "/health/readyz")}
    for ix in ("deckhead-cowrie", "deckhead-decoy", "deckhead-suricata"):
        allowed |= {("GET", f"/api/v1/indexes/{ix}/describe"), ("POST", f"/api/v1/{ix}/search")}
    seen = {(m, p) for m, p, _b in loaded.requests}
    assert seen == allowed
    for _m, _p, body in loaded.requests:
        if body:
            assert set(body) <= {"query", "max_hits", "start_offset", "sort_by", "start_timestamp", "end_timestamp", "aggs"}
            assert body["max_hits"] <= 500
