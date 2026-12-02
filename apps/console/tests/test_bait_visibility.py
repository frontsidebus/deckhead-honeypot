"""Regressions for three ways bait activity used to go unseen: honey SSH logins buried under brute
force, serves that were never counted, and a wrong seed or sensor list that failed silently."""

from __future__ import annotations

import logging
from dataclasses import replace

import deckhead_bait
import pytest
from conftest import NOW, SEED, SENSORS, run
from deckhead_console import config, tripwires
from deckhead_console.config import Settings
from deckhead_console.main import create_app
from deckhead_console.quickwit import Quickwit
from deckhead_console.validation import ApiError
from fake_quickwit import compile_query, TOKENIZED
from starlette.testclient import TestClient
from synth import AGENT_IP, SCANNER_IP, cowrie, decoy, suricata

T0 = NOW - 3_000
VISITOR = "198.51.100.23"


def brute_force(t0: float, n: int, ip: str | None = None) -> list[dict]:
    """`n` failed logins one second apart, from one address or spread over a /24."""
    return [cowrie(t0 + i, "cowrie.login.failed", ip or f"203.0.113.{i % 200 + 1}", session=f"bf{i}", username="root",
                   password=f"guess{i}") for i in range(n)]  # fmt: skip


def app_client(fake, settings):
    return TestClient(create_app(settings, transport=fake.transport(), clock=lambda: NOW))


def uses(client, **params) -> list[dict]:
    return client.get("/api/v1/tripwires", params=params).json()["rows"]


# ------------------------------------------------------------------ bug 1: buried honey logins
def test_honey_login_followed_by_700_failed_logins_is_still_listed(client, fake, placements, tok):
    token = tok("do-nyc3-01", placements["web"])
    fake.add("deckhead-cowrie", cowrie(T0, "cowrie.login.success", VISITOR, username="deploy", password=token))
    fake.add("deckhead-cowrie", *brute_force(T0 + 10, 700))
    d = client.get("/api/v1/tripwires").json()
    assert [(r["src_ip"], r["kind"], r["placement"], r["planted_sensor"]) for r in d["rows"]] == [
        (VISITOR, "credential_use", placements["web"], "do-nyc3-01")
    ]
    scan = d["scan"]
    assert scan["cowrie_candidates"] == 701 and scan["cowrie_scanned"] == config.TRIPWIRE_COWRIE_SCAN  # the backstop alone misses it
    assert scan["cowrie_targeted"] == 1 and not scan["cowrie_targeted_truncated"] and scan["cowrie_needles_skipped"] == 0


def test_buried_derived_secrets_usernames_and_commands_are_found(client, fake, placements, tok):
    web, other = tok("do-nyc3-01", placements["web"]), tok("li-us-east-01", placements["ssh"])
    fake.add(
        "deckhead-cowrie",
        cowrie(T0, "cowrie.login.failed", VISITOR, session="a", username="admin", password=deckhead_bait.password(web)),
        cowrie(T0 + 1, "cowrie.login.failed", VISITOR, session="a", username=other, password="x"),
        cowrie(T0 + 2, "cowrie.command.input", VISITOR, session="a", input=f"curl -H 'X-Client-Ref: {web}' http://app.example.test/"),
        cowrie(T0 + 3, "cowrie.command.input", VISITOR, session="a", input=f"export KEY={deckhead_bait.api_key(web)}; env"),
        *brute_force(T0 + 10, 700),
    )  # fmt: skip
    rows = uses(client)
    assert [(r["kind"], r["placement"], r["planted_sensor"]) for r in reversed(rows)] == [
        ("credential_use", placements["web"], "do-nyc3-01"), ("credential_use", placements["ssh"], "li-us-east-01"),
        ("token_in_command", placements["web"], "do-nyc3-01"), ("token_in_command", placements["web"], "do-nyc3-01"),
    ]  # fmt: skip


def test_substring_and_uppercase_passwords_are_found_by_the_backstop_inside_its_window(client, fake, placements, tok):
    token = tok("do-nyc3-01", placements["web"])
    fake.add(
        "deckhead-cowrie",
        cowrie(T0 + 800, "cowrie.login.failed", VISITOR, username="deploy", password=f"pw-{token}!"),
        cowrie(T0 + 801, "cowrie.login.failed", VISITOR, username="deploy", password=token.upper()),
        *brute_force(T0, 700),
    )
    d = client.get("/api/v1/tripwires").json()
    assert [r["src_ip"] for r in d["rows"]] == [VISITOR, VISITOR] and d["scan"]["cowrie_targeted"] == 0


def test_a_substring_password_outside_the_backstop_window_is_the_known_gap(client, fake, placements, tok):
    """`password` is a raw field: Quickwit has one term per whole value, so no bounded query finds a
    token inside a longer password. Pinned so the limit is a decision, not a surprise."""
    fake.add("deckhead-cowrie", cowrie(T0, "cowrie.login.failed", VISITOR, password="pw-" + tok("do-nyc3-01", placements["web"])))
    fake.add("deckhead-cowrie", *brute_force(T0 + 10, 700))
    assert uses(client) == []


def test_targeted_queries_are_bounded_and_cover_every_needle(bait_ctx):
    queries, skipped = tripwires.cowrie_bait_queries(bait_ctx.needles, config.BAIT_QUERY_CHARS, config.BAIT_QUERY_MAX_REQUESTS)
    assert skipped == 0 and 1 <= len(queries) <= config.BAIT_QUERY_MAX_REQUESTS
    assert all(len(q) <= config.BAIT_QUERY_CHARS for q in queries)
    joined = " ".join(queries)
    for sensor in SENSORS:
        for needle in deckhead_bait.needles(SEED, sensor):
            assert all(f'{f}:"{needle}"' in joined for f in ("password", "username", "input"))
    for q in queries:
        compile_query(q, TOKENIZED["deckhead-cowrie"])
    # raw tokens are asked for first, so a fleet too large for the bound loses derived secrets, not tokens
    few, left = tripwires.cowrie_bait_queries(bait_ctx.needles, 2_000, 2)
    assert len(few) == 2 and all(len(q) <= 2_000 for q in few) and 0 < left < len(bait_ctx.needles)
    asked = [n for n in bait_ctx.needles if f'password:"{n}"' in " ".join(few)]
    assert asked == list(bait_ctx.needles[: len(asked)]) and set(asked) <= bait_ctx.tokens
    assert tripwires.cowrie_bait_queries((), 2_000, 2) == ([], 0)


def test_cowrie_events_of_one_session_are_not_merged_into_one():
    """Real cowrie events carry no per-event id: only `session`, shared by the whole connection."""
    a = {"log_type": "cowrie", "session": "s1", "timestamp": "2026-11-22T09:10:00.000Z", "eventid": "cowrie.login.failed", "password": "a"}
    b = {**a, "timestamp": "2026-11-22T09:10:01.000Z", "password": "b"}
    assert tripwires.merge_events([a, b], [dict(b)], [dict(a)]) == [a, b]


def test_needles_never_reach_a_response_an_error_or_the_log(client, fake, bait_ctx, caplog):
    """The events here hold no bait at all, so any needle in an answer would have come from the console."""
    fake.add("deckhead-cowrie", *brute_force(T0, 40), *brute_force(T0, 400, SCANNER_IP))
    fake.add("deckhead-decoy", decoy(T0, SCANNER_IP, used=["made-up-placement"], bait_kind="nonce_echo"))
    paths = ["/api/v1/tripwires", "/api/v1/sources", f"/api/v1/sources/{SCANNER_IP}", "/api/v1/me", "/api/v1/overview", "/api/v1/fleet"]
    with caplog.at_level(logging.DEBUG):
        seen = "".join(client.get(p).text for p in paths)
        # Quickwit quotes a query it rejects: the fake does the same
        fake.reject_query = lambda q: 'password:"' in q
        failing = [client.get(p, params={"to": int(NOW) - 1}) for p in paths[:3]]
    assert any('password:"' in b["query"] for i, b in fake.searches() if i == "deckhead-cowrie")
    assert "withheld" in failing[0].json()["errors"]["deckhead-cowrie"]
    seen += "".join(r.text for r in failing) + caplog.text
    assert "bait token search failed" in caplog.text
    assert not [n for n in bait_ctx.needles if n in seen] and SEED not in seen

    async def raw_error() -> str:
        qw = Quickwit("http://quickwit.test:7280", transport=fake.transport())
        try:
            await qw.search("deckhead-cowrie", query=f'password:"{bait_ctx.needles[0]}"')
        except ApiError as e:
            return e.message
        finally:
            await qw.aclose()
        return ""

    assert bait_ctx.needles[0] in run(raw_error())  # which is why that message is never passed on


def _noise(n: int = 120) -> tuple[list[dict], list[dict]]:
    """`n` sources, each busier than a quiet visitor in both indexes."""
    ips = [f"203.0.113.{i + 1}" for i in range(n)]
    return ([decoy(T0 - 500 + i, ip, path=f"/probe/{j}", status=404) for i, ip in enumerate(ips) for j in range(3)],
            [cowrie(T0 + 300 + i, "cowrie.login.failed", ip, session=f"n{i}-{j}", username="root", password=f"g{j}")
             for i, ip in enumerate(ips) for j in range(3)])  # fmt: skip


def test_source_that_reads_env_then_logs_in_over_ssh_is_promoted_with_the_pivot(client, fake, placements, tok):
    web = placements["web"]
    d, c = _noise()
    fake.add("deckhead-decoy", *d, decoy(T0, VISITOR, path="/.env", served=[web]))
    fake.add("deckhead-cowrie", *c, cowrie(T0 + 90, "cowrie.login.success", VISITOR, username="deploy", password=tok("do-nyc3-01", web)))
    fake.add("deckhead-cowrie", *brute_force(T0 + 1_000, 700))  # and the login is long out of the newest-N window
    out = client.get("/api/v1/sources?limit=5").json()
    row = next(r for r in out["sources"] if r["src_ip"] == VISITOR)  # two events: below every busiest-N cut, never bait-tagged
    assert out["sources"][0] is row and row["events"] == 2 and row["events_by_log_type"] == {"cowrie": 1, "decoy": 1}
    assert {"cross_protocol_pivot", "bait_credential_use"} <= {s["id"] for s in row["signals"]}
    assert len(out["sources"]) == 6


def test_served_only_sources_are_not_promoted(client, fake, placements):
    d, c = _noise()
    fake.add("deckhead-decoy", *d, decoy(T0, VISITOR, path="/.env", served=[placements["web"]]))
    fake.add("deckhead-cowrie", *c)
    assert VISITOR not in [r["src_ip"] for r in client.get("/api/v1/sources?limit=5").json()["sources"]]


def test_honey_login_beyond_a_noisy_sources_sample_still_scores(client, fake, placements, tok):
    web = placements["web"]
    fake.add("deckhead-decoy", decoy(T0 - 60, VISITOR, path="/.env", served=[web]))
    # the honey login is past the oldest-N sample and before the newest-N window of its own source
    fake.add("deckhead-cowrie", *brute_force(T0, 600, VISITOR), *brute_force(T0 + 1_000, 600, VISITOR),
             cowrie(T0 + 900, "cowrie.login.success", VISITOR, username="deploy", password=deckhead_bait.password(tok("do-nyc3-01", web))))  # fmt: skip
    row = client.get("/api/v1/sources").json()["sources"][0]
    assert row["src_ip"] == VISITOR and row["sampled"] and "cross_protocol_pivot" in {s["id"] for s in row["signals"]}
    detail = client.get(f"/api/v1/sources/{VISITOR}").json()
    assert detail["truncated"] and "cross_protocol_pivot" in {s["id"] for s in detail["signals"]}
    ssh = [u for u in detail["bait"]["used"] if u["log_type"] == "cowrie"]
    assert len(ssh) == 1 and ssh[0]["pivot"] and ssh[0]["latency_s"] == pytest.approx(960, abs=0.01)
    # the top-up adds the bait event, not the source's whole login history
    assert detail["analysed_events"] == config.DETAIL_EVENTS_PER_INDEX + 2


# ------------------------------------------------------------------ bug 2: serves
def test_placements_served_only_used_and_neither(client, fake, placements, tok):
    used, read = placements["web"], placements["ssh"]
    idle = next(p for p in sorted(client.app.state.service.placements) if p not in (used, read))
    token = tok("do-nyc3-01", used)
    fake.add(
        "deckhead-decoy",
        decoy(T0, AGENT_IP, path="/", served=[used, read]),
        decoy(T0 + 5, AGENT_IP, path="/c/" + token, used=[used], bait_kind="canary_fetch"),
        # more serves than a page of hits can hold: the counts can only come from the aggregation
        *[decoy(T0 + 10 + i, f"203.0.113.{i % 150 + 1}", sensor="li-us-east-01", path="/robots.txt", served=[read]) for i in range(600)],
    )
    d = client.get("/api/v1/tripwires").json()
    rows = {p["placement"]: p for p in d["by_placement"]}
    assert set(rows) == set(client.app.state.service.placements)
    assert [p["placement"] for p in d["by_placement"][:2]] == [used, read]  # used first, then by serves
    assert all(p["uses"] == 0 and p["served"] == 0 for p in d["by_placement"][2:])
    assert (rows[used]["uses"], rows[used]["sources"], rows[used]["served"], rows[used]["served_sources"]) == (1, 1, 1, 1)
    assert rows[used]["last_served"] == "2026-11-22T09:10:00.000Z" and rows[used]["median_latency_s"] == pytest.approx(5)
    assert (rows[read]["uses"], rows[read]["served"], rows[read]["served_sources"]) == (0, 601, 151)
    assert rows[read]["last_served"] == "2026-11-22T09:20:09.000Z" and rows[read]["surface"] == "ssh"
    assert rows[idle] == {"placement": idle, "surface": rows[idle]["surface"], "uses": 0, "sources": 0, "pivots": 0,
                          "median_latency_s": None, "served": 0, "served_sources": 0, "last_served": None, "known": True}  # fmt: skip
    assert d["funnel"] == {"served_events": 601, "served_sources": 151, "uses": 1, "use_sources": 1}
    stats = [b for i, b in fake.searches() if "placements" in b.get("aggs", {})]
    assert len(stats) == 1 and stats[0]["max_hits"] == 0 and stats[0]["query"] == "bait.served:*"
    assert stats[0]["aggs"]["placements"] == {
        "terms": {"field": "bait.served", "size": config.TRIPWIRE_PLACEMENTS_MAX},
        "aggs": {"sources": {"cardinality": {"field": "src_ip"}}, "last": {"max": {"field": "timestamp"}}},
    }


def test_serves_respect_the_range_and_survive_a_field_that_is_not_fast(client, fake, placements):
    fake.add("deckhead-decoy", decoy(T0, AGENT_IP, served=[placements["web"]]), decoy(T0 - 9_000, SCANNER_IP, served=[placements["web"]]))
    d = client.get(f"/api/v1/tripwires?from={int(T0) - 60}&to={int(NOW)}").json()
    assert d["funnel"]["served_events"] == 1 and d["by_placement"][0]["served"] == 1
    fake.not_fast = {"bait.served"}
    d = client.get("/api/v1/tripwires").json()
    assert "not a fast field" in d["errors"]["deckhead-decoy"] and d["funnel"]["served_events"] is None
    assert all(p["served"] == 0 for p in d["by_placement"])


def test_overview_counts_serves_and_their_sources(client, fake, placements):
    fake.add("deckhead-decoy", *[decoy(T0 + i, f"192.0.2.{i % 3 + 1}", served=[placements["web"]]) for i in range(7)],
             decoy(T0, AGENT_IP), decoy(NOW - 90_000, AGENT_IP, served=[placements["web"]]))  # fmt: skip
    d = client.get("/api/v1/overview").json()
    assert d["bait_served"] == {"events": 7, "sources": 3} and d["tripwire_hits"] == 0


# ------------------------------------------------------------------ bug 3: self-check
def _fleet_events(fake, sensors=SENSORS) -> None:
    for s in sensors:
        fake.add("deckhead-decoy", decoy(NOW - 120, sensor=s))
        fake.add("deckhead-cowrie", cowrie(NOW - 120, "cowrie.session.connect", sensor=s))
        fake.add("deckhead-suricata", suricata(NOW - 120, "flow", sensor=s))


def _witness(placements, tok, sensor: str = "do-nyc3-01", **kw) -> dict:
    name = placements["web"]
    return decoy(NOW - 300, sensor=sensor, path="/c/" + tok(sensor, name), used=[name], bait_kind="canary_fetch", **kw)


def check_of(fake, settings) -> dict:
    with app_client(fake, settings) as c:
        return c.get("/api/v1/me").json()["bait_check"]


def test_check_is_ok_when_the_console_resolves_what_the_sensor_tagged(fake, settings, placements, tok):
    _fleet_events(fake)
    fake.add("deckhead-decoy", _witness(placements, tok))
    check = check_of(fake, settings)
    assert (check["status"], check["seed"], check["sensors"]) == ("ok", "ok", "ok") and "Seed confirmed" in check["messages"][0]


def test_wrong_seed_warns(fake, settings, placements, tok):
    _fleet_events(fake)
    fake.add("deckhead-decoy", _witness(placements, tok))
    check = check_of(fake, replace(settings, bait_seed="a-different-seed-not-a-secret"))
    assert (check["status"], check["seed"], check["sensors"]) == ("warn", "warn", "ok")
    text = " ".join(check["messages"])
    assert "BAIT_SEED does not match do-nyc3-01" in text and tok("do-nyc3-01", placements["web"]) not in text
    assert "a-different-seed" not in text and SEED not in text


def test_a_sensor_planting_under_another_id_warns(fake, settings, placements, tok):
    """The event says do-nyc3-01, but its tokens were derived for another id: nothing resolves."""
    _fleet_events(fake)
    name = placements["web"]
    fake.add("deckhead-decoy", decoy(NOW - 300, path="/c/" + tok("do-nyc3-1", name), used=[name], bait_kind="canary_fetch"))
    assert check_of(fake, settings)["seed"] == "warn"


def test_unknown_and_unseen_sensor_ids_warn(fake, settings, placements, tok):
    _fleet_events(fake, ("do-nyc3-01", "do-sfo3-09"))
    fake.add("deckhead-decoy", _witness(placements, tok))
    check = check_of(fake, settings)
    assert (check["status"], check["seed"], check["sensors"]) == ("warn", "ok", "warn")
    text = " ".join(check["messages"])
    assert "not in SENSOR_IDS: do-sfo3-09" in text and "no events in the last 7 d: li-us-east-01" in text


def test_no_data_is_unknown_not_ok(fake, settings, placements):
    check = check_of(fake, settings)
    assert (check["status"], check["seed"], check["sensors"]) == ("unknown", "unknown", "unknown")
    # sensors reporting, but nobody has used bait yet: still nothing to compare the seed against
    _fleet_events(fake)
    fake.add("deckhead-decoy", decoy(NOW - 300, served=[placements["web"]]))
    check = check_of(fake, settings)
    assert (check["status"], check["seed"], check["sensors"]) == ("unknown", "unknown", "ok") and "Seed unverified" in " ".join(check["messages"])


def test_uses_that_cannot_show_a_token_are_not_witnesses(fake, settings, placements):
    _fleet_events(fake)
    name = placements["web"]
    signed = decoy(NOW - 300, used=[name], bait_kind="credential_use", headers={"authorization": "Bearer [redacted len=120 sha256=0123456789ab]"})
    signed["jwt"] = {"alg": "HS256", "claim_names": ["sub"]}
    cut = decoy(NOW - 200, method="POST", used=[name], bait_kind="nonce_echo", body="x" * 64)
    cut["http"]["request"]["body_truncated"] = True
    fake.add("deckhead-decoy", signed, cut)
    assert check_of(fake, settings)["seed"] == "unknown"


def test_witness_reads_the_request_the_way_the_sensor_scanned_it(bait_ctx, placements, tok):
    import base64

    name, token = placements["web"], tok("do-nyc3-01", placements["web"])
    basic = base64.b64encode(f"admin:{deckhead_bait.password(token)}".encode()).decode()
    events = [
        decoy(NOW, used=[name], headers={"x-client-ref": token}),
        decoy(NOW, used=[name], query=f"ref={token}"),
        decoy(NOW, used=[name], method="POST", body=f"password={deckhead_bait.api_key(token)}"),
        decoy(NOW, used=[name], headers={"authorization": f"Basic {basic}"}),
        {**decoy(NOW, used=[name]), "http.request.headers.x-client-ref": token},  # a pipeline that flattened the headers
        decoy(NOW, used=[name], headers={"x-client-ref": tok("li-us-east-01", name)}),  # another sensor's token: not this one's
        decoy(NOW, sensor="do-sfo3-09", used=[name], headers={"x-client-ref": token}),  # not configured: the id check reports it
    ]
    assert tripwires.seed_witness(events, bait_ctx, SENSORS) == {"do-nyc3-01": [5, 1]}


def test_malformed_sensor_ids_are_reported_not_dropped_silently(fake, caplog):
    env = {"QUICKWIT_URL": "http://quickwit.test:7280", "BAIT_SEED": SEED,
           "SENSOR_IDS": "do-nyc3-01, DO_NYC3_02 ,,li-us-east-01,not a sensor id!,do-nyc3-01,"}  # fmt: skip
    settings = Settings.from_env(env)
    assert settings.sensor_ids == SENSORS and len(settings.sensor_id_problems) == 1
    assert "2 malformed id(s) ignored (entry 2, 5)" in settings.sensor_id_problems[0]
    assert "DO_NYC3_02" not in settings.sensor_id_problems[0] and "not a sensor" not in settings.sensor_id_problems[0]
    with caplog.at_level(logging.WARNING):
        check = check_of(fake, settings)
    assert check["status"] == "warn" and check["messages"][0] == settings.sensor_id_problems[0]
    assert settings.sensor_id_problems[0] in caplog.text
    many = Settings.from_env({"SENSOR_IDS": ",".join(f"s-{i}" for i in range(config.MAX_SENSORS + 5))})
    assert len(many.sensor_ids) == config.MAX_SENSORS and "only the first 100 are used" in many.sensor_id_problems[0]
    assert Settings.from_env({"SENSOR_IDS": ""}).sensor_id_problems == ()


def test_tripwires_carries_the_check_and_an_unreachable_quickwit_is_unknown(fake, settings, placements, tok):
    _fleet_events(fake)
    fake.add("deckhead-decoy", _witness(placements, tok))
    with app_client(fake, replace(settings, bait_seed="a-different-seed-not-a-secret")) as c:
        assert c.get("/api/v1/tripwires").json()["bait_check"]["status"] == "warn"
    fake.raise_timeout = True
    check = check_of(fake, settings)
    assert check["status"] == "unknown" and "Quickwit did not answer" in " ".join(check["messages"])


def test_check_without_a_seed_still_checks_sensor_ids(fake, settings):
    _fleet_events(fake, ("do-nyc3-01", "do-sfo3-09"))
    check = check_of(fake, replace(settings, bait_seed=""))
    assert (check["status"], check["seed"], check["sensors"]) == ("warn", "unknown", "warn")
    assert not any(b["query"] == "bait.used:*" for _i, b in fake.searches())


# ------------------------------------------------------------------ the fake keeps Quickwit's tokenizer semantics
def test_fake_matches_raw_fields_whole_and_tokenized_fields_by_token():
    cow = TOKENIZED["deckhead-cowrie"]
    assert {"input", "message"} <= cow and "password" not in cow and "http.request.body" in TOKENIZED["deckhead-decoy"]
    doc = {"password": "Secret-abc123", "input": "export KEY=sk-AbC123; cat /etc/passwd"}
    hit = lambda q: compile_query(q, cow)(doc)  # noqa: E731
    assert hit('password:"Secret-abc123"') and not hit('password:"secret-abc123"') and not hit('password:"abc123"')
    assert hit('input:"sk-AbC123"') and hit('input:"SK abc123"') and hit("input:passwd") and hit('input:"cat /etc"')
    assert not hit('input:"abc12"') and not hit('input:"abc123 sk"') and not hit('input:"export cat"')
