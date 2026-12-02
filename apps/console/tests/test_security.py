"""Allowlist, limits, validation and response headers."""

from __future__ import annotations

import pytest
from conftest import NOW
from deckhead_console import config
from deckhead_console.config import Settings
from deckhead_console.main import SEC_HEADERS, clean_header
from deckhead_console.quickwit import Quickwit
from deckhead_console.validation import ApiError, quote
from conftest import run

JSON = {"content-type": "application/json"}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")  # fmt: skip


def post(client, path, body, **kw):
    return client.post(path, json=body, headers=JSON, **kw)


@pytest.mark.parametrize("path", ["/", "/healthz", "/static/app.css", "/static/js/main.js", "/api/v1/me", "/api/v1/hunts",
                                  "/api/v1/nope", "/static/nope.js", "/api/v1/sources/not-an-ip"])  # fmt: skip
def test_security_headers_on_every_response(client, path):
    h = client.get(path).headers
    assert h["content-security-policy"] == CSP
    assert h["x-frame-options"] == "DENY" and h["referrer-policy"] == "no-referrer" and h["x-content-type-options"] == "nosniff"
    assert "server" not in h or "uvicorn" not in h["server"]


def test_security_headers_on_post_and_errors(client):
    for r in (post(client, "/api/v1/search", {"index": "deckhead-decoy"}), post(client, "/api/v1/search", {"index": "x"})):
        assert r.headers["content-security-policy"] == CSP and r.headers["cache-control"] == "no-store"
    assert SEC_HEADERS["Content-Security-Policy"] == CSP and "unsafe" not in CSP


def test_fonts_are_cacheable_and_api_is_not(client):
    assert "immutable" in client.get("/static/fonts/orbitron-latin-700-normal.woff2").headers["cache-control"]
    assert client.get("/api/v1/hunts").headers["cache-control"] == "no-store"
    assert client.get("/static/fonts/LICENSE-inter.txt").status_code == 200


@pytest.mark.parametrize(
    "index",
    ["otel-logs-v0_9", "deckhead-decoy/../deckhead-cowrie", "../indexes", "deckhead-*", "deckhead-decoy,deckhead-cowrie",
     "deckhead-decoy?x=1", "deckhead-decoy/ingest", "", None, 5, ["deckhead-decoy"], {"a": 1}, "DECKHEAD-DECOY", "deckhead-decoy\n"],
)  # fmt: skip
def test_index_injection_is_rejected_before_quickwit(client, fake, index):
    for path, extra in (("/api/v1/search", {}), ("/api/v1/facets", {"fields": ["src_ip"]})):
        r = post(client, path, {"index": index, **extra})
        assert r.status_code == 400 and r.json()["error"]["code"] == "bad_index"
    assert fake.requests == []


def test_client_refuses_non_allowlisted_index_even_if_called_directly(fake):
    async def go():
        qw = Quickwit("http://quickwit.test:7280", transport=fake.transport())
        try:
            for bad in ("otel-logs-v0_9", "deckhead-decoy/../x", ""):
                with pytest.raises(ApiError):
                    await qw.search(bad)
                with pytest.raises(ApiError):
                    await qw.describe(bad)
            d = await qw.search("deckhead-decoy", max_hits=10_000, offset=10**9)
        finally:
            await qw.aclose()
        return d

    run(go())
    assert len(fake.requests) == 1
    assert fake.requests[0][2]["max_hits"] == config.MAX_HITS and fake.requests[0][2]["start_offset"] == config.MAX_OFFSET
    assert not hasattr(Quickwit, "request") and not hasattr(Quickwit, "delete") and not hasattr(Quickwit, "ingest")


@pytest.mark.parametrize(
    "patch",
    [
        {"limit": 501}, {"limit": -1}, {"limit": "many"}, {"limit": 1.5}, {"limit": True}, {"limit": 10**20},
        {"offset": 10_001}, {"offset": -1},
        {"sort": "src_ip"}, {"sort": "-_score"}, {"sort": {"field": "x"}},
        {"query": "x" * 2001}, {"query": 5}, {"query": ["*"]}, {"query": "a\x00b"},
        {"from": int(NOW) - 32 * 86_400, "to": int(NOW)},
        {"from": int(NOW), "to": int(NOW) - 60},
        {"from": int(NOW), "to": int(NOW)},
        {"to": int(NOW) + 86_400},
        {"from": "yesterday"}, {"from": -5}, {"to": "1795341600; drop"}, {"from": [1]},
        {"max_hits": 5}, {"aggs": {"x": {"terms": {"field": "src_ip", "size": 10**9}}}}, {"start_offset": 1},
    ],
)  # fmt: skip
def test_search_limits_and_validation(client, fake, patch):
    r = post(client, "/api/v1/search", {"index": "deckhead-decoy", **patch})
    assert r.status_code == 400, r.text
    assert fake.requests == []


@pytest.mark.parametrize(
    "fields",
    [[], None, "src_ip", ["src_ip"] * 13, [f"f{i}" for i in range(13)], ["a b"], ["a;b"], ['a"b'], ["../x"], [5], ["x" * 200], [{"field": "x"}]],
)  # fmt: skip
def test_facet_field_validation(client, fake, fields):
    r = post(client, "/api/v1/facets", {"index": "deckhead-decoy", "fields": fields})
    assert r.status_code == 400 and fake.requests == []


def test_facet_size_is_capped(client, fake):
    assert post(client, "/api/v1/facets", {"index": "deckhead-decoy", "fields": ["src_ip"], "size": 21}).status_code == 400
    assert post(client, "/api/v1/facets", {"index": "deckhead-decoy", "fields": ["src_ip"], "size": 20}).status_code == 200
    assert fake.searches()[0][1]["aggs"] == {"f0": {"terms": {"field": "src_ip", "size": 20}}}


@pytest.mark.parametrize(
    "ip",
    ["not-an-ip", "1.2.3", "1.2.3.4.5", "999.1.1.1", "1.2.3.4 OR *", '1.2.3.4" OR src_ip:*', "*", "..", "%2e%2e", "1.2.3.4%20OR%20x",
     "deckhead-decoy", "1.2.3.4%22", "a" * 300, "::ffff:1.2.3.4%25eth0"],
)  # fmt: skip
def test_source_ip_param_is_validated(client, fake, ip):
    r = client.get(f"/api/v1/sources/{ip}")
    assert r.status_code in (400, 404) and "error" in r.json()
    assert fake.requests == []


@pytest.mark.parametrize("path", ["/api/v1/sources/..%2f..%2fetc%2fpasswd", "/api/v1/sources/1.2.3.4/extra", "/api/v1/sources/../search",
                                  "/static/../main.py", "/static/..%2fmain.py", "/static/%2e%2e/config.py", "/static//etc/passwd"])  # fmt: skip
def test_path_traversal(client, fake, path):
    r = client.get(path)
    assert r.status_code in (400, 404, 405) and "Settings" not in r.text and "root:" not in r.text
    assert fake.requests == []


@pytest.mark.parametrize("qs", ["from=abc", "to=0", "from=1&to=1", f"from={int(NOW) - 40 * 86_400}", "limit=0", "limit=51", "limit=x"])
def test_sources_query_validation(client, fake, qs):
    assert client.get(f"/api/v1/sources?{qs}").status_code == 400
    assert fake.requests == []


@pytest.mark.parametrize("path", ["/api/v1/tripwires?from=abc", f"/api/v1/tripwires?from=5&to={int(NOW)}", "/api/v1/sources/1.2.3.4?to=-1"])
def test_other_range_validation(client, fake, path):
    assert client.get(path).status_code == 400 and fake.requests == []


def test_post_requires_json_content_type_and_same_site(client, fake):
    assert client.post("/api/v1/search", content=b'{"index":"deckhead-decoy"}', headers={"content-type": "text/plain"}).status_code == 415
    assert client.post("/api/v1/search", data={"index": "deckhead-decoy"}).status_code == 415
    r = client.post("/api/v1/search", json={"index": "deckhead-decoy"}, headers={**JSON, "sec-fetch-site": "cross-site"})
    assert r.status_code == 403
    assert fake.requests == []


def test_post_body_limits(client, fake):
    assert client.post("/api/v1/search", content=b"{" + b" " * 20_000 + b"}", headers=JSON).status_code == 413
    assert client.post("/api/v1/search", content=b"not json", headers=JSON).status_code == 400
    assert client.post("/api/v1/search", content=b"[1,2]", headers=JSON).status_code == 400
    assert client.post("/api/v1/search", content=b"[" * 5000, headers=JSON).status_code == 400
    for raw in (b'{"index":"deckhead-decoy","from":Infinity}', b'{"index":"deckhead-decoy","limit":NaN}'):
        assert client.post("/api/v1/search", content=raw, headers=JSON).status_code == 400
    assert fake.requests == []


def test_methods_are_restricted(client, fake):
    assert client.get("/api/v1/search").status_code == 405
    assert client.post("/api/v1/sources", json={}).status_code == 405
    for method in ("put", "delete", "patch"):
        assert getattr(client, method)("/api/v1/search").status_code == 405
        assert getattr(client, method)("/api/v1/hunts").status_code == 405
    assert fake.requests == []


def test_time_range_is_always_sent_and_bounded(client, fake):
    client.get("/api/v1/sources")
    client.get("/api/v1/tripwires")
    client.get("/api/v1/map")
    client.get("/api/v1/fleet")
    client.get("/api/v1/overview")
    for _index, body in fake.searches():
        assert body["end_timestamp"] - body["start_timestamp"] <= config.MAX_RANGE_S
        assert body["end_timestamp"] <= NOW + config.FUTURE_SLACK_S


def test_aggregation_sizes_are_bounded(client, fake):
    client.get("/api/v1/sources")
    client.get("/api/v1/fleet")
    client.get("/api/v1/overview")
    post(client, "/api/v1/search", {"index": "deckhead-decoy", "from": int(NOW) - config.MAX_RANGE_S, "to": int(NOW)})
    post(client, "/api/v1/search", {"index": "deckhead-decoy", "from": int(NOW) - 60, "to": int(NOW)})

    def walk(node):
        for spec in node.values():
            if "terms" in spec:
                assert spec["terms"]["size"] <= 100
            if "date_histogram" in spec:
                yield spec["date_histogram"]["fixed_interval"]
            yield from walk(spec.get("aggs", {}))

    for _index, body in fake.searches():
        for interval in walk(body.get("aggs", {})):
            step = dict((n, s) for s, n in config.INTERVALS)[interval]
            assert (body["end_timestamp"] - body["start_timestamp"]) / step <= config.MAX_HISTOGRAM_BUCKETS


def test_upstream_error_text_is_bounded_and_internal_errors_are_generic(client, fake, monkeypatch):
    r = post(client, "/api/v1/search", {"index": "deckhead-decoy", "query": "((" + "x" * 1500})
    assert r.status_code == 400 and len(r.json()["error"]["message"]) <= 400

    def boom(*a, **k):
        raise RuntimeError("secret detail /opt/deckhead")

    monkeypatch.setattr(client.app.state.service, "hunts", boom)
    monkeypatch.setattr(client.app.state.service.qw, "search", boom)
    r = post(client, "/api/v1/search", {"index": "deckhead-decoy"})
    assert r.status_code == 500 and r.json() == {"error": {"code": "internal", "message": "internal error"}}


def test_clean_header():
    assert clean_header("Ana Example") == "Ana Example"
    assert clean_header("<script>alert(1)</script>") == "scriptalert1script"
    assert clean_header("a" * 500) == "a" * 96
    assert clean_header("\r\nSet-Cookie: x") == "Set-Cookie x"
    assert clean_header("") is None and clean_header(None) is None and clean_header("<>") is None


def test_quote_escapes_phrases():
    assert quote('a"b\\c') == '"a\\"b\\\\c"'


def test_settings_from_env():
    s = Settings.from_env({"QUICKWIT_URL": "http://127.0.0.1:7280/", "SENSOR_IDS": "do-nyc3-01, li-us-east-01,BAD ID,,../x",
                           "BAIT_SEED": "s", "CONSOLE_BIND": "127.0.0.1:3301", "HUNTS_DIR": "/tmp/h"})  # fmt: skip
    assert s.quickwit_url == "http://127.0.0.1:7280" and s.sensor_ids == ("do-nyc3-01", "li-us-east-01")
    assert s.bind == "127.0.0.1:3301" and str(s.hunts_dir) == "/tmp/h"
    d = Settings.from_env({})
    assert d.quickwit_url == "http://127.0.0.1:7280" and d.bind == "127.0.0.1:3300" and str(d.hunts_dir) == "/opt/deckhead/detections/hunts"
    for bad in ("http://127.0.0.1:7280/api/v1/indexes", "file:///etc/passwd", "http://a b", "http://user:pw@host/x?y"):
        with pytest.raises(ValueError):
            Settings.from_env({"QUICKWIT_URL": bad})
