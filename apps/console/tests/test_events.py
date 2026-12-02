from __future__ import annotations

import pytest
from deckhead_console import events as ev


def test_get_reads_nested_flat_and_mixed():
    assert ev.get({"a": {"b": {"c": 1}}}, "a.b.c") == 1
    assert ev.get({"a.b.c": 2}, "a.b.c") == 2
    assert ev.get({"a": {"b.c": 3}}, "a.b.c") == 3
    assert ev.get({"a.b": {"c": 4}}, "a.b.c") == 4
    assert ev.get({"a": "x"}, "a.b", "d") == "d"
    assert ev.get({"a": None}, "a", "d") == "d"
    assert ev.get("not a dict", "a") is None


@pytest.mark.parametrize(
    "text,expected",
    [
        ("2026-11-22T10:00:00Z", 1795341600.0),
        ("2026-11-22T10:00:00.5Z", 1795341600.5),
        ("2026-11-22T10:00:00.123456789Z", 1795341600.123456789),
        ("2026-11-22T11:00:00+01:00", 1795341600.0),
        ("2026-11-22 10:00:00", 1795341600.0),
        (1795341600, 1795341600.0),
        (1795341600000, 1795341600.0),
        (1.7953416e18, 1795341600.0),
    ],
)
def test_parse_ts(text, expected):
    assert ev.parse_ts(text) == pytest.approx(expected, abs=1e-6)


@pytest.mark.parametrize("bad", ["", "yesterday", "2026-13-40T00:00:00Z", None, True, [], float("nan"), -5])
def test_parse_ts_rejects(bad):
    assert ev.parse_ts(bad) is None


def test_iso_round_trip():
    assert ev.iso(ev.parse_ts("2026-11-22T10:00:00.123Z")) == "2026-11-22T10:00:00.123Z"
    assert ev.iso(None) is None


def test_surface_and_log_type():
    assert ev.surface({"log_type": "cowrie"}) == "ssh"
    assert ev.surface({"log_type": "cowrie", "protocol": "telnet"}) == "telnet"
    assert ev.surface({"log_type": "decoy", "persona": "llm"}) == "llm"
    assert ev.surface({"log_type": "decoy", "event": {"kind": "mcp"}}) == "mcp"
    assert ev.surface({"log_type": "suricata"}) == "net"
    assert ev.log_type({"_index": "deckhead-cowrie"}) == "cowrie"
    assert ev.log_type({"log_type": "evil"}) == "unknown"


def test_summary_is_bounded_plain_text():
    s = ev.summary({"log_type": "cowrie", "eventid": "cowrie.command.input", "input": "<img src=x onerror=alert(1)>" * 50})
    assert len(s) <= 160 and s.startswith("command.input <img")
    assert ev.summary({"log_type": "decoy", "event": {"kind": "http"}, "http": {"request": {"method": "GET"}, "response": {"status_code": 404}},
                       "url": {"original": "/a?b=1"}}) == "GET /a?b=1 -> 404"  # fmt: skip
    assert ev.summary({"log_type": "suricata", "event_type": "alert", "alert": {"signature": "ET X"}}) == "alert ET X"
    assert isinstance(ev.summary({}), str)


def test_flatten_keys():
    assert ev.flatten_keys({"a": {"b": 1, "c": [1, 2]}, "d": "x", "_index": "i"}) == {"a.b", "a.c", "d"}


def test_sort_events_drops_undated():
    out = ev.sort_events([{"timestamp": "2026-11-22T10:00:02Z"}, {"x": 1}, {"timestamp": "2026-11-22T10:00:01Z"}])
    assert [e["timestamp"][-3:] for e in out] == ["01Z", "02Z"]
