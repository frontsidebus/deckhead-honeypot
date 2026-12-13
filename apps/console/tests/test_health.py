"""The Health data: alarm states and sensor fingerprints, read from the file the mgmt host writes."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone

from conftest import NOW, SENSORS
from deckhead_console import brief, config, health
from deckhead_console.analyst import spoken_names
from deckhead_console.main import create_app
from starlette.testclient import TestClient

T = int(NOW)
H = "0123456789abcdef" * 4
ITEMS = {"firewall": H, "images": H, "bundle": H, "config": H, "units": H, "accounts": H, "access": H,
         "listening": [22, 23, 80, 443, 8686, 9911], "sshd_running": False, "kernel": "6.8.0-45-generic"}  # fmt: skip


def report(sensor_id, /, **over):
    r = {"v": 1, "sensor": sensor_id, "at": "2026-12-04T03:00:00Z", "boot_at": "2026-12-01T00:00:00Z", "baseline_at": "2026-12-01T00:06:00Z",
         "changed": [], "items": dict(ITEMS)}  # fmt: skip
    r.update(over)
    return {"ok": True, "error": None, "received_at": T - 120, "report": r}


def alarm(name, state="OK", tripwire=False):
    return {"name": name, "state": state, "since": T - 3600, "description": "what it means", "tripwire": tripwire}


def write(tmp_path, sensors=None, alarms=None, **over):
    data = {"v": 1, "generated_at": T - 30,
            "alarms": {"ok": True, "error": None, "items": alarms if alarms is not None else [alarm("deckhead-sensor-credentials-call", tripwire=True)]},
            "sensors": sensors if sensors is not None else {s: report(s) for s in SENSORS}}  # fmt: skip
    data.update(over)
    path = tmp_path / "health.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


def test_a_healthy_fleet(tmp_path):
    got = health.load(write(tmp_path), SENSORS, NOW)
    assert got["available"] and not got["stale"] and got["age_s"] == 30 and got["problem"] is None
    assert got["alarms"] == {"ok": True, "problem": None, "items": [alarm("deckhead-sensor-credentials-call", tripwire=True)]}
    assert set(got["sensors"]) == set(SENSORS) and got["disagree"] == []
    row = got["sensors"][SENSORS[0]]
    assert row["status"] == "ok" and row["changed"] == [] and row["noted"] == [] and row["age_s"] == 120 and row["items"] == ITEMS
    assert row["baseline_at"] == "2026-12-01T00:06:00Z"


def test_no_file_and_a_broken_file_are_reported_not_raised(tmp_path):
    got = health.load(tmp_path / "missing.json", SENSORS, NOW)
    assert got["available"] is False and "collector" in got["problem"] and got["sensors"] == {} and got["alarms"]["items"] == []
    for body in ("not json", "[]", '{"generated_at":"soon"}', '{"generated_at":true}', "[" * 100_000):
        path = tmp_path / "bad.json"
        path.write_text(body)
        assert health.load(path, SENSORS, NOW)["problem"] == "the health data on the mgmt node is unreadable", body[:20]
    big = tmp_path / "big.json"
    big.write_text(json.dumps({"generated_at": T, "pad": "x" * (config.HEALTH_FILE_MAX_BYTES + 1)}))
    assert health.load(big, SENSORS, NOW)["available"] is False


def test_old_data_is_stale_and_a_failed_alarm_read_says_so(tmp_path):
    got = health.load(write(tmp_path, generated_at=T - config.HEALTH_FILE_STALE_S - 1), SENSORS, NOW)
    assert got["available"] and got["stale"]
    path = write(tmp_path)
    data = json.loads(path.read_text())
    data["alarms"] = {"ok": False, "error": "the alarm states could not be read", "items": []}
    path.write_text(json.dumps(data))
    got = health.load(path, SENSORS, NOW)
    assert got["alarms"] == {"ok": False, "problem": "the alarm states could not be read", "items": []}


def test_each_sensor_gets_the_first_status_that_applies(tmp_path):
    a, b, c = SENSORS[:3] if len(SENSORS) >= 3 else (*SENSORS, "extra-01")[:3]
    sensors = {
        a: report(a, changed=["firewall", "listening"], items={**ITEMS, "listening": [22, 4444]}),
        b: {**report(b), "received_at": T - config.HEALTH_REPORT_STALE_S - 1},
        c: {"ok": False, "error": "no report yet"},
    }
    got = health.load(write(tmp_path, sensors=sensors), (a, b, c, "never-seen-01"), NOW)["sensors"]
    assert got[a]["status"] == "changed" and got[a]["changed"] == ["firewall", "listening"]
    assert got[b]["status"] == "stale"
    assert got[c]["status"] == "missing" and got[c]["problem"] == "no report yet"
    assert got["never-seen-01"]["status"] == "missing", "a configured sensor with no entry is missing, not absent"


def test_a_running_ssh_server_is_a_change_even_if_the_report_does_not_say_so(tmp_path):
    s = SENSORS[0]
    got = health.load(write(tmp_path, sensors={s: report(s, items={**ITEMS, "sshd_running": True})}), (s,), NOW)["sensors"][s]
    assert got["status"] == "changed" and got["changed"] == ["sshd_running"]


def test_a_kernel_update_on_its_own_is_noted_and_is_not_a_change(tmp_path):
    a, b, c, d = "one-01", "two-01", "three-01", "four-01"
    new = {**ITEMS, "kernel": "6.8.0-151-generic"}
    after = "2026-12-02T04:31:00Z"  # the baseline in `report` is 2026-12-01T00:06:00Z
    sensors = {
        a: report(a, changed=["kernel"], items=new, boot_at=after),
        b: report(b, changed=["firewall", "kernel"], items=new, boot_at=after),
        c: report(c, changed=["kernel"], items=new),  # has not booted since its baseline
        d: report(d, changed=["kernel"], items={**new, "sshd_running": True}, boot_at=after),
    }
    hl = health.load(write(tmp_path, sensors=sensors), (a, b, c, d), NOW)
    got = hl["sensors"]
    assert (got[a]["status"], got[a]["changed"], got[a]["noted"]) == ("ok", [], ["kernel"])
    assert (got[b]["status"], got[b]["changed"], got[b]["noted"]) == ("changed", ["firewall", "kernel"], [])
    assert (got[c]["status"], got[c]["changed"]) == ("changed", ["kernel"]), "a kernel cannot change without a boot"
    assert (got[d]["status"], got[d]["changed"]) == ("changed", ["kernel", "sshd_running"])
    found, _ = brief.build(sources=None, tripwires=None, fleet=None, overview=None, clusters=None, signal_titles={}, health=hl)
    assert [f["id"] for f in found] == [f"integrity:{s}" for s in sorted((b, c, d))], "the updated sensor is not a finding"


def test_a_forged_report_is_reduced_to_known_shapes(tmp_path):
    s = SENSORS[0]
    evil = "<img src=x onerror=alert(1)>"
    cases = {
        "another sensor's name": report(s, sensor="other-01"),
        "markup in an item": report(s, items={**ITEMS, "kernel": evil}),
        "a hash that is not one": report(s, items={**ITEMS, "firewall": evil}),
        "ports that are not ports": report(s, items={**ITEMS, "listening": [22, "80", -1]}),
        "an unknown change": report(s, changed=[evil]),
        "a time that is not one": report(s, at=evil),
        "no items": report(s, items="none"),
        "a missing item": report(s, items={k: v for k, v in ITEMS.items() if k != "access"}),
    }
    for why, forged in cases.items():
        got = health.load(write(tmp_path, sensors={s: forged}), (s,), NOW)
        row = got["sensors"][s]
        assert row["status"] == "invalid", why
        assert evil not in json.dumps(got), why
    # extra keys are dropped, and a sensor id that is not one is not listed at all
    got = health.load(write(tmp_path, sensors={s: report(s, items={**ITEMS, "extra": evil}), evil: report(evil)}), (s,), NOW)
    assert list(got["sensors"]) == [s] and got["sensors"][s]["status"] == "ok" and evil not in json.dumps(got)


def test_alarm_entries_are_checked_too(tmp_path):
    alarms = [alarm("deckhead-raw-cowrie-silent", "ALARM"), alarm("not-ours"), {"name": 5}, "x",
              {**alarm("deckhead-raw-decoy-silent", "EXPLODED"), "description": "line one\nline\ttwo\x00" + "d" * 900, "since": "yesterday", "tripwire": "yes"}]  # fmt: skip
    got = health.load(write(tmp_path, alarms=alarms), SENSORS, NOW)["alarms"]["items"]
    assert [a["name"] for a in got] == ["deckhead-raw-cowrie-silent", "deckhead-raw-decoy-silent"]
    assert got[1]["state"] == "INSUFFICIENT_DATA" and got[1]["since"] is None and got[1]["tripwire"] is False
    assert got[1]["description"].startswith("line one line two") and len(got[1]["description"]) == 400


def test_sensors_built_from_one_bundle_must_agree_on_it(tmp_path):
    a, b = SENSORS[0], SENSORS[1]
    sensors = {a: report(a), b: report(b, items={**ITEMS, "bundle": "f" * 64, "config": "e" * 64, "listening": [22, 31337]})}
    got = health.load(write(tmp_path, sensors=sensors), (a, b), NOW)
    assert got["disagree"] == ["bundle", "listening"], "configuration differs per sensor by design and is not compared"


def test_firing_alarms_and_changed_sensors_are_findings_and_a_tripwire_comes_first(tmp_path):
    a, b = SENSORS[0], SENSORS[1]
    sensors = {a: report(a, changed=["images"]), b: report(b)}
    alarms = [alarm("deckhead-sensor-credentials-origin", "ALARM", tripwire=True), alarm("deckhead-raw-cowrie-queue-age", "ALARM"),
              alarm("deckhead-raw-bucket-size"), alarm("deckhead-sensor-credentials-call", "missing", tripwire=True)]  # fmt: skip
    hl = health.load(write(tmp_path, sensors=sensors, alarms=alarms), (a, b), NOW)
    found, total = brief.build(sources=None, tripwires=None, fleet=None, overview=None, clusters=None, signal_titles={}, health=hl)
    assert total == 3 and [f["kind"] for f in found] == ["credential_tripwire", "sensor_changed", "pipeline_alarm"]
    trip, changed, pipe = found
    assert trip["severity"] == "high" and trip["rank"] > 95, "above an unexpected outbound port: this one a sensor cannot forge"
    assert trip["subject"] == {"type": "alarm", "value": "deckhead-sensor-credentials-origin"} and trip["pivots"] == []
    since = datetime.fromtimestamp(T - 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert {f["label"]: f["value"] for f in trip["facts"]}["in alarm since"] == since
    assert changed["id"] == f"integrity:{a}" and changed["title"] == f"{a} no longer looks the way it did when it was built"
    assert {f["label"]: f["value"] for f in changed["facts"]}["what differs from its baseline"] == "images"
    assert pipe["severity"] == "medium" and pipe["title"] == "The alarm deckhead-raw-cowrie-queue-age is firing"
    for f in found:  # the same shape as every other finding
        assert {"id", "kind", "severity", "rank", "title", "subject", "facts", "pivots"} <= f.keys()
    names = spoken_names(found, {"f1": trip["id"], "f2": changed["id"]})
    assert names == {"f1": "the alarm deckhead-sensor-credentials-origin", "f2": a}
    quiet, n = brief.build(sources=None, tripwires=None, fleet=None, overview=None, clusters=None, signal_titles={},
                           health=health.load(write(tmp_path), SENSORS, NOW))  # fmt: skip
    assert quiet == [] and n == 0
    assert brief.build(sources=None, tripwires=None, fleet=None, overview=None, clusters=None, signal_titles={},
                       health=health.load(tmp_path / "missing.json", SENSORS, NOW)) == ([], 0), "no data is not a finding"  # fmt: skip


def test_the_endpoint_serves_it_and_the_brief_includes_it(fake, settings, tmp_path):
    a = SENSORS[0]
    path = write(tmp_path, sensors={a: report(a, changed=["units"])},
                 alarms=[alarm("deckhead-sensor-credentials-call", "ALARM", tripwire=True)])  # fmt: skip
    app = create_app(replace(settings, health_file=path), transport=fake.transport(), clock=lambda: NOW)
    with TestClient(app) as c:
        got = c.get("/api/v1/health").json()
        assert got["available"] is True and got["sensors"][a]["status"] == "changed"
        kinds = [f["kind"] for f in c.get("/api/v1/brief").json()["findings"]]
        assert kinds[:2] == ["credential_tripwire", "sensor_changed"]
    app = create_app(replace(settings, health_file=tmp_path / "missing.json"), transport=fake.transport(), clock=lambda: NOW)
    with TestClient(app) as c:
        assert c.get("/api/v1/health").json()["available"] is False
        assert c.get("/api/v1/brief").status_code == 200


def test_the_path_comes_from_the_environment():
    assert str(config.Settings.from_env({"HEALTH_FILE": "/x/health.json"}).health_file) == "/x/health.json"
    assert str(config.Settings.from_env({}).health_file) == "/opt/deckhead/health/health.json"
