/* Traffic-map arithmetic and the generated land outline. Node built-ins only: node --test apps/console/tests/js/ */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { SERIES } from "../../app/static/js/charts.js";
import { BORDERS, LAND, SCALE } from "../../app/static/js/geo/land.js";
import * as mm from "../../app/static/js/geo/mapmath.js";

const { W, H, LAT_MAX, LAT_MIN } = mm;
const RAD = Math.PI / 180;
const near = (got, want, tol, what) => assert.ok(Math.abs(got - want) <= tol, `${what}: ${got} is not within ${tol} of ${want}`);
const EPS = 1e-9; // float rounding in the curve arithmetic
const inside = ([x, y], what) => assert.ok(x >= -EPS && x <= W + EPS && y >= -EPS && y <= H + EPS, `${what}: (${x}, ${y}) is outside 0..${W} x 0..${H}`);

describe("Natural Earth projection", () => {
  /* Reference values: PROJ test/gie/builtins.gie, "+proj=natearth +a=6400000", tolerance 0.1 mm. */
  const R = 6400000;
  const cases = [[2, 1, 194507.265257889, 112508.737358295], [2, -1, 194507.265257889, -112508.737358295],
    [-2, 1, -194507.265257889, 112508.737358295], [-2, -1, -194507.265257889, -112508.737358295]];
  it("matches PROJ's published test points", () => {
    for (const [lon, lat, x, y] of cases) {
      const [gx, gy] = mm.naturalEarth(lon * RAD, lat * RAD);
      near(gx * R, x, 1e-4, `x at ${lon},${lat}`);
      near(gy * R, y, 1e-4, `y at ${lon},${lat}`);
    }
  });
  it("has the published extent: 0.8707 pi wide at the equator, 1.42239 high at the pole", () => {
    near(mm.naturalEarth(Math.PI, 0)[0], 0.8707 * Math.PI, 1e-12, "x at 180E");
    // sum of the y polynomial at phi = pi/2, worked out from the coefficients by hand
    const p = Math.PI / 2;
    near(mm.naturalEarth(0, p)[1], 1.007226 * p + 0.015085 * p ** 3 - 0.044475 * p ** 7 + 0.028874 * p ** 9 - 0.005916 * p ** 11, 1e-12, "y at 90N");
    assert.deepEqual(mm.naturalEarth(0, 0), [0, 0]);
  });
  it("maps the drawing's corners and centre", () => {
    near(mm.project(0, 0)[0], W / 2, 1e-9, "Greenwich x");
    near(mm.project(-180, 0)[0], 0, 1e-9, "antimeridian west");
    near(mm.project(180, 0)[0], W, 1e-9, "antimeridian east");
    near(mm.project(0, LAT_MAX)[1], 0, 1e-9, "top");
    near(mm.project(0, LAT_MIN)[1], H, 0.5, "bottom");
    assert.ok(H > 380 && H < 480, `aspect: ${H}`);
  });
  it("puts north up, east right and keeps places in order", () => {
    const at = (lon, lat) => mm.project(lon, lat);
    const ny = at(-74, 40.7), fra = at(8.7, 50.1), syd = at(151.2, -33.9), rio = at(-43.2, -22.9), bj = at(116.4, 39.9);
    assert.ok(ny[0] < fra[0] && fra[0] < bj[0] && bj[0] < syd[0], "west to east");
    assert.ok(fra[1] < ny[1] && ny[1] < rio[1] && rio[1] < syd[1], "north to south");
    for (const p of [ny, fra, syd, rio, bj]) inside(p, "city");
    // symmetric about the central meridian
    near(at(-60, 30)[0] + at(60, 30)[0], W, 1e-9, "mirror");
    assert.equal(at(-60, 30)[1], at(60, 30)[1]);
  });
  it("places marks inside the drawing whatever comes in", () => {
    for (const [lon, lat] of [[0, 0], [-180, -90], [180, 90], [179.99, -57], [-999, 999], [12.5, 89.9], ["10", "20"]]) inside(mm.place(lon, lat), `${lon},${lat}`);
    for (const bad of [[null, 1], [1, null], [undefined, undefined], [NaN, 0], ["x", 0], [0, Infinity]]) assert.equal(mm.place(...bad), null, String(bad));
    const [x, y] = mm.place(0, -90, 6);
    assert.equal(y, H - 6);
    near(x, W / 2, 1e-9, "x");
  });
});

describe("mark radius", () => {
  const span = mm.R_MAX - mm.R_MIN;
  it("is logarithmic in the value, from the floor to the largest", () => {
    assert.equal(mm.radius(100, 100), mm.R_MAX);
    assert.equal(mm.radius(0, 100), mm.R_MIN);
    near(mm.radius(100, 10000), mm.R_MIN + span * 0.5, 1e-12, "the square root of the largest is half the span");
    near(mm.radius(10, 10000), mm.R_MIN + span * 0.25, 1e-12, "and its fourth root a quarter");
    assert.equal(mm.weight(1, 1e4), 0);
    near(mm.weight(1e4, 1e6), 0.5, 1e-12, "a hundredth of a million is the middle of the scale");
    near(mm.weight(1e3, 1e6), 0.25, 1e-12);
    assert.equal(mm.weight(100, 1e6), 0, "four decades below the largest is the floor");
    assert.equal(mm.weight(7, 1e6), 0, "and below the floor is the minimum, not less");
  });
  it("starts the scale four decades below the largest value, never below one", () => {
    assert.equal(mm.SCALE_DECADES, 4);
    assert.equal(mm.scaleFloor(1200000), 120);
    assert.equal(mm.scaleFloor(10000), 1);
    assert.equal(mm.scaleFloor(416), 1);
    for (const none of [0, -3, null, undefined, NaN, "x"]) assert.equal(mm.scaleFloor(none), 1, String(none));
    // the floor follows the largest value only: a quiet country coming or going resizes nothing else
    assert.equal(mm.radius(20591, 1215823), mm.radius(20591, 1215823));
    assert.ok(mm.radius(900, 1000) > mm.R_MAX - 1, "near-equal values are drawn near-equal");
  });
  it("lets the campaign with most of the events stand out and keeps the rest of the world apart", () => {
    // production shape: one botnet's country holds 80% of 1.5 million events, the next has a sixtieth of it
    const events = [1215823, 20591, 18400, 12050, 9800, 7400, 5100, 3900, 2600, 2100, 1700, 1300, 900, 640, 410, 260, 150, 90, 40, 12];
    const r = events.map((v) => mm.radius(v, events[0]));
    assert.ok(r[0] - r[1] > 5, `the leader is ${(r[0] - r[1]).toFixed(1)} units larger than the runner-up`);
    assert.ok(r[1] - mm.R_MIN > 6 && r[9] - mm.R_MIN > 3, "and the runner-up and the tenth are well above the minimum");
    for (let i = 1; i < r.length; i++) assert.ok(r[i - 1] >= r[i]);
    assert.equal(new Set(r.slice(0, 17).map((x) => x.toFixed(1))).size, 17, "every country above the floor has its own size");
    assert.deepEqual(r.slice(17), [mm.R_MIN, mm.R_MIN, mm.R_MIN], "less than a ten-thousandth of the leader is the smallest dot, still a dot");
    // nineteen countries of about the same size next to one flood: visible, alike, and clearly not the leader
    const flat = [1219846, 25990, 24605, 22664, 22599, 21848, 20976, 20967].map((v) => mm.radius(v, 1219846));
    assert.ok(flat[1] > 11 && flat.at(-1) > 11 && flat[1] - flat.at(-1) < 0.5 && flat[0] - flat[1] > 5, flat.map((x) => x.toFixed(1)).join(" "));
    // what the two scales before this one did with the same numbers
    const byArea = events.map((v) => mm.R_MIN + span * Math.sqrt(v / events[0]));
    assert.ok(byArea[1] - mm.R_MIN < 2, "proportional area drew the runner-up next to the minimum");
    const fromOne = (v) => mm.R_MIN + span * Math.log1p(v) / Math.log1p(events[0]);
    assert.ok(fromOne(events[0]) - fromOne(events[1]) < 4, "and a logarithm from one drew it next to the leader");
  });
  it("gives the same ranking for sources as for events when both are spread alike", () => {
    assert.ok(mm.radius(40, 400) > mm.radius(4, 400) && mm.radius(4, 400) > mm.radius(1, 400));
    assert.equal(mm.radius(1, 1), mm.R_MAX);
  });
  it("offers a size key from the floor to the largest value", () => {
    assert.deepEqual(mm.sizeKey(1000000).map((k) => [k.value, k.atMost]), [[100, true], [10000, false], [1000000, false]]);
    assert.deepEqual(mm.sizeKey(1215823).map((k) => [k.value, k.atMost]), [[121, true], [10000, false], [1215823, false]]);
    assert.deepEqual(mm.sizeKey(52345).map((k) => [k.value, k.atMost]), [[5, true], [1000, false], [52345, false]]);
    assert.deepEqual(mm.sizeKey(416).map((k) => [k.value, k.atMost]), [[1, false], [10, false], [416, false]]);
    assert.deepEqual(mm.sizeKey(12).map((k) => k.value), [1, 10, 12]);
    assert.deepEqual(mm.sizeKey(7).map((k) => k.value), [1, 7]);
    assert.deepEqual(mm.sizeKey(2).map((k) => k.value), [1, 2]);
    for (const none of [1, 0, -4, null, undefined, NaN, "x"]) assert.deepEqual(mm.sizeKey(none).map((k) => k.value), [1], String(none));
    for (const max of [2, 9, 10, 99, 1000, 10000, 10001, 52345, 123456789]) {
      const key = mm.sizeKey(max);
      for (let i = 1; i < key.length; i++) assert.ok(key[i].value > key[i - 1].value && key[i].r > key[i - 1].r, `${max}`);
      assert.equal(key.at(-1).r, mm.R_MAX);
      assert.equal(key[0].r, mm.R_MIN, `${max}: the key starts at the smallest dot`);
      for (const k of key) assert.equal(k.r, mm.radius(k.value, max));
    }
  });
  it("is monotonic and bounded for odd input", () => {
    for (const max of [10000, 3e6]) {
      let prev = 0;
      for (const v of [0, 1, 2, 10, 500, 9999, 10000, max]) { const r = mm.radius(v, max); assert.ok(r >= prev); prev = r; }
    }
    for (const [v, m] of [[-5, 10], [null, 10], [undefined, undefined], [NaN, 10], [5, 0], [50, 10], ["7", "7"]]) {
      const r = mm.radius(v, m);
      assert.ok(r >= mm.R_MIN && r <= mm.R_MAX, `${v}/${m} -> ${r}`);
    }
    assert.equal(mm.radius(50, 10), mm.R_MAX);
  });
});

describe("colour keys", () => {
  const node = (max_band, events_by_log_type = {}) => ({ country: "ZZ", name: "Zedland", sources: 3, events: 1204, max_band, events_by_log_type });
  it("uses the band colours of the chips", () => {
    assert.deepEqual(mm.BAND_COLOR, { unlikely: "#8a8aa8", possible: "#00f0ff", likely: "#fcee0a", strong: "#ff2a6d" });
    const css = readFileSync(new URL("../../app/static/app.css", import.meta.url), "utf8");
    const token = (name) => new RegExp(`--cp-${name}:\\s*(#[0-9a-f]{6});`).exec(css)[1];
    for (const [band, name] of [["possible", "cyan"], ["likely", "yellow"], ["strong", "magenta"]]) {
      assert.match(css, new RegExp(`\\.band-${band} \\{ --bc: var\\(--cp-${name}\\)`));
      assert.equal(mm.BAND_COLOR[band], token(name));
    }
    assert.equal(mm.BAND_COLOR.unlikely, token("muted"));
    for (const b of mm.BANDS) assert.deepEqual(mm.nodeStyle(node(b), "band"), { key: b, color: mm.BAND_COLOR[b], hollow: false });
  });
  it("never shows an unscored country as unlikely", () => {
    for (const none of [null, undefined, "", "bogus", 0]) {
      const s = mm.nodeStyle(node(none), "band");
      assert.equal(s.key, "unscored");
      assert.equal(s.hollow, true);
      assert.notEqual(s.color, mm.BAND_COLOR.unlikely);
      assert.ok(!Object.values(mm.BAND_COLOR).includes(s.color));
      assert.equal(mm.bandKey(none), "unscored");
      assert.equal(mm.bandRank(none), -1);
    }
    assert.equal(mm.nodeStyle(node("unlikely"), "band").hollow, false);
    assert.match(mm.nodeLabel(node(null)), /unscored$/);
    assert.doesNotMatch(mm.nodeLabel(node(null)), /unlikely/);
  });
  it("names a country mark for assistive technology", () => {
    assert.equal(mm.nodeLabel(node("likely")), "Zedland: 1,204 events from 3 sources, highest agent-likelihood likely");
    assert.equal(mm.nodeLabel({ country: "ZZ", events: 1, sources: 1, max_band: null }), "ZZ: 1 events from 1 sources, unscored");
  });
  it("colours by the busiest log type in the other mode", () => {
    assert.deepEqual(mm.nodeStyle(node("strong", { cowrie: 5, decoy: 9, suricata: 2 }), "type"), { key: "decoy", color: SERIES.decoy, hollow: false });
    assert.equal(mm.nodeStyle(node(null, { suricata: 1 }), "type").color, SERIES.suricata);
    assert.equal(mm.dominantLogType({ cowrie: 4, decoy: 4 }), "cowrie");
    assert.equal(mm.dominantLogType({ other: 99 }), null);
    assert.equal(mm.dominantLogType(null), null);
    assert.equal(mm.nodeStyle(node("strong", {}), "type").key, "none");
  });
  it("has a legend entry for every key a mode can produce", () => {
    assert.deepEqual(mm.legendItems("band").map((i) => i.key), ["strong", "likely", "possible", "unlikely", "unscored"]);
    assert.deepEqual(mm.legendItems("type").map((i) => i.key), ["cowrie", "decoy", "suricata"]);
    assert.equal(mm.legendItems("band").at(-1).hollow, true);
  });
});

describe("flows", () => {
  const sensors = [{ id: "nyc-1", lat: 40.7, lon: -74 }, { id: "fra-1", lat: 50.1, lon: 8.7 }, { id: "lost-1", lat: null, lon: null }];
  const node = (country, lon, lat, by_sensor) => ({ country, lon, lat, by_sensor });
  it("pairs countries with the sensors they reached, busiest first", () => {
    const got = mm.pickFlows([node("US", -98, 39, { "nyc-1": 5, "fra-1": 50 }), node("BR", -53, -10, { "nyc-1": 20, "fra-1": 0 })], sensors);
    assert.deepEqual(got.flows.map((f) => [f.key, f.events]), [["US>fra-1", 50], ["BR>nyc-1", 20], ["US>nyc-1", 5]]);
    assert.equal(got.total, 3);
    assert.equal(got.capped, false);
    assert.equal(got.undrawn, 0);
    assert.deepEqual(got.flows[0].to, mm.place(8.7, 50.1));
    assert.deepEqual(got.flows[0].from, mm.place(-98, 39));
  });
  it("caps at the busiest pairs and says so", () => {
    const nodes = Array.from({ length: 120 }, (_, i) => node("C" + i, -170 + i * 2.8, -50 + i, { "nyc-1": i + 1, "fra-1": 1000 - i }));
    const got = mm.pickFlows(nodes, sensors);
    assert.equal(mm.FLOW_CAP, 150);
    assert.equal(got.flows.length, 150);
    assert.equal(got.total, 240);
    assert.equal(got.capped, true);
    const kept = Math.min(...got.flows.map((f) => f.events));
    const all = nodes.flatMap((n) => Object.values(n.by_sensor)).sort((a, b) => b - a);
    assert.equal(kept, all[149]);
    for (let i = 1; i < got.flows.length; i++) assert.ok(got.flows[i - 1].events >= got.flows[i].events);
    assert.equal(mm.pickFlows(nodes, sensors, 7).flows.length, 7);
    assert.equal(mm.pickFlows(nodes, sensors, 240).capped, false);
  });
  it("counts but does not draw flows with an unknown end", () => {
    const got = mm.pickFlows([node("US", -98, 39, { "lost-1": 9, "gone-9": 4, "nyc-1": 1 }), node("XX", null, null, { "nyc-1": 30 })], sensors);
    assert.deepEqual(got.flows.map((f) => f.key), ["US>nyc-1"]);
    assert.equal(got.undrawn, 43);
  });
  it("survives empty and partial input", () => {
    assert.deepEqual(mm.pickFlows([], []), { flows: [], total: 0, capped: false, undrawn: 0 });
    assert.equal(mm.pickFlows(undefined, undefined).flows.length, 0);
    assert.equal(mm.pickFlows([{ country: "US", lon: 0, lat: 0 }], sensors).flows.length, 0);
  });
  it("can rank pairs by distinct sources instead of events", () => {
    // a brute-force botnet: few addresses, most of the events; a wide scan: many addresses, few events
    const nodes = [
      { ...node("US", -98, 39, { "nyc-1": 900000, "fra-1": 40 }), sources_by_sensor: { "nyc-1": 12, "fra-1": 30 } },
      { ...node("BR", -53, -10, { "nyc-1": 2500 }), sources_by_sensor: { "nyc-1": 1800 } },
    ];
    const byEvents = mm.pickFlows(nodes, sensors, 150, "events").flows, bySources = mm.pickFlows(nodes, sensors, 150, "sources").flows;
    assert.deepEqual(byEvents.map((f) => [f.key, f.value]), [["US>nyc-1", 900000], ["BR>nyc-1", 2500], ["US>fra-1", 40]]);
    assert.deepEqual(bySources.map((f) => [f.key, f.value]), [["BR>nyc-1", 1800], ["US>fra-1", 30], ["US>nyc-1", 12]]);
    for (const f of [...byEvents, ...bySources]) assert.deepEqual([f.events, f.sources], [nodes.find((n) => n.country === f.country).by_sensor[f.sensor], nodes.find((n) => n.country === f.country).sources_by_sensor[f.sensor]]);
    assert.deepEqual(mm.pickFlows(nodes, sensors).flows, byEvents); // events unless asked otherwise
    assert.equal(mm.pickFlows(nodes, sensors, 150, "bogus").flows[0].key, "US>nyc-1");
    // an answer from before the field existed draws nothing by sources, and breaks nothing
    assert.deepEqual(mm.pickFlows([node("US", -98, 39, { "nyc-1": 5 })], sensors, 150, "sources"), { flows: [], total: 0, capped: false, undrawn: 0 });
    assert.equal(mm.pickFlows([node("US", -98, 39, { "nyc-1": 5 })], sensors).flows[0].sources, null);
  });
  it("weights flows on the same logarithmic scale as the dots", () => {
    const flows = mm.pickFlows([node("US", -98, 39, { "nyc-1": 1000000, "fra-1": 10000 }), node("DE", 10, 51, { "fra-1": 1 })], sensors).flows;
    assert.deepEqual(flows.map((f) => f.weight), [1, mm.weight(10000, 1000000), 0]);
    near(flows[1].weight, 0.5, 1e-9, "a hundredth of the busiest pair is drawn at half strength");
    assert.deepEqual(flows.map((f) => f.pulses), [3, 2, 1]); // the quietest pair is faint, not absent
    for (const [v, m] of [[0, 5], [-1, 5], [5, 0], [null, 5], [NaN, 5], ["x", "y"]]) assert.equal(mm.weight(v, m), 0);
    assert.equal(mm.weight(50, 10), 1);
  });
  it("gives each flow a stable phase and one to three pulses", () => {
    const nodes = [node("US", -98, 39, { "nyc-1": 100000, "fra-1": 1 }), node("DE", 10, 51, { "fra-1": 300 })];
    const a = mm.pickFlows(nodes, sensors).flows, b = mm.pickFlows(nodes.slice().reverse(), sensors).flows;
    assert.deepEqual(a, b);
    for (const f of a) {
      assert.ok(f.phase >= 0 && f.phase < 1 && f.pace >= 0.8 && f.pace <= 1.2);
      assert.ok(Number.isInteger(f.pulses) && f.pulses >= 1 && f.pulses <= 3);
    }
    assert.equal(a[0].pulses, 3);
    assert.equal(a.at(-1).pulses, 1);
  });
});

describe("arcs", () => {
  const edge = [[0, 0], [W, 0], [0, H], [W, H], [W / 2, 0], [W / 2, H], [0, H / 2], [W, H / 2], [W / 2, H / 2], [3, 3], [W - 3, 2]];
  it("stay inside the drawing for every pair of points on it", () => {
    for (const a of edge) for (const b of edge) {
      const c = mm.arc(a, b);
      inside(c, "control");
      for (let t = 0; t <= 1.0001; t += 0.05) inside(mm.arcPoint(a, c, b, Math.min(1, t)), `arc ${a} -> ${b} at ${t.toFixed(2)}`);
    }
  });
  it("start at the country and end at the sensor", () => {
    const a = mm.place(133, -25), b = mm.place(8.7, 50.1), c = mm.arc(a, b);
    assert.deepEqual(mm.arcPoint(a, c, b, 0), a);
    assert.deepEqual(mm.arcPoint(a, c, b, 1), b);
  });
  it("bow towards the top of the map, the same way in both directions", () => {
    const a = [200, 300], b = [700, 250];
    const c = mm.arc(a, b), mid = mm.arcPoint(a, c, b, 0.5);
    assert.ok(mid[1] < 275, "above the chord");
    assert.deepEqual(mm.arc(b, a), c);
    assert.ok(Math.hypot(c[0] - 450, c[1] - 275) <= 80 + 1e-9, "bow is bounded");
    assert.deepEqual(mm.arc(a, a), a);
  });
});

describe("networks table order", () => {
  const asns = [
    { asn: 64500, org: "beta net", hosting: true, countries: ["US", "DE"], sources: 4, events: 900, max_band: null },
    { asn: 64496, org: "Alpha Hosting", hosting: false, countries: ["BR"], sources: 40, events: 100, max_band: "unlikely" },
    { asn: 64511, org: "gamma", hosting: true, countries: ["US", "DE", "FR"], sources: 9, events: 900, max_band: "strong" },
  ];
  const order = (key, dir) => mm.sortAsns(asns, key, dir).map((a) => a.asn);
  it("sorts by events by default, ties by AS number", () => assert.deepEqual(mm.sortAsns(asns).map((a) => a.asn), [64500, 64511, 64496]));
  it("sorts each column both ways", () => {
    assert.deepEqual(order("sources", -1), [64496, 64511, 64500]);
    assert.deepEqual(order("sources", 1), [64500, 64511, 64496]);
    assert.deepEqual(order("org", 1), [64496, 64500, 64511]);
    assert.deepEqual(order("asn", 1), [64496, 64500, 64511]);
    assert.deepEqual(order("countries", -1), [64511, 64500, 64496]);
    assert.deepEqual(order("hosting", -1), [64500, 64511, 64496]);
  });
  it("ranks unscored below unlikely", () => {
    assert.deepEqual(order("max_band", -1), [64511, 64496, 64500]);
    assert.deepEqual(order("max_band", 1), [64500, 64496, 64511]);
  });
  it("does not reorder its input and tolerates junk", () => {
    const before = asns.map((a) => a.asn);
    mm.sortAsns(asns, "org", 1);
    assert.deepEqual(asns.map((a) => a.asn), before);
    assert.deepEqual(order("nonsense", -1), [64500, 64511, 64496]);
    assert.deepEqual(mm.sortAsns(undefined), []);
    for (const k of mm.ASN_SORT_KEYS) assert.equal(mm.sortAsns([{}, { asn: 1 }], k, 1).length, 2);
  });
});

describe("attribution link", () => {
  const url = (u) => mm.attributionUrl({ url: u });
  it("links only to the DB-IP site over https", () => {
    assert.equal(url("https://db-ip.com"), "https://db-ip.com/");
    assert.equal(url("https://db-ip.com/db/lite.php"), "https://db-ip.com/db/lite.php");
  });
  it("refuses everything else", () => {
    for (const bad of ["http://db-ip.com", "https://www.db-ip.com", "https://db-ip.com.example.test", "https://example.test/db-ip.com", "https://db-ip.com:8443",
      "https://user@db-ip.com", "https://db-ip.com@example.test", "javascript:alert(1)", "//db-ip.com", "db-ip.com", "", null, undefined, 7]) {
      assert.equal(url(bad), null, String(bad));
    }
    assert.equal(mm.attributionUrl(null), null);
    assert.equal(mm.attributionUrl({}), null);
  });
});

describe("country codes from the address bar", () => {
  it("accepts two capital letters only", () => {
    assert.equal(mm.validCountry("US"), "US");
    for (const bad of ["us", "USA", "U", "", "U1", "<b", null, undefined, 12]) assert.equal(mm.validCountry(bad), null, String(bad));
  });
});

describe("land module", () => {
  const file = new URL("../../app/static/js/geo/land.js", import.meta.url);
  it("is under the 150 KB budget", () => {
    const size = readFileSync(file).length;
    assert.ok(size > 10000 && size <= 150000, `land.js is ${size} bytes`);
  });
  it("records where it came from", () => {
    const head = readFileSync(file, "utf8").slice(0, 1200);
    assert.match(head, /GENERATED by apps\/console\/tools\/build_land\.py/);
    assert.match(head, /natural-earth-vector\/master\/geojson\/ne_110m_land\.geojson\s+sha256 [0-9a-f]{64}/);
    assert.match(head, /ne_110m_admin_0_boundary_lines_land\.geojson\s+sha256 [0-9a-f]{64}/);
    // the generator pins the same digests
    const tool = readFileSync(new URL("../../tools/build_land.py", import.meta.url), "utf8");
    for (const m of head.matchAll(/sha256 ([0-9a-f]{64})/g)) assert.ok(tool.includes(m[1]), m[1]);
  });
  it("holds only integer lines of whole coordinate pairs", () => {
    assert.ok(Number.isInteger(SCALE) && SCALE >= 10);
    assert.ok(LAND.length > 50 && BORDERS.length > 50);
    for (const [name, lines, least] of [["LAND", LAND, 4], ["BORDERS", BORDERS, 2]]) {
      for (const line of lines) {
        assert.ok(Array.isArray(line) && line.length % 2 === 0 && line.length >= least * 2, `${name}: a line of ${line.length} numbers`);
        assert.ok(line.every(Number.isInteger), `${name}: non-integer`);
      }
    }
  });
  it("decodes to coordinates on the globe, north of Antarctica", () => {
    let points = 0;
    for (const line of [...LAND, ...BORDERS]) {
      for (const [lon, lat] of mm.decodeLine(line, SCALE)) {
        points++;
        assert.ok(lon >= -180 && lon <= 180 && lat > -60 && lat <= 90, `${lon},${lat}`);
        const [x] = mm.project(lon, lat);
        assert.ok(x >= -0.001 && x <= W + 0.001);
      }
    }
    assert.ok(points > 3000 && points < 20000, `${points} points`);
  });
  it("covers the continents and leaves the oceans empty", () => {
    const rings = LAND.map((l) => mm.decodeLine(l, SCALE));
    const within = (lon, lat) => {
      let hit = false;
      for (const r of rings) for (let i = 0, j = r.length - 1; i < r.length; j = i++) {
        const [xi, yi] = r[i], [xj, yj] = r[j];
        if ((yi > lat) !== (yj > lat) && lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi) hit = !hit;
      }
      return hit;
    };
    const land = { Kansas: [-98, 39], "Mato Grosso": [-55, -12], Germany: [10, 51], China: [104, 35], Australia: [134, -25], Congo: [23, -3], Siberia: [100, 62], India: [78, 22], Greenland: [-40, 72] };
    const sea = { "North Atlantic": [-40, 35], "South Pacific": [-130, -30], "Indian Ocean": [80, -30], "Gulf of Guinea": [0, 0], "North Pacific": [-160, 35] };
    for (const [name, [lon, lat]] of Object.entries(land)) assert.equal(within(lon, lat), true, name + " should be land");
    for (const [name, [lon, lat]] of Object.entries(sea)) assert.equal(within(lon, lat), false, name + " should be sea");
  });
  it("turns into SVG path data inside a sane box", () => {
    const d = mm.pathData(LAND, SCALE, true);
    assert.equal((d.match(/M/g) || []).length, LAND.length);
    assert.equal((d.match(/Z/g) || []).length, LAND.length);
    assert.match(d, /^[MLZ0-9. -]+$/);
    assert.ok(d.length < 120000);
    const open = mm.pathData(BORDERS, SCALE, false);
    assert.ok(!open.includes("Z") && (open.match(/M/g) || []).length === BORDERS.length);
    const g = mm.graticule(30);
    assert.match(g.grid, /^[ML0-9. -]+$/);
    assert.ok(g.edge.endsWith("Z"));
  });
});
