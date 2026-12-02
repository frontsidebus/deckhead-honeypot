/* Traffic-map arithmetic with no DOM in it, so it runs under node --test: projection, mark scales,
   colour keys, flow selection, arc geometry and table sorting. */

import { SERIES } from "../charts.js";
import { int } from "../fmt.js";

/* Natural Earth projection (Savric, Jenny, Patterson, Petrovic, Hurni 2011). Coefficients as published in
   PROJ, src/projections/natearth.cpp (A0..A4, B0..B4); tests/js/map.test.mjs checks them against the
   reference points in PROJ's test/gie/builtins.gie. Radians in, unit-sphere coordinates out. */
const A = [0.8707, -0.131979, -0.013791, 0.003971, -0.001529];
const B = [1.007226, 0.015085, -0.044475, 0.028874, -0.005916];

export function naturalEarth(lam, phi) {
  const p2 = phi * phi, p4 = p2 * p2;
  return [
    lam * (A[0] + p2 * (A[1] + p2 * (A[2] + p4 * p2 * (A[3] + p2 * A[4])))),
    phi * (B[0] + p2 * (B[1] + p4 * (B[2] + B[3] * p2 + B[4] * p4))),
  ];
}

const RAD = Math.PI / 180;
/* The drawing is W units wide and spans LAT_MIN..LAT_MAX: Antarctica and the high Arctic are cropped. */
export const W = 1000;
export const LAT_MAX = 84, LAT_MIN = -58;
const K = W / (2 * A[0] * Math.PI);
const Y_TOP = naturalEarth(0, LAT_MAX * RAD)[1];
export const H = Math.round(K * (Y_TOP - naturalEarth(0, LAT_MIN * RAD)[1]));

/* Degrees -> drawing units, unclamped (outlines may run off the edge and are clipped by the SVG). */
export function project(lon, lat) {
  const [x, y] = naturalEarth(lon * RAD, lat * RAD);
  return [W / 2 + K * x, K * (Y_TOP - y)];
}

/* Where to put a mark: inside the drawing with `pad` to spare, or null when there is no usable position. */
export function place(lon, lat, pad = 6) {
  if (lon == null || lat == null || !Number.isFinite(Number(lon)) || !Number.isFinite(Number(lat))) return null;
  const lo = Math.max(-180, Math.min(180, Number(lon))), la = Math.max(-90, Math.min(90, Number(lat)));
  const [x, y] = project(lo, la);
  return [Math.max(pad, Math.min(W - pad, x)), Math.max(pad, Math.min(H - pad, y))];
}

/* [lon0, lat0, dlon, dlat, ...] in 1/scale degrees (geo/land.js) -> [[lon, lat], ...] in degrees. */
export function decodeLine(line, scale) {
  const out = [];
  let x = 0, y = 0;
  for (let i = 0; i + 1 < line.length; i += 2) {
    x += line[i];
    y += line[i + 1];
    out.push([x / scale, y / scale]);
  }
  return out;
}

/* Encoded lines -> one SVG path string in drawing units. */
export function pathData(lines, scale, closed) {
  let d = "";
  for (const line of lines) {
    decodeLine(line, scale).forEach(([lon, lat], i) => {
      const [x, y] = project(lon, lat);
      d += (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
    });
    if (closed) d += "Z";
  }
  return d;
}

/* Meridians and parallels every `step` degrees, and the outline of the projected world. */
export function graticule(step = 30) {
  const seg = (pts) => pts.map(([lon, lat], i) => { const [x, y] = project(lon, lat); return (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1); }).join("");
  const lats = [];
  for (let la = -90; la <= 90; la += 3) lats.push(la);
  let grid = "";
  for (let lo = -180 + step; lo < 180; lo += step) grid += seg(lats.map((la) => [lo, la]));
  for (let la = -90 + step; la < 90; la += step) grid += seg([[-180, la], [180, la]]);
  const edge = seg([...lats.map((la) => [-180, la]), ...lats.slice().reverse().map((la) => [180, la])]) + "Z";
  return { grid, edge };
}

/* Where the scale starts: SCALE_DECADES below the largest value, and never below 1. A logarithm from 1
   spends most of its length on values nothing on the map has when the largest is in the millions, and
   drew a country with a sixtieth of the leader's events at three quarters of its size. The floor depends
   on the largest value only, so a refresh that changes one quiet country does not resize the others. */
export const SCALE_DECADES = 4;
export const scaleFloor = (max) => Math.max(1, (Number(max) || 0) / 10 ** SCALE_DECADES);

/* Share of the scale a value takes, 0..1, logarithmic from the floor to `max`: one campaign can hold
   most of a range's events, and in proportion to the value every other country would be drawn at the
   minimum. What is at or below the floor is drawn at the minimum. The scale orders and separates; the
   exact numbers are in the tooltips, the labels and the tables. */
export function weight(value, max) {
  const v = Number(value), m = Number(max), lo = scaleFloor(m);
  if (!(v > 0) || !(m > 0)) return 0;
  if (v >= m) return 1;
  return v <= lo ? 0 : Math.log(v / lo) / Math.log(m / lo);
}

export const R_MIN = 4, R_MAX = 17;
export const radius = (value, max) => R_MIN + (R_MAX - R_MIN) * weight(value, max);

/* What the size key shows: the floor, the largest value, and a power of ten about halfway between them
   on the scale. `atMost` marks the floor when smaller values are drawn at the same size. */
export function sizeKey(max) {
  const m = Math.floor(Number(max)), lo = Math.floor(scaleFloor(m));
  if (!(m > 1)) return [{ value: 1, r: radius(1, 1), atMost: false }];
  const mid = 10 ** Math.round(Math.log10(m * lo) / 2);
  return [lo, mid, m].filter((v, i, all) => all.indexOf(v) === i && v >= lo && v <= m)
    .map((value) => ({ value, r: radius(value, m), atMost: value === lo && lo > 1 }));
}

/* Agent-likelihood bands in rising order, with the colours the band chips use (app.css .band-*).
   A country none of whose sources was scored is "unscored": its own key and look, never "unlikely". */
export const BANDS = ["unlikely", "possible", "likely", "strong"];
export const BAND_COLOR = { unlikely: "#8a8aa8", possible: "#00f0ff", likely: "#fcee0a", strong: "#ff2a6d" };
export const UNSCORED = "unscored";
export const UNSCORED_COLOR = "#7c7ca6";
export const LOG_TYPES = ["cowrie", "decoy", "suricata"];

export const bandKey = (band) => (BANDS.includes(band) ? band : UNSCORED);
export const bandRank = (band) => BANDS.indexOf(band); // -1 for unscored

/* The log type with the most events, or null when there are none. Ties go to the first in LOG_TYPES. */
export function dominantLogType(byType) {
  let best = null, n = 0;
  for (const lt of LOG_TYPES) {
    const v = Number(byType && byType[lt]) || 0;
    if (v > n) { best = lt; n = v; }
  }
  return best;
}

/* How a country is drawn in a colour mode: {key, color, hollow}. `key` also names the legend entry. */
export function nodeStyle(node, mode) {
  if (mode === "type") {
    const lt = dominantLogType(node.events_by_log_type);
    return lt ? { key: lt, color: SERIES[lt], hollow: false } : { key: "none", color: UNSCORED_COLOR, hollow: true };
  }
  const key = bandKey(node.max_band);
  return key === UNSCORED ? { key, color: UNSCORED_COLOR, hollow: true } : { key, color: BAND_COLOR[key], hollow: false };
}

export function legendItems(mode) {
  if (mode === "type") return LOG_TYPES.map((lt) => ({ key: lt, label: lt, color: SERIES[lt], hollow: false }));
  return [
    ...BANDS.slice().reverse().map((b) => ({ key: b, label: b, color: BAND_COLOR[b], hollow: false })),
    { key: UNSCORED, label: "unscored", color: UNSCORED_COLOR, hollow: true },
  ];
}

/* Accessible name of a country mark. */
export function nodeLabel(node) {
  const band = bandKey(node.max_band);
  return `${node.name || node.country}: ${int(node.events)} events from ${int(node.sources)} sources, ` +
    (band === UNSCORED ? "unscored" : `highest agent-likelihood ${band}`);
}

/* Stable pseudo-random number in [0, 1) from a string, so a flow keeps its phase across refreshes. */
export function hash01(text) {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  return (h >>> 0) / 4294967296;
}

/* A flow is one country -> sensor pair. A quadratic curve bowed towards the top of the map stands in
   for the great circle. Its control point is kept inside the drawing, and a quadratic never leaves
   the triangle of its three points, so the whole arc stays inside too. */
export function arc(from, to) {
  const dx = to[0] - from[0], dy = to[1] - from[1], d = Math.hypot(dx, dy);
  if (d < 1e-6) return [from[0], from[1]];
  let nx = dy / d, ny = -dx / d;
  if (ny > 0 || (ny === 0 && nx > 0)) { nx = -nx; ny = -ny; }
  const bow = Math.min(d * 0.22, 80);
  return [Math.max(0, Math.min(W, (from[0] + to[0]) / 2 + nx * bow)), Math.max(0, Math.min(H, (from[1] + to[1]) / 2 + ny * bow))];
}

export function arcPoint(from, ctrl, to, t) {
  const u = 1 - t;
  return [u * u * from[0] + 2 * u * t * ctrl[0] + t * t * to[0], u * u * from[1] + 2 * u * t * ctrl[1] + t * t * to[1]];
}

export const FLOW_CAP = 150;

/* The busiest country -> sensor pairs that can be drawn (both ends have a position), at most `cap`.
   `by` is what "busiest" counts: "events", or "sources" (distinct addresses of the country that reached the sensor).
   -> { flows: [{key, country, sensor, events, sources, value, weight, from, ctrl, to, pulses, phase, pace}], total, capped, undrawn }
   `value` is the count chosen by `by` and `weight` its share of the logarithmic scale; `total` counts
   drawable pairs; `undrawn` is `value` towards sensors with no known position. */
export function pickFlows(nodes, sensors, cap = FLOW_CAP, by = "events") {
  const at = new Map();
  for (const s of sensors || []) {
    const p = place(s.lon, s.lat);
    if (p) at.set(String(s.id), p);
  }
  const all = [];
  let undrawn = 0;
  for (const n of nodes || []) {
    const from = place(n.lon, n.lat);
    const counts = (by === "sources" ? n.sources_by_sensor : n.by_sensor) || {};
    for (const [sid, v] of Object.entries(counts)) {
      const value = Number(v) || 0;
      if (value <= 0) continue;
      const to = at.get(sid);
      if (!from || !to) { undrawn += value; continue; }
      const count = (of) => (of && Object.hasOwn(of, sid) ? Number(of[sid]) || 0 : null);
      all.push({ key: n.country + ">" + sid, country: n.country, sensor: sid, events: count(n.by_sensor), sources: count(n.sources_by_sensor), value, from, to });
    }
  }
  all.sort((a, b) => b.value - a.value || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const flows = all.slice(0, Math.max(0, cap));
  const top = flows.length ? flows[0].value : 1;
  for (const f of flows) {
    f.ctrl = arc(f.from, f.to);
    f.weight = weight(f.value, top);
    f.pulses = 1 + Math.round(2 * f.weight);
    f.phase = hash01(f.key);
    f.pace = 0.8 + 0.4 * hash01(f.key + "#");
  }
  return { flows, total: all.length, capped: all.length > flows.length, undrawn };
}

/* Networks table order. dir is 1 (ascending) or -1; ties fall back to events, then the AS number. */
const ASN_KEY = {
  asn: (a) => Number(a.asn) || 0,
  org: (a) => String(a.org || "").toLowerCase(),
  hosting: (a) => (a.hosting ? 1 : 0),
  countries: (a) => (a.countries || []).length,
  sources: (a) => Number(a.sources) || 0,
  events: (a) => Number(a.events) || 0,
  max_band: (a) => bandRank(a.max_band),
};
export const ASN_SORT_KEYS = Object.keys(ASN_KEY);

export function sortAsns(asns, key = "events", dir = -1) {
  const get = ASN_KEY[key] || ASN_KEY.events;
  return (asns || []).slice().sort((a, b) => {
    const x = get(a), y = get(b);
    if (x !== y) return (x < y ? -1 : 1) * dir;
    return ASN_KEY.events(b) - ASN_KEY.events(a) || ASN_KEY.asn(a) - ASN_KEY.asn(b);
  });
}

/* The attribution is a link only when the database names exactly the DB-IP site over https. */
export function attributionUrl(geoDb) {
  let url = null;
  try { url = new URL(String(geoDb && geoDb.url)); } catch { return null; }
  return url.origin === "https://db-ip.com" && !url.username && !url.password ? url.href : null;
}

export const validCountry = (c) => (typeof c === "string" && /^[A-Z]{2}$/.test(c) ? c : null);
