/* Time-range parsing, validation and the picker. Node built-ins only: node --test apps/console/tests/js/ */

import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";

import * as fmt from "../../app/static/js/fmt.js";
import * as state from "../../app/static/js/state.js";

const { formatUtc, parseUtc } = fmt;
const { PRESETS, buildHash, checkRange, parseHash, rangeParams, rangePicker, resolveRange } = state;

/* Expected values come from Date.UTC, never from the code under test. Month is 1-based. */
const utc = (y, mo, d, h = 0, mi = 0, s = 0) => Date.UTC(y, mo - 1, d, h, mi, s) / 1000;
const NOW = utc(2026, 11, 23, 12, 0, 7);
const DAY = 86400;

describe("formatUtc", () => {
  it("renders UTC to the minute", () => {
    assert.equal(formatUtc(utc(2026, 11, 23, 9, 5)), "2026-11-23 09:05");
    assert.equal(formatUtc(utc(2028, 2, 29, 23, 59)), "2028-02-29 23:59");
    assert.equal(formatUtc(utc(2026, 1, 1)), "2026-01-01 00:00");
  });
  it("never reads back later than the instant it was given", () => {
    for (const s of [1, 29, 30, 59]) {
      const t = utc(2026, 11, 23, 9, 5, s), back = parseUtc(formatUtc(t), NOW);
      assert.ok(back <= t && t - back < 60, `${formatUtc(t)} -> ${back - t}s`);
    }
  });
  it("round-trips through parseUtc", () => {
    for (const t of [utc(2000, 1, 1), utc(2026, 3, 29, 1, 30), utc(2026, 11, 23, 12, 0), utc(2028, 2, 29, 23, 59), utc(2100, 12, 31, 23, 59)]) {
      assert.equal(parseUtc(formatUtc(t), NOW), t, formatUtc(t));
    }
  });
  it("replaces the datetime-local helpers", () => {
    assert.equal("toLocalInput" in fmt, false);
    assert.equal("fromLocalInput" in fmt, false);
  });
});

describe("parseUtc accepts", () => {
  const at = utc(2026, 11, 23, 9, 5);
  const cases = [
    ["2026-11-23", utc(2026, 11, 23)],
    ["2026-11-23 09:05", at],
    ["2026-11-23 09:05:42", at + 42],
    ["2026-11-23T09:05", at],
    ["2026-11-23T09:05:42", at + 42],
    ["2026-11-23    09:05", at],
    ["2026-11-23 09:05Z", at],
    ["2026-11-23T09:05:42Z", at + 42],
    ["2026-11-23t09:05:42z", at + 42],
    ["  2026-11-23 09:05\t", at],
    ["2026-11-23 00:00", utc(2026, 11, 23)],
    ["2026-11-23 23:59:59", utc(2026, 11, 23, 23, 59, 59)],
    ["2028-02-29", utc(2028, 2, 29)],
    ["2000-01-01", utc(2000, 1, 1)],
    ["2100-12-31 23:59", utc(2100, 12, 31, 23, 59)],
    ["now", NOW],
    ["NOW", NOW],
    ["  now ", NOW],
    ["now-30s", NOW - 30],
    ["now-15m", NOW - 900],
    ["now-1h", NOW - 3600],
    ["now-7d", NOW - 7 * DAY],
    ["now-2w", NOW - 14 * DAY],
    ["now - 6h", NOW - 21600],
    ["Now-1H", NOW - 3600],
    ["now-90m", NOW - 5400],
  ];
  for (const [text, want] of cases) {
    it(JSON.stringify(text), () => {
      const got = parseUtc(text, NOW);
      assert.equal(got, want);
      assert.ok(Number.isInteger(got));
    });
  }
});

describe("parseUtc end", () => {
  const end = (text) => parseUtc(text, NOW, { end: true });
  it("moves a bare date to the start of the next day", () => {
    assert.equal(end("2026-11-23"), utc(2026, 11, 24));
    assert.equal(end("2026-12-31"), utc(2027, 1, 1));
    assert.equal(end("2028-02-28"), utc(2028, 2, 29));
    assert.equal(end("2026-02-28"), utc(2026, 3, 1));
  });
  it("leaves timed and relative forms alone", () => {
    assert.equal(end("2026-11-23 00:00"), utc(2026, 11, 23));
    assert.equal(end("2026-11-23T09:05:42Z"), utc(2026, 11, 23, 9, 5, 42));
    assert.equal(end("now"), NOW);
    assert.equal(end("now-1d"), NOW - DAY);
  });
  it("defaults to off", () => {
    assert.equal(parseUtc("2026-11-23", NOW, {}), utc(2026, 11, 23));
    assert.equal(parseUtc("2026-11-23", NOW, { end: false }), utc(2026, 11, 23));
  });
  it("still rejects what it cannot read", () => {
    for (const text of ["", "garbage", "2026-02-30", "now+1d"]) assert.equal(end(text), null, text);
  });
});

describe("parseUtc rejects", () => {
  const groups = {
    empty: ["", " ", "\t\n"],
    garbage: ["garbage", "yesterday", "today", "1700000000", "0", "-", "now now", "2026-11-23 and more", "x2026-11-23"],
    /* Date.parse rolls these over or accepts them; the contract does not. */
    "impossible dates": ["2026-02-30", "2026-02-29", "2026-04-31", "2026-11-31", "2026-13-01", "2026-00-10", "2026-11-00", "2100-02-29"],
    "impossible times": ["2026-11-23 24:00", "2026-11-23 12:60", "2026-11-23 12:00:60", "2026-11-23 99:99"],
    "loose shapes": ["2026-1-5", "2026-01-5", "26-11-23", "2026/11/23", "11/23/2026", "23-11-2026", "20261123", "2026-11-23 9:05", "2026-11-23 12",
      "2026-11-23 12:0", "2026-11-23 12:00:00.5", "2026-11-23T12:00+01:00", "2026-11-23_12:00", "Nov 23 2026", "2026-11"],
    "years out of range": ["1999-12-31", "1999-12-31 23:59", "2101-01-01", "1970-01-01", "0000-01-01", "9999-01-01", "12026-01-01"],
    "bad relative": ["now+1h", "now + 1h", "now+0s", "now-", "now-h", "now-1", "now-1y", "now-1.5h", "now-1h30m", "now--1h", "now-1hh", "1h", "-1h", "nowish"],
  };
  for (const [name, texts] of Object.entries(groups)) {
    it(name, () => {
      for (const text of texts) {
        assert.equal(parseUtc(text, NOW), null, JSON.stringify(text));
        assert.equal(parseUtc(text, NOW, { end: true }), null, JSON.stringify(text) + " (end)");
      }
    });
  }
});

describe("checkRange", () => {
  it("absolute range", () => {
    assert.deepEqual(checkRange("2026-11-22 08:00", "2026-11-22 09:30", NOW), { from: utc(2026, 11, 22, 8), to: utc(2026, 11, 22, 9, 30) });
    assert.deepEqual(checkRange(" 2026-11-22T08:00:15Z ", "2026-11-22 08:00:16", NOW), { from: utc(2026, 11, 22, 8, 0, 15), to: utc(2026, 11, 22, 8, 0, 16) });
  });
  it("relative range", () => {
    assert.deepEqual(checkRange("now-6h", "now", NOW), { from: NOW - 21600, to: NOW });
    assert.deepEqual(checkRange("now-7d", "now-1d", NOW), { from: NOW - 7 * DAY, to: NOW - DAY });
    assert.deepEqual(checkRange("2026-11-23", "now", NOW), { from: utc(2026, 11, 23), to: NOW });
  });
  it("a date-only to covers that whole day", () => {
    assert.deepEqual(checkRange("2026-11-20", "2026-11-20", NOW), { from: utc(2026, 11, 20), to: utc(2026, 11, 21) });
    assert.deepEqual(checkRange("2026-11-01", "2026-11-22", NOW), { from: utc(2026, 11, 1), to: utc(2026, 11, 23) });
    assert.deepEqual(checkRange("2026-11-20 18:00", "2026-11-20", NOW), { from: utc(2026, 11, 20, 18), to: utc(2026, 11, 21) });
  });
  it("an empty to means now", () => {
    assert.deepEqual(checkRange("2026-11-22", "", NOW), { from: utc(2026, 11, 22), to: NOW });
    assert.deepEqual(checkRange("now-15m", "", NOW), { from: NOW - 900, to: NOW });
  });

  const isError = (r) => {
    assert.deepEqual(Object.keys(r), ["error"]);
    assert.equal(typeof r.error, "string");
    assert.notEqual(r.error.trim(), "");
    return r.error;
  };
  it("rejects an empty or unreadable from", () => {
    for (const from of ["", "  ", "garbage", "2026-02-30", "now+1h", "1999-01-01"]) isError(checkRange(from, "2026-11-23", NOW));
  });
  it("rejects an unreadable to", () => {
    for (const to of ["garbage", "2026-02-30", "2026-11-23 24:00", "now+1h", "2101-01-01"]) isError(checkRange("2026-11-22", to, NOW));
  });
  it("rejects a to that is not after from", () => {
    isError(checkRange("2026-11-22 08:00", "2026-11-22 08:00", NOW));
    isError(checkRange("2026-11-22 08:00", "2026-11-22 07:59:59", NOW));
    isError(checkRange("2026-11-22", "2026-11-21", NOW));
    isError(checkRange("now", "now", NOW));
    isError(checkRange("now-1h", "now-2h", NOW));
    isError(checkRange("2026-11-24", "", NOW)); // from is in the future and to defaults to now
  });
  it("says which of the three went wrong", () => {
    const from = isError(checkRange("garbage", "2026-11-23", NOW));
    const to = isError(checkRange("2026-11-22", "garbage", NOW));
    const order = isError(checkRange("2026-11-23", "2026-11-22", NOW));
    assert.equal(new Set([from, to, order]).size, 3);
    const empty = isError(checkRange("", "2026-11-23", NOW));
    assert.ok(empty !== to && empty !== order);
    assert.equal(isError(checkRange("garbage", "garbage", NOW)), from); // from is checked first
  });
});

describe("a cleared field never becomes a range", () => {
  /* The bug: clearing a datetime-local input produced a range anchored at the epoch or year 2000. */
  const floor = utc(2026, 1, 1);
  it("parseUtc gives null, not 0", () => {
    for (const text of ["", " ", "\n"]) {
      assert.equal(parseUtc(text, NOW), null);
      assert.equal(parseUtc(text, NOW, { end: true }), null);
    }
  });
  it("checkRange with a cleared from is always an error", () => {
    for (const from of ["", " "]) for (const to of ["", " ", "now", "2026-11-23", "2026-11-23 12:00", "garbage"]) {
      const r = checkRange(from, to, NOW);
      assert.ok("error" in r && !("from" in r) && !("to" in r), JSON.stringify([from, to, r]));
    }
  });
  it("checkRange with a cleared to ends at now, nowhere else", () => {
    assert.equal(checkRange("now-1h", "", NOW).to, NOW);
    const r = checkRange("now-1h", "   ", NOW);
    assert.ok("error" in r || r.to === NOW, JSON.stringify(r));
  });
  it("no accepted input lands before the supported years", () => {
    for (const [from, to] of [["2026-11-22", ""], ["now-30d", ""], ["2026-01-01", "2026-01-01"], ["now-1w", "now"]]) {
      const r = checkRange(from, to, NOW);
      assert.ok(r.from >= floor && r.to > r.from, JSON.stringify(r));
    }
  });
  it("resolveRange ignores cleared from/to params", () => {
    for (const params of [{ from: "", to: "" }, { from: "", to: "", r: "1h" }, { from: "0", to: "0" }, { from: "1764000000", to: "" }]) {
      const r = resolveRange(params);
      assert.equal(r.preset, params.r ?? "24h", JSON.stringify(params));
      assert.ok(r.from > floor);
    }
  });
});

describe("resolveRange and rangeParams keep the URL contract", () => {
  const F = utc(2026, 11, 20), T = utc(2026, 11, 21);
  const nowS = () => Math.floor(Date.now() / 1000);
  const isPreset = (params, fallback, name, seconds) => {
    const before = nowS();
    const r = fallback === undefined ? resolveRange(params) : resolveRange(params, fallback);
    const after = nowS();
    assert.equal(r.preset, name, JSON.stringify(params));
    assert.ok(r.to >= before + 1 && r.to <= after + 1, "preset ranges end one second past now");
    assert.equal(r.to - r.from, seconds);
  };

  it("presets are unchanged", () => {
    assert.deepEqual(PRESETS, [["15m", 900], ["1h", 3600], ["6h", 21600], ["24h", 86400], ["7d", 604800], ["30d", 2592000]]);
  });
  it("explicit from/to win", () => {
    assert.deepEqual(resolveRange({ from: String(F), to: String(T) }), { from: F, to: T, preset: null });
    assert.deepEqual(resolveRange({ from: String(F), to: String(T), r: "1h" }), { from: F, to: T, preset: null });
    assert.deepEqual(resolveRange({ from: F, to: T }, "7d"), { from: F, to: T, preset: null });
  });
  it("r picks a preset", () => {
    for (const [name, seconds] of PRESETS) isPreset({ r: name }, undefined, name, seconds);
  });
  it("falls back to 24h, or to the caller's fallback", () => {
    isPreset({}, undefined, "24h", DAY);
    isPreset({}, "7d", "7d", 7 * DAY);
    isPreset({ r: "bogus" }, undefined, "24h", DAY);
    isPreset({ r: "custom" }, "1h", "1h", 3600);
  });
  it("an r that names an Object.prototype member is not a preset", () => {
    /* A plain-object lookup finds these, and the range then has from = NaN. */
    for (const r of ["constructor", "toString", "__proto__", "hasOwnProperty"]) isPreset({ r }, undefined, "24h", DAY);
  });
  it("nonsense from/to fall back to the preset", () => {
    const bad = [{ from: "abc", to: "def" }, { from: String(F), to: "abc" }, { from: "abc", to: String(T) }, { from: String(F) }, { to: String(T) },
      { from: String(T), to: String(F) }, { from: String(F), to: String(F) }, { from: "NaN", to: "NaN" }, { from: "-Infinity", to: "Infinity" },
      { from: "2026-11-20", to: "2026-11-21" }];
    for (const params of bad) {
      isPreset({ ...params, r: "6h" }, undefined, "6h", 21600);
      isPreset(params, undefined, "24h", DAY);
    }
  });
  it("rangeParams is the inverse", () => {
    assert.deepEqual(rangeParams({ from: F, to: T, preset: null }), { from: F, to: T });
    assert.deepEqual(rangeParams({ from: F, to: T, preset: "7d" }), { r: "7d" });
    assert.deepEqual(rangeParams(resolveRange({ r: "15m" })), { r: "15m" });
    assert.deepEqual(rangeParams(resolveRange({ from: String(F), to: String(T) })), { from: F, to: T });
  });
  it("survives the hash round trip", () => {
    const hash = buildHash("search", null, { i: "deckhead-decoy", ...checkRange("2026-11-20", "2026-11-20", NOW) });
    assert.equal(hash, `#/search?i=deckhead-decoy&from=${F}&to=${T}`);
    const route = parseHash(hash);
    assert.equal(route.view, "search");
    assert.deepEqual(resolveRange(route.params), { from: F, to: T, preset: null });
    assert.deepEqual(parseHash(buildHash("sources", null, { r: "7d" })).params, { r: "7d" });
    assert.equal(buildHash("overview", null, { from: null, to: "" }), "#/overview");
  });
});

/* The least DOM that dom.js el()/on() and a form control need. Elements are found by tag, type and
   role only; nothing here knows how rangePicker nests them. */
class FakeEl {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.attrs = new Map(); this.children = []; this.parentNode = null; this.listeners = {}; this.text = ""; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  toggleAttribute(k, force = !this.attrs.has(k)) { if (force) this.attrs.set(k, ""); else this.attrs.delete(k); return force; }
  get hidden() { return this.attrs.has("hidden"); }
  set hidden(v) { this.toggleAttribute("hidden", !!v); }
  get type() { return this.attrs.get("type") ?? ""; }
  get textContent() { return this.text + this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this.children = []; this.text = String(v); }
  get value() {
    if (this.dirty !== undefined) return this.dirty;
    if (this.tagName !== "SELECT") return this.attrs.get("value") ?? "";
    const opts = this.children.filter((c) => c.tagName === "OPTION");
    return (opts.find((o) => o.attrs.has("selected")) ?? opts[0])?.value ?? "";
  }
  set value(v) { this.dirty = String(v); }
  append(...kids) { for (const k of kids) { if (k instanceof FakeEl) { k.parentNode = this; this.children.push(k); } else this.text += String(k); } }
  replaceChildren(...kids) { this.children = []; this.text = ""; this.append(...kids); }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  dispatchEvent(ev) {
    ev.target = this;
    for (let n = this; n && !ev.stopped; n = n.parentNode) { ev.currentTarget = n; for (const fn of n.listeners[ev.type] || []) fn(ev); }
    return !ev.defaultPrevented;
  }
  focus() { globalThis.document.activeElement = this; }
  blur() {}
  select() {}
  all(test, out = []) { if (test(this)) out.push(this); for (const c of this.children) c.all(test, out); return out; }
}
const fire = (node, type, init = {}) => node.dispatchEvent({ type, bubbles: true, ...init, defaultPrevented: false, stopped: false,
  preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.stopped = true; } });

describe("rangePicker", () => {
  const F = utc(2026, 11, 20, 8), T = utc(2026, 11, 21, 9, 30);
  let calls;
  beforeEach(() => { globalThis.document = { activeElement: null, createElement: (tag) => new FakeEl(tag) }; calls = []; });

  function build(range = { from: F, to: T, preset: null }) {
    const root = rangePicker(range, (p) => calls.push(p));
    const one = (what, list) => { assert.equal(list.length, 1, `expected one ${what}, found ${list.length}`); return list[0]; };
    const inputs = root.all((n) => n.tagName === "INPUT");
    const buttons = root.all((n) => n.tagName === "BUTTON");
    return {
      root, inputs,
      sel: one("select", root.all((n) => n.tagName === "SELECT")),
      apply: one("Apply button", buttons.length > 1 ? buttons.filter((b) => /apply/i.test(b.textContent)) : buttons),
      err: one("status element", root.all((n) => n.getAttribute("role") === "status")),
      /* The fields show the applied range, which is the only thing that tells From from To here. */
      from: one("From field", inputs.filter((i) => parseUtc(i.value, NOW) === range.from)),
      to: one("To field", inputs.filter((i) => parseUtc(i.value, NOW) === range.to)),
    };
  }
  const shown = (p) => !p.err.hidden && p.err.textContent.trim() !== "";
  const invalid = (node) => node.getAttribute("aria-invalid") === "true";

  it("is a preset select, two text fields, Apply and a status line", () => {
    const p = build();
    const values = p.sel.all((n) => n.tagName === "OPTION").map((o) => o.value);
    assert.deepEqual([...values].sort(), [...PRESETS.map(([name]) => name), "custom"].sort());
    assert.equal(p.sel.value, "custom");
    assert.deepEqual(p.inputs.map((i) => i.type), ["text", "text"]);
    assert.notEqual(p.from, p.to);
    assert.equal(shown(p), false);
    assert.equal(invalid(p.from) || invalid(p.to), false);
    assert.equal(root_has(p.root, (n) => n.type === "datetime-local"), false);
    assert.deepEqual(calls, []);
  });
  const root_has = (root, test) => root.all(test).length > 0;

  it("selects the active preset", () => {
    const root = rangePicker(resolveRange({ r: "6h" }), (p) => calls.push(p));
    assert.equal(root.all((n) => n.tagName === "SELECT")[0].value, "6h");
  });
  it("choosing a preset reports it", () => {
    const p = build();
    p.sel.value = "1h";
    fire(p.sel, "change");
    assert.deepEqual(calls, [{ r: "1h" }]);
  });
  it("choosing custom reports nothing", () => {
    const root = rangePicker(resolveRange({ r: "24h" }), (p) => calls.push(p));
    const sel = root.all((n) => n.tagName === "SELECT")[0];
    sel.value = "custom";
    fire(sel, "change");
    assert.deepEqual(calls, []);
  });
  it("Apply reports a valid range", () => {
    const p = build();
    p.from.value = "2026-11-10 06:00";
    p.to.value = "2026-11-12";
    fire(p.apply, "click");
    assert.deepEqual(calls, [{ from: utc(2026, 11, 10, 6), to: utc(2026, 11, 13) }]);
    assert.equal(shown(p), false);
  });
  it("Enter in either field applies", () => {
    for (const field of ["from", "to"]) {
      calls = [];
      const p = build();
      p.from.value = "2026-11-10";
      p.to.value = "2026-11-10 12:00";
      fire(p[field], "keydown", { key: "Enter" });
      assert.deepEqual(calls, [{ from: utc(2026, 11, 10), to: utc(2026, 11, 10, 12) }], field);
    }
  });
  it("a cleared or unreadable from shows an error and applies nothing", () => {
    for (const text of ["", "garbage", "2026-02-30"]) {
      const p = build();
      p.from.value = text;
      fire(p.apply, "click");
      assert.deepEqual(calls, [], JSON.stringify(text));
      assert.equal(shown(p), true);
      assert.equal(p.err.textContent.trim(), checkRange(text, p.to.value, NOW).error);
      assert.equal(invalid(p.from), true);
      assert.equal(invalid(p.to), false);
    }
  });
  it("an unreadable to marks the to field", () => {
    const p = build();
    p.to.value = "tomorrow";
    fire(p.to, "keydown", { key: "Enter" });
    assert.deepEqual(calls, []);
    assert.equal(shown(p), true);
    assert.equal(invalid(p.to), true);
    assert.equal(invalid(p.from), false);
  });
  it("a to that is not after from shows an error", () => {
    const p = build();
    p.from.value = "2026-11-12";
    p.to.value = "2026-11-11";
    fire(p.apply, "click");
    assert.deepEqual(calls, []);
    assert.equal(shown(p), true);
    assert.equal(invalid(p.from) || invalid(p.to), true);
  });
  it("a corrected value clears the error", () => {
    const p = build();
    p.from.value = "garbage";
    fire(p.apply, "click");
    p.from.value = "2026-11-19";
    fire(p.apply, "click");
    assert.deepEqual(calls, [{ from: utc(2026, 11, 19), to: T }]);
    assert.equal(shown(p), false);
    assert.equal(invalid(p.from) || invalid(p.to), false);
  });
  it("Escape restores the applied values", () => {
    const p = build();
    const before = [p.from.value, p.to.value];
    p.from.value = "garbage";
    p.to.value = "";
    fire(p.apply, "click");
    fire(p.from, "keydown", { key: "Escape" });
    assert.deepEqual([p.from.value, p.to.value], before);
    assert.equal(shown(p), false);
    assert.equal(invalid(p.from) || invalid(p.to), false);
    assert.deepEqual(calls, []);
  });
});
