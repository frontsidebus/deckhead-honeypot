/* What the browser posts for "analyse this event", and the line that says what was sent.
   Node built-ins only: node --test apps/console/tests/js/ */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { eventAnalyser, sentNote } from "../../app/static/js/analysis.js";

describe("analyse this event", () => {
  it("is off, and says why, without a model", () => {
    assert.equal(eventAnalyser("deckhead-decoy", null).enabled, false);
    assert.equal(eventAnalyser("deckhead-decoy", { enabled: false, problem: "analysis is off: ANALYST_MODEL not set" }).why, "analysis is off: ANALYST_MODEL not set");
    assert.equal(eventAnalyser("deckhead-decoy", { enabled: true }).enabled, true);
  });
  it("posts the hit without the fields the console added to it", async () => {
    const calls = [];
    globalThis.fetch = async (path, init) => { calls.push([path, JSON.parse(init.body)]); return { ok: true, status: 200, redirected: false, json: async () => ({ summary: "s" }) }; };
    const hit = { timestamp: "2026-11-22T10:00:00Z", src_ip: "198.51.100.7", _index: "deckhead-decoy", _bait: ["x"], http: { request: { method: "GET", _x: 1 } } };
    assert.deepEqual(await eventAnalyser("deckhead-decoy", { enabled: true }).run(hit), { summary: "s" });
    assert.deepEqual(calls, [["/api/v1/events/analyse", { index: "deckhead-decoy", event: { timestamp: "2026-11-22T10:00:00Z", src_ip: "198.51.100.7", http: { request: { method: "GET" } } } }]]);
  });
  it("says what was sent", () => {
    assert.equal(sentNote({ model: "coder", duration_s: 12.3, sent: { fields: 80, fields_total: 93, before: 8, after: 1 } }),
      "coder · 12.3 s · sent 80 of 93 fields and 9 surrounding events of the same source · bait secrets and sensor addresses withheld");
    assert.equal(sentNote({ model: "coder", sent: { fields: 1, fields_total: 1, before: 0, after: 0 } }), "coder · sent 1 field · bait secrets and sensor addresses withheld");
  });
});
