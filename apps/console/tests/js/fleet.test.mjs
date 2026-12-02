/* The fleet table's "outbound" cell. Node built-ins only: node --test apps/console/tests/js/ */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { analysisStatus, offset, outbound } from "../../app/static/js/fmt.js";

describe("a sensor's own outbound traffic in one cell", () => {
  it("shows the events and the busiest destination ports", () => {
    assert.equal(outbound({ events_24h: 31856, top_ports: [{ port: 53, count: 15936 }, { port: 443, count: 13423 }, { port: 123, count: 2497 }] }), "31,856 · :53 :443 :123");
    assert.equal(outbound({ events_24h: 3, top_ports: [{ port: 6667, count: 3 }] }), "3 · :6667");
  });
  it("keeps 'none today' apart from 'not measured'", () => {
    assert.equal(outbound({ events_24h: 0, top_ports: [] }), "0");
    assert.equal(outbound(null), "—");
    assert.equal(outbound(undefined), "—");
  });
  it("says so when the sensor's address has not been learned yet, which is not a failure", () => {
    assert.equal(outbound(null, false), "not learned yet");
    assert.equal(outbound(null, true), "—"); // the address is known and Suricata could not be asked
    assert.equal(outbound({ events_24h: 4, top_ports: [] }, false), "4");
  });
  it("renders a partial answer", () => {
    assert.equal(outbound({}), "0");
    assert.equal(outbound({ events_24h: 12 }), "12");
  });
});

describe("time relative to a bait use", () => {
  it("signs the offset and keeps the unit of the plain duration", () => {
    assert.equal(offset(-2.314), "\u22122.31 s");
    assert.equal(offset(4), "+4.00 s");
    assert.equal(offset(0.25), "+250 ms");
    assert.equal(offset(-45.5), "\u221245.5 s");
    assert.equal(offset(0), "0");
    assert.equal(offset(null), "—");
  });
});

describe("the state of the signals' analysis in one line", () => {
  it("says why there is none", () => {
    assert.equal(analysisStatus(null), "analysis off: no model endpoint is configured");
    assert.equal(analysisStatus({ enabled: false, problem: "analysis is off: ANALYST_API_KEY not set" }), "analysis is off: ANALYST_API_KEY not set");
    assert.equal(analysisStatus({ enabled: true, model: "coder" }), "not analysed yet · coder");
    assert.equal(analysisStatus({ enabled: true, model: "coder", error: { message: "x" } }), "analysis failed · coder");
  });
  it("says how old it is and what wrote it", () => {
    assert.equal(analysisStatus({ enabled: true, model: "coder", generated_at: 1, age_s: 720, duration_s: 41.2 }), "analysed 12m ago in 41.2 s · coder");
    assert.equal(analysisStatus({ enabled: true, running: true, model: "coder" }), "analysing… · coder");
    assert.equal(analysisStatus({ enabled: true, running: true, generated_at: 1, age_s: 2000 }), "analysing again…");
  });
});
