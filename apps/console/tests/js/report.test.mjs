/* The Report view's one-line renderings. Node built-ins only: node --test apps/console/tests/js/ */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { baitText, detailText } from "../../app/static/js/views/report.js";

describe("the daily report's cells", () => {
  it("puts a signal's numbers on one line", () => {
    assert.equal(detailText({ cycles: 5, pauses: { n: 4, median: 22.004 }, stacks: ["python-httpx", "undici"] }), "cycles 5 · pauses n=4, median 22 · stacks python-httpx, undici");
    assert.equal(detailText({ serve_to_use_s: { n: 1 } }), "serve to use s n=1");
    assert.equal(detailText({}), "");
    assert.equal(detailText(null), "");
  });
  it("says what bait a source used and where it carried it", () => {
    assert.equal(baitText(null), "—");
    assert.equal(baitText({ uses: 3, kinds: { canary_fetch: 1, credential_use: 2 }, pivots: ["web->ssh"], fastest_serve_to_use_s: 23.6 }), "canary_fetch 1, credential_use 2 · web->ssh · 23.6 s");
    assert.equal(baitText({ uses: 1, kinds: { nonce_echo: 1 }, pivots: [], fastest_serve_to_use_s: null }), "nonce_echo 1");
  });
});
