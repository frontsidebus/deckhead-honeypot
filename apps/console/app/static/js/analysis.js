/* The model's reading of one event, asked for with a button in the event's detail.
   Every word of a reading is text. A hunt it names becomes a link only by its id, which the server
   checked against the hunts on disk; nothing else the model wrote is ever a link or a query. */

import * as api from "./api.js";
import { button, chip, el, link } from "./dom.js";
import { secs } from "./fmt.js";
import { buildHash } from "./state.js";

const ACTOR = { scanner: "scanner", bot: "bot or script", human: "human", ai_agent: "AI agent", unclear: "actor unclear" };
const ACTOR_CLASS = { ai_agent: "chip-bad", human: "chip-warn" };
const CONFIDENCE = { high: "chip-ok", medium: "chip-warn", low: "chip-none" };
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

/* What a view hands the hits table: whether a model is configured (`analysis` of /api/v1/indexes)
   and how to ask it about a hit of `index`. */
export function eventAnalyser(index, analysis) {
  const a = analysis || {};
  return {
    enabled: !!a.enabled,
    why: a.problem || "analysis off: no model endpoint is configured",
    run: (hit) => api.post("/api/v1/events/analyse", { index, event: JSON.parse(JSON.stringify(hit, (k, v) => (k.startsWith("_") ? undefined : v))) }),
  };
}

export function sentNote(r) {
  const s = r.sent || {};
  const around = (s.before || 0) + (s.after || 0);
  const fields = s.fields < s.fields_total ? `${s.fields} of ${plural(s.fields_total, "field")}` : plural(s.fields || 0, "field");
  return `${r.model || "model"}${r.duration_s != null ? " · " + secs(r.duration_s) : ""} · sent ${fields}` +
    (around ? ` and ${plural(around, "surrounding event")} of the same source` : "") + " · bait secrets and sensor addresses withheld";
}

function reading(r) {
  return [
    el("div", { class: "chips" },
      chip(ACTOR[r.actor] || ACTOR.unclear, "chip-st " + (ACTOR_CLASS[r.actor] || "chip-none")),
      chip("confidence " + r.confidence, "chip-st " + (CONFIDENCE[r.confidence] || "chip-none")),
      (r.hunts || []).map((h) => link(buildHash("hunts", h), "hunt: " + h, { class: "tag" }))),
    el("p", { class: "prose", text: r.summary }),
    el("h3", { text: "next steps" }),
    el("ol", { class: "steps" }, (r.next_steps || []).map((s) => el("li", { text: s }))),
    el("p", { class: "note", text: sentNote(r) }),
  ];
}

/* A reading stays with its hit while the page shows it, so closing and reopening a row asks nothing. */
const done = new WeakMap();

export function eventReading(hit, analyser) {
  const out = el("div", { class: "reading-b", role: "status", "aria-live": "polite" });
  const ask = button("analyse this event", async () => {
    ask.disabled = true;
    ask.textContent = "analysing…";
    out.replaceChildren(el("p", { class: "note", text: "waiting for the model; a local one can take a minute" }));
    try {
      const r = await analyser.run(hit);
      done.set(hit, r);
      out.replaceChildren(...reading(r));
      ask.hidden = true;
    } catch (e) {
      out.replaceChildren(el("p", { class: "note err", text: e.message }));
      ask.disabled = false;
      ask.textContent = "analyse again";
    }
  }, { class: "btn btn-mini", disabled: !analyser.enabled, title: analyser.enabled ? "send this event, and what its source did around it, to the model" : analyser.why });
  const box = el("div", { class: "reading" }, ask, out);
  if (done.has(hit)) { ask.hidden = true; out.replaceChildren(...reading(done.get(hit))); }
  return box;
}
