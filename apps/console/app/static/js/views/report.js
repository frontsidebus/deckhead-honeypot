/* The daily report: one UTC day's agent-likely sources as they may be shared (report.py decides
   what is in it). This page is the human-readable form; the Markdown the buttons hand out is the
   same report for a reader that is a program. Everything here is text: the server's Markdown is
   never rendered, only copied or downloaded. */

import * as api from "../api.js";
import { bandChip, button, chip, el, link, on, panel, table } from "../dom.js";
import { int, time } from "../fmt.js";
import { buildHash, navigate } from "../state.js";
import { download } from "../table.js";

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const shift = (date, days) => new Date(Date.parse(date + "T00:00:00Z") + days * 86400000).toISOString().slice(0, 10);
const plural = (n, word) => `${int(n)} ${word}${n === 1 ? "" : "s"}`;

/* A signal's numbers on one line: "cycles 5 · pauses n=4, median 22" */
export function detailText(detail) {
  return Object.entries(detail || {}).map(([k, v]) => {
    const name = k.replaceAll("_", " ");
    if (Array.isArray(v)) return `${name} ${v.join(", ")}`;
    if (v && typeof v === "object") return `${name} n=${v.n}` + (typeof v.median === "number" ? `, median ${Math.round(v.median * 100) / 100}` : "");
    return `${name} ${v}`;
  }).join(" · ");
}

export function baitText(b) {
  if (!b) return "—";
  const kinds = Object.entries(b.kinds).map(([k, n]) => `${k} ${n}`).join(", ");
  return kinds + (b.pivots.length ? ` · ${b.pivots.join(", ")}` : "") + (b.fastest_serve_to_use_s != null ? ` · ${b.fastest_serve_to_use_s} s` : "");
}

function dayPicker(r, today) {
  const input = el("input", { type: "text", value: r.date, "aria-label": "Report day (UTC), YYYY-MM-DD", placeholder: "YYYY-MM-DD", maxlength: "10", autocomplete: "off", spellcheck: "false" });
  const go = (d) => navigate("report", d);
  const apply = () => { if (DAY.test(input.value.trim())) go(input.value.trim()); else input.setAttribute("aria-invalid", "true"); };
  on(input, "keydown", (e) => { if (e.key === "Enter") apply(); });
  on(input, "input", () => input.removeAttribute("aria-invalid"));
  return el("div", { class: "fld", role: "group", "aria-label": "Report day" }, el("span", { "aria-hidden": "true", text: "Day (UTC)" }),
    el("span", { class: "toolbar" },
      button("‹ previous", () => go(shift(r.date, -1))), input, button("Show", apply, { class: "btn btn-go" }),
      button("next ›", () => go(shift(r.date, 1)), { disabled: r.date >= today })));
}

function sourcesPanel(r) {
  const rows = r.sources.map((s) => [
    link(buildHash("sources", s.src_ip, { from: r.from, to: r.to }), s.src_ip),
    [s.country, s.asn != null ? "AS" + s.asn : null, s.network].filter(Boolean).join(" · ") || "—",
    String(s.score), bandChip(s.band), s.surfaces.join(", ") || "—", baitText(s.bait),
    el("span", { class: "chips" }, s.signals.map((g) => el("span", { class: "chip", text: g.title, title: detailText(g.detail) || g.id }))),
  ]);
  const more = r.not_listed ? ` · ${r.not_listed} more not listed` : "";
  return panel("Sources", { accent: "acc-magenta", tag: el("span", { class: "tag", text: `${plural(r.listed, "source")} scored ${r.bands.join(" or ")}${more}` }) },
    table(["source", { label: "network", wrap: true }, { label: "score", r: true }, "band", { label: "surfaces", wrap: true }, { label: "bait used", wrap: true }, { label: "signals", wrap: true }],
      rows, { empty: `no source scored ${r.bands.join(" or ")} on this day` }));
}

function behavioursPanel(r) {
  return panel("Behaviours and how to detect them", { accent: "acc-green", tag: el("span", { class: "tag", text: plural(r.behaviours.length, "behaviour") }) },
    r.behaviours.length
      ? el("ol", { class: "findings" }, r.behaviours.map((b) => el("li", {}, el("details", { class: "finding" },
        el("summary", { class: "finding-h" }, chip(b.class), el("span", { class: "finding-t", text: b.title }),
          el("span", { class: "finding-g", text: b.description }), chip(plural(b.sources, "source"))),
        el("div", { class: "finding-b" },
          el("h3", { text: "what it is" }), el("p", { class: "prose", text: b.description }),
          el("h3", { text: "how to look for it in your own logs" }), el("p", { class: "prose", text: b.detect }))))))
      : el("div", { class: "empty", text: "no listed source fired a signal" }));
}

function fingerprintsPanel(r, kinds) {
  return panel("Client fingerprints", { accent: "acc-purple", tag: el("span", { class: "tag", text: "shared by the most sources first" }) },
    table(["kind", { label: "value", wrap: true }, { label: "sources", r: true }, "strongest"],
      r.fingerprints.map((f) => [kinds[f.kind] || f.kind, f.value, int(f.sources), bandChip(f.strongest_band)]),
      { empty: "none recorded for the listed sources" }));
}

const KINDS = { ja4: "TLS client (JA4)", ja3: "TLS client (JA3)", hassh: "SSH client (HASSH)", ssh_client: "SSH client banner",
  user_agent: "HTTP user agent", mcp_client: "MCP client", llm_model: "LLM model asked for" };

export async function render(root, route, ctx) {
  if (!ctx.refresh) root.replaceChildren(el("div", { class: "empty", text: "building the report…" }));
  const r = await api.get("/api/v1/report", { date: route.arg && DAY.test(route.arg) ? route.arg : null });
  if (!ctx.alive()) return;
  const today = new Date().toISOString().slice(0, 10);
  const name = `deckhead-report-${r.date}`;
  const copied = el("span", { class: "note", role: "status", "aria-live": "polite" });
  const copy = async () => {
    try { await navigator.clipboard.writeText(r.markdown); copied.textContent = "copied"; } catch { copied.textContent = "copying was refused: use the download"; }
  };
  const { markdown, ...data } = r;
  const t = r.totals;
  const head = panel("Daily report", { tag: el("span", { class: "tag", text: r.complete ? `${r.date} · generated ${time(r.generated_at)}` : `${r.date} · day not over yet` }) },
    el("p", { class: "prose", text: "One UTC day's sources that behaved like AI-agent-driven attackers, with the behaviours and client fingerprints seen and how to look for each in other logs. It is written to be shared: it names no sensor, no bait and nothing typed at a decoy. The Markdown is the same report for an agent to read." }),
    el("div", { class: "toolbar" }, dayPicker(r, today),
      button("copy Markdown", copy, { title: "the whole report as Markdown, to paste to an agent" }),
      button("Markdown", () => download(name + ".md", "text/markdown", markdown), { title: "download the report as Markdown" }),
      button("JSON", () => download(name + ".json", "application/json", JSON.stringify(data, null, 2) + "\n"), { title: "download the report as JSON" }),
      copied),
    el("div", { class: "chips report-stats" },
      chip(plural(r.scope.sensors, "sensor")),
      Object.entries(t.events).map(([k, v]) => chip(`${k} ${int(v)} events`)),
      chip(`${int(t.ranked)} sources scored`),
      Object.entries(t.by_band).map(([b, n]) => chip(`${b} ${int(n)}`))),
    Object.entries(r.errors).map(([k, v]) => el("p", { class: "note err", text: `${k}: ${v}` })));
  const limits = panel("Limits and what is left out", {},
    el("h3", { text: "read it with these in mind" }), el("ul", { class: "refs" }, r.caveats.map((c) => el("li", { text: c }))),
    el("h3", { text: "not in the report" }), el("ul", { class: "refs" }, r.withheld.map((w) => el("li", { text: w }))),
    r.geo ? el("p", { class: "note" }, "Countries and networks: ", link(r.geo.url, r.geo.attribution)) : null);
  root.replaceChildren(head, el("div", { class: "stack" }, sourcesPanel(r), behavioursPanel(r), fingerprintsPanel(r, KINDS), limits));
  if (!r.complete) ctx.refreshIn(60000);
}
