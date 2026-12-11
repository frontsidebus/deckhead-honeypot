import { eventAnalyser } from "../analysis.js";
import * as api from "../api.js";
import { SERIES, histogram } from "../charts.js";
import { button, chip, el, link, logTypeChip, panel, table } from "../dom.js";
import { int } from "../fmt.js";
import { buildHash, navigate, rangeParams, rangePicker, resolveRange } from "../state.js";
import { exportButtons, hitsTable } from "../table.js";
import { addFilter, indexes, pager } from "./search.js";

async function list(root, ctx) {
  root.replaceChildren(el("div", { class: "empty", text: "loading hunts…" }));
  const d = await api.get("/api/v1/hunts");
  if (!ctx.alive()) return;
  const items = d.hunts.map((h) => el("div", { class: "hunt" },
    el("div", {},
      el("p", { class: "hunt-t" }, link(buildHash("hunts", h.id), h.title)),
      el("p", { class: "prose", text: h.description }),
      el("div", { class: "chips" }, logTypeChip(h.index.replace("deckhead-", "")), chip("window " + h.window), h.signal ? chip("signal " + h.signal) : null,
        h.group_by.length ? chip("groups by " + h.group_by.join(" › ")) : null),
      el("p", { class: "hunt-q", text: h.query })),
    button("Run", () => navigate("hunts", h.id), { class: "btn btn-go", "aria-label": "run " + h.title })));
  root.replaceChildren(panel("Hunts", { accent: "acc-green", tag: el("span", { class: "tag", text: `${d.hunts.length} saved` }) },
    el("p", { class: "prose", text: "Saved queries from detections/hunts. Each one names where the idea came from and how it can be wrong. Hunts are read from disk on the server; to add one, add a YAML file." }),
    ...items, d.errors.map((e) => el("p", { class: "note err", text: `${e.file}: ${e.error}` })),
    items.length ? null : el("div", { class: "empty", text: "no hunts found in HUNTS_DIR" })));
}

async function run(root, route, ctx) {
  const id = route.arg, p = route.params;
  const explicit = p.r || p.from;
  const offset = Math.max(0, Number(p.p) || 0);
  root.replaceChildren(el("div", { class: "empty", text: "running hunt…" }));
  const range = explicit ? resolveRange(p) : null;
  // the index catalogue says whether a model is configured; a hunt runs without it
  const [d, cat] = await Promise.all([
    api.post("/api/v1/hunts/run", { id, ...(range ? { from: range.from, to: range.to } : {}), limit: 100, offset }),
    indexes().catch(() => null)]);
  if (!ctx.alive()) return;
  const h = d.hunt, lt = h.index.replace("deckhead-", "");
  const shown = range || { from: d.from, to: d.to, preset: h.window };
  const go = (patch) => navigate("hunts", id, { ...(range ? rangeParams(range) : {}), p: offset || null, ...patch });
  const inSearch = (q) => buildHash("search", null, { i: h.index, q, from: d.from, to: d.to, c: h.columns.filter((c) => !c.startsWith("_")).join(",") });
  const head = panel(h.title, { accent: "acc-green", tag: link("#/hunts", "‹ all hunts", { class: "tag" }) },
    el("p", { class: "prose", text: h.description }),
    el("p", { class: "hunt-q", text: h.query }),
    el("div", { class: "toolbar" }, rangePicker(shown, (rp) => go({ r: null, from: null, to: null, ...rp, p: null })),
      link(inSearch(h.query), "open in search", { class: "btn" })),
    el("h3", { text: "Known false positives" }),
    el("ul", { class: "refs" }, h.false_positives.map((f) => el("li", { text: f }))),
    el("h3", { text: "References" }),
    el("ul", { class: "refs" }, h.references.map((r) => el("li", {}, link(r, r)))));
  const groups = d.groups ? panel("Groups: " + h.group_by.join(" › "), { accent: "acc-purple" },
    table([h.group_by[0], { label: "events", r: true }, { label: h.group_by[1] || "", wrap: true }],
      d.groups.map((g) => [
        link(inSearch(addFilter(h.query, h.group_by[0], g.value, false)), String(g.value)), int(g.count),
        el("span", { class: "chips" }, g.sub.map((s) => chip(`${s.value} · ${int(s.count)}`))),
      ]), { empty: "no groups" })) : null;
  root.replaceChildren(head, el("div", { class: "stack" },
    panel("Matches over time", { tag: el("span", { class: "tag", text: `${int(d.count)} events · ${d.took_ms ?? "?"} ms` }) },
      histogram(d.histogram.buckets, { from: d.from, to: d.to, step: d.histogram.interval_s, color: SERIES[lt], onZoom: (a, b) => go({ r: null, from: a, to: b, p: null }) })),
    groups,
    panel("Matches", { accent: "acc-magenta", tag: el("span", { class: "toolbar" }, ...exportButtons(() => d.hits, () => h.columns, "hunt-" + h.id)) },
      pager(d.count, d.offset, d.limit, 10000, (o) => go({ p: o || null })),
      hitsTable(d.hits, h.columns, { empty: "no events match this hunt in this range", analyse: eventAnalyser(h.index, cat && cat.analysis) }))));
}

export async function render(root, route, ctx) {
  await (route.arg ? run(root, route, ctx) : list(root, ctx));
}
