import * as api from "../api.js";
import { SERIES, legend, sparkline } from "../charts.js";
import { bandChip, button, chip, el, link, panel, setText, table } from "../dom.js";
import { age, analysisStatus, int, outbound, si, time } from "../fmt.js";
import { buildHash } from "../state.js";

const INDEXES = [["deckhead-cowrie", "cowrie", "SSH and telnet"], ["deckhead-decoy", "decoy", "web, LLM API, MCP"], ["deckhead-suricata", "suricata", "network IDS"]];
const STATUS = { ok: ["ok", "chip-st chip-ok"], stale: ["stale", "chip-st chip-warn"], no_data: ["no data", "chip-st chip-none"],
  error: ["error", "chip-st chip-bad"], degraded: ["degraded", "chip-st chip-warn"] };

const statusChip = (s) => chip((STATUS[s] || STATUS.error)[0], (STATUS[s] || STATUS.error)[1]);

function indexPanel([index, lt, what], ov) {
  const d = ov.indexes[index];
  const body = d
    ? [el("div", { class: "kpis" },
        el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "events 24h" }), el("div", { class: "kpi-v", text: si(d.events) })),
        el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "sources" }), el("div", { class: "kpi-v", text: si(d.sources) }))),
      sparkline(d.series, { from: ov.from, to: ov.to, step: ov.interval_s, color: SERIES[lt], label: `${lt} events per 15 minutes, last 24 hours` })]
    : [el("p", { class: "note err", text: ov.errors[index] || "index unavailable" })];
  return panel(lt, { span: "span-4", accent: lt === "decoy" ? "acc-magenta" : lt === "suricata" ? "acc-purple" : "", tag: el("span", { class: "tag", text: what }) }, ...body);
}

/* "not learned yet" is the normal state of a new or quiet sensor, not a fault: the cell says what it waits for. */
function outboundCell(s, minSources) {
  const own = s.own_addresses || [];
  const title = s.outbound
    ? [`own address ${own.join(", ")}`, ...(s.outbound.top_ports || []).map((p) => `port ${p.port}: ${int(p.count)}`)].join(" · ")
    : own.length ? `own address ${own.join(", ")} · Suricata could not be asked for its outbound traffic`
      : `This sensor's address is learned from Suricata once ${int(minSources ?? 25)} different sources have connected to it. Until then its own traffic is still counted under sources.`;
  return el("span", { class: s.outbound ? null : "dim", text: outbound(s.outbound, own.length > 0), title });
}

function fleetPanel(fleet) {
  const rows = fleet.sensors.map((s) => [
    s.sensor + (s.configured ? "" : " (not in SENSOR_IDS)"),
    statusChip(s.status),
    ...["cowrie", "decoy", "suricata"].flatMap((lt) => {
      const t = s.log_types[lt] || { status: "error" };
      return [el("span", { class: "chips" }, statusChip(t.status), el("span", { class: "dim", text: t.age_s != null ? age(t.age_s) + " ago" : "" })), `${int(t.events_1h ?? 0)} / ${int(t.events_24h ?? 0)}`];
    }),
    outboundCell(s, fleet.own_min_sources),
  ]);
  const bad = fleet.sensors.filter((s) => s.status !== "ok").length;
  return panel("Fleet health", { span: "span-12", accent: bad ? "acc-yellow" : "acc-green", tag: el("span", { class: "tag", text: `${fleet.sensors.length} sensors · ${bad} need attention` }) },
    table(["sensor", "status", "cowrie last", { label: "1h / 24h", r: true }, "decoy last", { label: "1h / 24h", r: true }, "suricata last", { label: "1h / 24h", r: true },
      "outbound 24h"], rows, { empty: "no sensors configured and no events seen" }),
    el("p", { class: "note", text: `A log type is stale after ${age(fleet.stale_after_s)} without events; "no data" means nothing in the last ${age(fleet.lookback_s)}.` }),
    el("p", { class: "note", text: "Outbound is what the sensor itself sent (Suricata events with its own address as the source) and the destination ports it went to most: normally DNS (53), log shipping (443) and time (123). It is not counted under sources; anything else here deserves a look in Search." }));
}

function topSources(src) {
  const rows = src.sources.slice(0, 8).map((s) => [
    link(buildHash("sources", s.src_ip, { r: "24h" }), s.src_ip), String(s.score), bandChip(s.band), int(s.events),
    s.signals.slice(0, 3).map((x) => x.id).join(", ") || "—",
  ]);
  return panel("Top-scored sources", { span: "span-8", accent: "acc-magenta", tag: link("#/sources", "all sources", { class: "tag" }) },
    table(["source", { label: "score", r: true }, "band", { label: "events", r: true }, { label: "leading signals", wrap: true }], rows, { empty: "no sources in the last 24 hours" }));
}

/* ---- signals: what deserves a look first, and the model's reading of it ----
   Titles, facts and every word of the analysis are text. A pivot is built here from a view name and
   parameters the server chose; nothing the model wrote becomes a link or a query. */
const SEVERITY = { high: "chip-st chip-bad", medium: "chip-st chip-warn", low: "chip-st chip-none" };
const CONFIDENCE = { high: "chip-ok", medium: "chip-warn", low: "chip-none" };
const PIVOT_VIEWS = ["search", "sources", "tripwires", "hunts", "map"];

function pivotLink(p) {
  if (!p || !PIVOT_VIEWS.includes(p.view)) return null;
  return link(buildHash(p.view, p.arg || null, p.params || {}), String(p.label || p.view), { class: "tag" });
}

/* Which findings the analyst opened. Kept here because the panel is rebuilt whenever its data changes
   (the analysis ages every minute): a rebuild must not close what is being read. */
const opened = new Set();

function finding(f, analysed) {
  const a = f.analysis;
  const reading = a
    ? [el("h3", { text: "what it likely means" }),
      el("p", { class: "prose", text: a.meaning }),
      el("h3", { text: "next steps" }),
      el("ol", { class: "steps" }, (a.next_steps || []).map((s) => el("li", { text: s })))]
    : analysed ? [el("p", { class: "note", text: "The last analysis did not cover this finding; the next one will be asked to." })] : [];
  const links = [...(f.pivots || []).map(pivotLink), ...((a && a.hunts) || []).map((h) => link(buildHash("hunts", h), "hunt: " + h, { class: "tag" }))].filter(Boolean);
  // closed, a row says what the finding is and the first thing to know about it
  const facts = f.facts || [];
  const gist = a ? a.meaning : facts.slice(0, 2).map((x) => `${x.label} ${x.value}`).join(" · ");
  const d = el("details", { class: "finding sev-" + (SEVERITY[f.severity] ? f.severity : "low") },
    el("summary", { class: "finding-h" },
      chip(f.severity, SEVERITY[f.severity] || SEVERITY.low),
      el("span", { class: "finding-t", text: f.title }),
      el("span", { class: "finding-g", text: gist }),
      a ? chip("confidence " + a.confidence, "chip-st " + (CONFIDENCE[a.confidence] || "chip-none")) : null),
    el("div", { class: "finding-b" },
      el("dl", { class: "facts" }, facts.flatMap((x) => [el("dt", { text: x.label }), el("dd", { text: x.value, title: x.value })])),
      ...reading,
      links.length ? el("div", { class: "chips" }, links) : null));
  d.open = opened.has(f.id);
  d.addEventListener("toggle", () => (d.open ? opened.add(f.id) : opened.delete(f.id)));
  return el("li", {}, d);
}

function signalsPanel(brief, ctx) {
  const a = brief.analysis || {};
  const act = a.enabled
    ? button(a.running ? "analysing…" : "analyse now", async (ev) => {
        ev.currentTarget.disabled = true;
        try { await api.post("/api/v1/brief/analyse", {}); } catch (e) { ev.currentTarget.title = e.message; }
        if (ctx.alive()) ctx.refreshIn(1500);
      }, { class: "btn btn-mini", disabled: a.running || a.retry_after_s > 0, title: a.retry_after_s > 0 ? `available again in ${age(a.retry_after_s)}` : "send the findings below to the model now" })
    : null;
  const more = brief.total > brief.findings.length ? ` · ${brief.total - brief.findings.length} more not shown` : "";
  const errors = Object.entries(brief.errors || {}).map(([k, v]) => `${k}: ${v}`);
  for (const id of opened) if (!brief.findings.some((f) => f.id === id)) opened.delete(id);  // a finding that is gone
  const list = el("ol", { class: "findings" }, brief.findings.map((f) => finding(f, a.generated_at != null)));
  const setAll = (open) => () => { for (const d of list.querySelectorAll("details")) d.open = open; };
  return panel("Signals", { span: "span-12", accent: brief.findings.some((f) => f.severity === "high") ? "acc-magenta" : "acc-green",
    tag: el("span", { class: "chips" }, el("span", { class: "tag", text: analysisStatus(a) }), act) },
    // the summary, stacked over the list
    a.headline || a.assessment
      ? el("div", { class: "summary" },
        a.headline ? el("p", { class: "headline", text: a.headline }) : null,
        a.assessment ? el("p", { class: "prose", text: a.assessment }) : null)
      : null,
    a.error ? el("p", { class: "note err", text: `Last analysis failed: ${a.error.message}. The findings below do not depend on it.` }) : null,
    brief.findings.length
      ? [el("div", { class: "findings-h" },
        el("span", { class: "note", text: `${brief.findings.length} finding${brief.findings.length === 1 ? "" : "s"}${more} · select one to open it` }),
        el("span", { class: "chips" }, button("expand all", setAll(true), { class: "btn btn-mini" }), button("collapse all", setAll(false), { class: "btn btn-mini" }))),
      list]
      : el("div", { class: "empty", text: "nothing stands out in the last 24 hours" }),
    errors.length ? el("p", { class: "note err", text: "Some of the data could not be read, so findings may be missing: " + errors.join("; ") }) : null,
    el("p", { class: "note", text: "Findings are computed by the console from the last 24 hours and ranked: sensor faults and bait uses first, then agent-like sources, shared SSH fingerprints and surges. "
      + (a.enabled ? "The reading and next steps are written by a language model from those facts: treat them as a colleague's first impression, and check the evidence behind each link." : "") }));
}

/* Replace only the panels whose data changed, in place. A panel that did not change keeps its nodes,
   so a refresh with nothing new repaints nothing and one with news never blanks the page. */
function patch(grid, items) {
  items.forEach(([key, build], i) => {
    const old = grid.children[i];
    if (old && old._key === key) return;
    const node = build();
    node._key = key;
    if (old) old.replaceWith(node);
    else grid.append(node);
  });
}

export async function render(root, _route, ctx) {
  const live = ctx.refresh && root.firstElementChild && root.firstElementChild._view === "overview" ? root.firstElementChild : null;
  if (!live) root.replaceChildren(el("div", { class: "empty", text: "loading overview…" }));
  const [ov, fleet, src, brief] = await Promise.all([api.get("/api/v1/overview"), api.get("/api/v1/fleet"), api.get("/api/v1/sources", { limit: 25 }),
    // the signals are an addition: if they cannot be had, the rest of the Overview still is
    api.get("/api/v1/brief").catch((e) => ({ findings: [], total: 0, errors: { signals: e.message }, analysis: null }))]);
  if (!ctx.alive()) return;
  const strong = src.sources.filter((s) => s.band === "strong" || s.band === "likely").length;
  const served = ov.bait_served || {};
  const trip = () => panel("Tripwires", { span: "span-4", accent: "acc-yellow", tag: link("#/tripwires", "open", { class: "tag" }) },
    el("div", { class: "kpis" },
      el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "bait served 24h" }), el("div", { class: "kpi-v", text: si(served.events) })),
      el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "sources served" }), el("div", { class: "kpi-v", text: si(served.sources) })),
      el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "bait hits 24h" }), el("div", { class: "kpi-v", text: si(ov.tripwire_hits) })),
      el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "likely or strong" }), el("div", { class: "kpi-v", text: int(strong) }))),
    el("p", { class: "note", text: "Decoy responses that put bait in front of a visitor and the distinct sources that received one; decoy events that carried a bait token back (SSH uses are listed under Tripwires); sources among the ranked set that scored likely or above." }),
    legend(["cowrie", "decoy", "suricata"]));
  const grid = live || el("div", { class: "grid" });
  grid._view = "overview";
  const top = src.sources.slice(0, 8);
  const an = brief.analysis || {};
  patch(grid, [
    // age and countdown tick every refresh; rebuilt only when they change what is shown
    [JSON.stringify([brief.findings, brief.errors, brief.total, { ...an, age_s: Math.floor((an.age_s || 0) / 60), retry_after_s: an.retry_after_s > 0 }]), () => signalsPanel(brief, ctx)],
    ...INDEXES.map((i) => [JSON.stringify([ov.indexes[i[0]], ov.errors[i[0]]]), () => indexPanel(i, ov)]),
    [JSON.stringify(top), () => topSources(src)],
    [JSON.stringify([served, ov.tripwire_hits, strong]), () => trip()],
    [JSON.stringify(fleet), () => fleetPanel(fleet)],
  ]);
  const stamp = "updated " + time(Date.now() / 1000) + " UTC · refreshes every minute while visible";
  if (live) setText(root.lastElementChild, stamp);
  else root.replaceChildren(grid, el("p", { class: "note", text: stamp }));
  ctx.refreshIn(an.running ? 5000 : 60000);  // a running analysis is picked up as soon as it lands
}
