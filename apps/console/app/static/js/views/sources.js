import * as api from "../api.js";
import { gapHistogram, legend, swimlanes } from "../charts.js";
import { bandChip, button, chip, el, link, logTypeChip, meter, on, panel, table } from "../dom.js";
import { int, secs, time } from "../fmt.js";
import { buildHash, navigate, rangeParams, rangePicker, resolveRange } from "../state.js";

const CLASS_COLOR = { bait: "#ff2a6d", behaviour: "#00f0ff", fingerprint: "#b026ff", timing: "#8a8aa8" };

function list(root, route, ctx, range) {
  const head = panel("Sources", { accent: "acc-magenta" },
    el("div", { class: "toolbar" }, rangePicker(range, (rp) => navigate("sources", null, rp)),
      el("label", { class: "fld grow" }, "Open address", (() => {
        const input = el("input", { type: "text", placeholder: "198.51.100.7", inputmode: "text", maxlength: "45" });
        on(input, "keydown", (e) => { if (e.key === "Enter" && input.value.trim()) navigate("sources", input.value.trim(), rangeParams(range)); });
        return input;
      })())),
    el("p", { class: "prose", text: "Agent-likelihood is an additive score from 0 to 100. Every point belongs to a named signal with its evidence; no single trait is conclusive, so weak signal classes are capped and the higher bands need a combination. Open a source to see why it scored." }));
  const body = el("div", { class: "empty", text: "ranking sources…" });
  root.replaceChildren(head, el("div", { class: "stack" }, body));
  return api.get("/api/v1/sources", { from: range.from, to: range.to, limit: 50 }).then((d) => {
    if (!ctx.alive()) return;
    const rows = d.sources.map((s) => {
      const open = buildHash("sources", s.src_ip, rangeParams(range));
      return [
        link(open, s.src_ip), el("strong", { text: String(s.score) }), bandChip(s.band), int(s.events) + (s.sampled ? " *" : ""),
        el("span", { class: "chips" }, Object.keys(s.events_by_log_type).sort().map(logTypeChip)),
        s.sensors.join(", "), s.protocols.join(", "),
        el("span", { class: "chips" }, s.signals.slice(0, 6).map((x) => chip(`${x.id} +${x.points}`)), s.signals.length > 6 ? chip(`+${s.signals.length - 6} more`) : null),
        time(s.last_seen),
      ];
    });
    const t = table(["source", { label: "score", r: true }, "band", { label: "events", r: true }, "log types", { label: "sensors", wrap: true },
      { label: "protocols", wrap: true }, { label: "signals", wrap: true }, "last seen"], rows, { empty: "no sources in this range" });
    const notes = [
      `${d.sources.length} sources ranked: the busiest plus every source that touched bait. * scored on a sample of the first events in range.`,
      d.bait_resolution ? null : "Bait resolution is off (BAIT_SEED or SENSOR_IDS not set): SSH credential reuse and hallucinated tokens cannot be detected.",
      ...Object.entries(d.errors).map(([i, m]) => `${i}: ${m}`),
    ].filter(Boolean);
    body.replaceWith(panel("Ranked by agent-likelihood", { tag: el("span", { class: "tag", text: `${time(d.from)} → ${time(d.to)} UTC` }) }, t,
      notes.map((n) => el("p", { class: "note", text: n }))));
  });
}

function signalRow(s) {
  const pts = `+${s.points}` + (s.points !== s.weight ? ` / ${s.weight}` : "");
  const detail = Object.entries(s.detail || {}).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ");
  return el("div", { class: "sig" },
    el("div", { class: "sig-h" },
      el("div", {}, el("span", { class: "sig-t", text: s.title + " " }), el("span", { class: "cls", text: s.class + (s.capped ? " · capped" : "") })),
      meter(s.points / 35, { capped: s.capped, color: CLASS_COLOR[s.class] }),
      el("div", { class: "sig-p", text: pts })),
    el("p", { class: "sig-d", text: s.description }),
    detail ? el("p", { class: "note", text: detail }) : null,
    s.evidence.length ? el("details", {},
      el("summary", { text: `evidence (${s.evidence.length}${s.evidence_total > s.evidence.length ? " of " + s.evidence_total : ""})` }),
      el("ul", { class: "ev-list" }, s.evidence.map((e) => el("li", {},
        el("span", { class: "dim", text: `${time(e.ts, true)} ${e.log_type || ""} ${e.sensor || ""} ` }), el("span", { text: e.note || e.id || "" }))))) : null);
}

function fingerprintTable(fp) {
  const labels = { ja4: "JA4", ja3: "JA3", hassh: "HASSH", ssh_client: "SSH client", user_agent: "User agent", tls_sni: "TLS SNI", mcp_client: "MCP client", llm_model: "LLM model" };
  const rows = Object.entries(labels).flatMap(([k, label]) => (fp[k] || []).map((v) => [label, v.value, int(v.count), time(v.first), time(v.last)]));
  return table(["kind", { label: "value", wrap: true }, { label: "seen", r: true }, "first", "last"], rows, { empty: "no fingerprints captured for this source" });
}

function detail(root, route, ctx, range) {
  const ip = route.arg;
  root.replaceChildren(el("div", { class: "empty", text: "loading source…" }));
  return api.get("/api/v1/sources/" + encodeURIComponent(ip), { from: range.from, to: range.to }).then((d) => {
    if (!ctx.alive()) return;
    const f = d.features;
    const searchLink = (index, label) => link(buildHash("search", null, { i: index, q: `src_ip:"${d.src_ip}"`, ...rangeParams(range) }), label, { class: "tag" });
    const head = panel(d.src_ip, { accent: "acc-magenta", span: "span-4", tag: link(buildHash("sources", null, rangeParams(range)), "‹ all sources", { class: "tag" }) },
      el("div", { class: "score" }, el("span", { class: "kpi-v", text: String(d.score) }), el("small", { text: "/ 100" }), bandChip(d.band)),
      el("p", { class: "note", text: `raw points ${d.raw_points} · ${d.signals.length} signals · ${int(d.analysed_events)} events analysed` + (d.truncated ? " (sampled: more events exist in range)" : "") }),
      d.limits_applied.map((l) => el("p", { class: "note", text: "↳ " + l })),
      (d.own_address_of || []).length ? el("p", { class: "note", text: `This is the own address of sensor ${d.own_address_of.join(", ")}: the Suricata events below are what the sensor itself sent. It is left out of the ranking and the map.` }) : null,
      el("div", { class: "toolbar" }, rangePicker(range, (rp) => navigate("sources", ip, rp))),
      el("h3", { text: "Open in search" }),
      el("div", { class: "chips" }, searchLink("deckhead-decoy", `decoy ${int(d.counts["deckhead-decoy"] ?? 0)}`),
        searchLink("deckhead-cowrie", `cowrie ${int(d.counts["deckhead-cowrie"] ?? 0)}`), searchLink("deckhead-suricata", `suricata ${int(d.counts["deckhead-suricata"] ?? 0)}`)),
      Object.entries(d.errors).map(([i, m]) => el("p", { class: "note err", text: `${i}: ${m}` })));

    const breakdown = panel("Score breakdown", { span: "span-8" },
      d.signals.length ? d.signals.map(signalRow) : el("div", { class: "empty", text: "no signal fired for this source in this range" }),
      el("p", { class: "note", text: "Bar length is points awarded; hatched bars were reduced by a class cap. Timing and fingerprint signals are capped because scripts and crawlers produce them too." }));

    const g = f.request_gaps || {};
    const cadence = panel("Request cadence", { span: "span-6", accent: "acc-magenta", tag: el("span", { class: "tag", text: `${int(f.requests)} decoy requests` }) },
      gapHistogram(f.gap_histogram),
      table(["gaps", { label: "median", r: true }, { label: "mean", r: true }, { label: "stdev", r: true }, { label: "≤1.5 s", r: true }, { label: "15–45 s", r: true }],
        [[int(g.n || 0), secs(g.median), secs(g.mean), secs(g.stdev), Math.round((f.burst_gap_share || 0) * 100) + "%", Math.round((f.pause_gap_share || 0) * 100) + "%"]]));

    const vec = [["sensors", f.sensors.join(", ")], ["surfaces", f.surfaces.join(", ")], ["first seen", time(f.first_seen)], ["last seen", time(f.last_seen)],
      ["span", secs(f.span_s)], ["active hours", f.active_hours], ["UA families", f.ua_family_count], ["pages / static", `${f.pages} / ${f.static_assets}`],
      ["bait served", f.bait_served], ["bait used", JSON.stringify(f.bait_used_by_kind)], ["bait used over SSH", f.bait_used_cowrie], ["tags", JSON.stringify(f.tags)],
      ["MCP / LLM events", `${f.mcp_events} / ${f.llm_events}`], ["SSH sessions / commands", `${f.ssh_sessions} / ${f.ssh_commands}`], ["IDS alerts", f.alerts]];
    const features = panel("Feature vector", { span: "span-6", accent: "acc-purple" }, table(["feature", { label: "value", wrap: true }], vec.map(([k, v]) => [k, String(v)])));

    const tlRows = d.timeline.map((e) => [time(e.ts, true), logTypeChip(e.log_type), e.sensor, e.surface, e.summary,
      el("span", { class: "chips" }, e.bait ? chip(e.bait, "chip-st chip-warn") : null, e.tags.map((t) => chip(t)))]);
    const tl = panel("Cross-protocol timeline", { span: "span-12", tag: legend(["cowrie", "decoy", "suricata"]) },
      swimlanes(d.timeline, d.from, d.to),
      el("details", { open: d.timeline.length <= 60 }, el("summary", { class: "note", text: `event list (${d.timeline.length}${d.timeline_truncated ? ", truncated" : ""})` }),
        table(["time (UTC)", "log", "sensor", "surface", { label: "event", wrap: true }, { label: "marks", wrap: true }], tlRows, { empty: "no events" })));

    const used = d.bait.used.map((u) => [time(u.ts, true), u.kind, u.placement, u.planted_surface || "?", u.used_on, u.pivot ? chip("pivot", "chip-st chip-warn") : "—", secs(u.latency_s), u.summary]);
    const served = d.bait.served.map((s) => [s.placement, s.surface || "?", s.kind || "?", int(s.count), time(s.first), s.sensors.join(", ")]);
    const bait = panel("Bait uptake", { span: "span-12", accent: "acc-yellow", tag: el("span", { class: "tag", text: d.bait.resolution ? "token resolution on" : "token resolution off" }) },
      el("h3", { text: "Used" }),
      table(["time (UTC)", "kind", "placement", "planted on", "used on", "pivot", { label: "serve → use", r: true }, { label: "event", wrap: true }], used, { empty: "this source used no bait" }),
      el("h3", { text: "Served" }),
      table(["placement", "surface", "kind", { label: "times", r: true }, "first", { label: "sensors", wrap: true }], served, { empty: "no bait was served to this source in range" }));

    root.replaceChildren(el("div", { class: "grid" }, head, breakdown, cadence, features, tl,
      panel("Fingerprints", { span: "span-12", accent: "acc-purple" }, fingerprintTable(d.fingerprints)), bait));
  });
}

export async function render(root, route, ctx) {
  const range = resolveRange(route.params);
  await (route.arg ? detail(root, route, ctx, range) : list(root, route, ctx, range));
}
