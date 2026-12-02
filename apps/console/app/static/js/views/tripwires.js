import * as api from "../api.js";
import { button, chip, el, link, logTypeChip, meter, panel, table } from "../dom.js";
import { int, offset, secs, time } from "../fmt.js";
import { buildHash, navigate, rangeParams, rangePicker, resolveRange } from "../state.js";

const CHECK = { ok: ["checked", "chip-st chip-ok"], warn: ["check failed", "chip-st chip-warn"], unknown: ["unverified", "chip-st chip-none"] };

function placementRow(p, max) {
  const idle = !p.uses && !p.served;
  return [
    idle ? el("span", { class: "dim", text: p.placement }) : p.placement, p.surface || "?",
    int(p.served), int(p.served_sources), p.last_served ? time(p.last_served) : "never",
    el("span", {}, el("span", { text: int(p.uses) }), p.uses ? meter(p.uses / max, { color: "#fcee0a" }) : null),
    int(p.sources), int(p.pivots), secs(p.median_latency_s),
  ];
}

const AROUND_S = 900; // the timeline link opens this much either side of the use

function contextRows(events, isUse) {
  return events.map((e) => [
    isUse ? chip("use", "chip-st chip-warn") : offset(e.offset_s), time(e.ts, true), logTypeChip(e.log_type), e.sensor, e.surface,
    el("span", {}, e.summary, e.bait && !isUse ? chip(e.bait, "chip-st chip-warn") : null),
  ]);
}

/* What the source did just before and after one use, from all three logs. */
function contextPanel(d, r) {
  const at = Math.floor(Date.parse(d.at) / 1000);
  const now = Math.floor(Date.now() / 1000);
  const rows = [...contextRows(d.before, false), ...contextRows(d.at_events, true), ...contextRows(d.after, false)];
  const hours = Math.round(d.window_s / 3600);
  const notes = [
    `${d.before.length} before and ${d.after.length} after, from this source in all three logs, within ${hours} h of the use.`,
    d.more_before || d.more_after ? `More events exist ${d.more_before && d.more_after ? "on both sides" : d.more_before ? "before" : "after"}.` : null,
    !d.before.length && !d.after.length ? "This source did nothing else in that time." : null,
    ...Object.entries(d.errors).map(([i, m]) => `${i}: ${m}`),
  ].filter(Boolean);
  return el("div", {},
    table(["offset", "time (UTC)", "log", "sensor", "surface", { label: "event", wrap: true }], rows, { empty: "no events found for this source" }),
    el("p", { class: "note" }, notes.join(" ") + " ",
      link(buildHash("sources", r.src_ip, { from: at - AROUND_S, to: Math.min(now, at + AROUND_S) }), "open the full timeline around this moment")));
}

function contextToggle(r) {
  let open = null;
  const btn = button("context", async () => {
    const row = btn.closest("tr");
    if (open) {
      open.remove();
      open = null;
    } else {
      const box = el("div", { class: "empty", text: "loading context…" });
      open = el("tr", { class: "detail" }, el("td", { colspan: row.children.length }, box));
      row.after(open);
    }
    const mine = open;
    btn.setAttribute("aria-expanded", String(!!open));
    row.setAttribute("class", open ? "is-open" : "");
    if (!mine) return;
    const box = mine.firstChild.firstChild;
    try {
      const d = await api.get("/api/v1/tripwires/context", { ip: r.src_ip, at: r.ts });
      if (open === mine) box.replaceWith(contextPanel(d, r));
    } catch (e) {
      if (open === mine) box.replaceWith(el("p", { class: "note err", text: e && e.message ? e.message : "could not load the context" }));
    }
  }, { "aria-expanded": "false", title: "what this source did just before and after" });
  return btn;
}

export async function render(root, route, ctx) {
  const range = resolveRange(route.params, "7d");
  const head = panel("Tripwires", { accent: "acc-yellow" },
    el("div", { class: "toolbar" }, rangePicker(range, (rp) => navigate("tripwires", null, rp))),
    el("p", { class: "prose", text: "Bait from serve to use. Served: how often each placement was put in front of a visitor, counted over the whole range. Used: decoy requests that carried a bait token, and SSH logins or commands whose text resolves to a placement. SSH events carry no bait fields, so the console asks Quickwit for every token and derived secret of the fleet in cowrie usernames, passwords and command lines (volume cannot bury those), and also resolves the newest login and command events itself to catch a token inside a longer value or in upper case. Serve → use is the time since the same source was last served that placement. Bait only identifies; it never instructs a reader to act outside the fleet." }));
  const body = el("div", { class: "empty", text: "loading tripwires…" });
  root.replaceChildren(head, el("div", { class: "stack" }, body));
  const d = await api.get("/api/v1/tripwires", { from: range.from, to: range.to });
  if (!ctx.alive()) return;
  const rp = rangeParams(range);
  const rows = d.rows.map((r) => [
    r.src_ip && r.ts ? contextToggle(r) : "—",
    time(r.ts, true), link(buildHash("sources", r.src_ip, rp), r.src_ip), logTypeChip(r.log_type), r.kind, r.placement,
    (r.planted_surface || "?") + (r.planted_sensor ? " @ " + r.planted_sensor : ""), `${r.used_on} @ ${r.sensor}`,
    r.pivot ? chip("pivot", "chip-st chip-warn") : "—", secs(r.latency_s), r.summary,
  ]);
  const max = Math.max(1, ...d.by_placement.map((p) => p.uses));
  const f = d.funnel;
  const funnel = `served ${int(f.served_events)} times to ${int(f.served_sources)} sources · used ${int(f.uses)} times by ${int(f.use_sources)} sources`;
  const s = d.scan;
  const check = d.bait_check;
  const notes = [
    `Decoy: ${int(s.decoy_fetched)} of ${int(s.decoy_matched)} bait events shown.`,
    s.bait_resolution
      ? `Cowrie: ${int(s.cowrie_targeted)} events matched the token search (${int(s.cowrie_targeted_requests)} queries over the whole range, exact password or username, whole words of a command); the newest ${int(s.cowrie_scanned)} of ${int(s.cowrie_candidates)} login and command events were also resolved here, which is the only way a token inside a longer password or in upper case is found.`
      : "Token resolution is off (BAIT_SEED or SENSOR_IDS not set): only decoy-tagged uses are listed.",
    s.cowrie_targeted_truncated ? "The token search matched more events than one page holds: only the newest are listed." : null,
    s.cowrie_needles_skipped ? `The fleet has more tokens than the search is allowed to ask for: ${int(s.cowrie_needles_skipped)} derived secrets are only looked for in the newest events.` : null,
    ...Object.entries(d.errors).map(([i, m]) => `${i}: ${m}`),
  ].filter(Boolean);
  const [label, cls] = CHECK[check.status] || CHECK.unknown;
  body.replaceWith(el("div", { class: "grid" },
    panel("By placement", { span: "span-12", accent: "acc-yellow" },
      el("p", { class: "note", text: funnel }),
      table(["placement", "planted on", { label: "served", r: true }, { label: "sources served", r: true }, "last served",
        { label: "uses" }, { label: "sources", r: true }, { label: "pivots", r: true }, { label: "median serve → use", r: true }],
        d.by_placement.map((p) => placementRow(p, max)), { empty: "no placements known" }),
      el("p", { class: "note", text: "Served 0 means no visitor was shown it in this range; served with 0 uses means it was read and not acted on." })),
    panel("By kind", { span: "span-4" }, table(["kind", { label: "uses", r: true }], d.by_kind.map((k) => [k.kind, int(k.uses)]), { empty: "no bait used in this range" })),
    panel("Coverage and self-check", { span: "span-8", tag: chip(label, cls) },
      notes.map((n) => el("p", { class: "note", text: n })),
      check.messages.map((m) => el("p", { class: check.status === "warn" ? "note err" : "note", text: m }))),
    panel("Uses", { span: "span-12", accent: "acc-magenta", tag: el("span", { class: "tag", text: `${int(d.rows.length)} uses` }) },
      el("p", { class: "note", text: "Context shows what the source did just before and after a use. The source address opens everything it did." }),
      table(["", "time (UTC)", "source", "log", "kind", "placement", "planted", "used on", "pivot", { label: "serve → use", r: true }, { label: "event", wrap: true }], rows, { empty: "no bait used in this range" }))));
}
