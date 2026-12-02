/* Inline SVG charts. One y-axis each, one hue per series, values in text colour; every chart has a
   hover readout and an aria-label, and the numbers behind it are also in a table on the same view. */

import { el, on, svg } from "./dom.js";
import { bucketLabel, int, secs } from "./fmt.js";

export const SERIES = { cowrie: "#00f0ff", decoy: "#ff2a6d", suricata: "#b026ff" };
const W = 600;

/* Fill the gaps Quickwit leaves between non-empty buckets. */
export function densify(buckets, from, to, step) {
  const by = new Map(buckets.map((b) => [b.t, b.count]));
  const out = [];
  const start = Math.floor(from / step) * step;
  for (let t = start; t < to && out.length < 400; t += step) out.push({ t, count: by.get(t) || 0 });
  return out;
}

function frame(cls, height, label) {
  const s = svg("svg", { viewBox: `0 0 ${W} ${height}`, preserveAspectRatio: "none", role: "img", "aria-label": label });
  const tip = el("div", { class: "tip", hidden: true });
  const wrap = el("div", { class: "chart " + cls }, s, tip);
  return { wrap, s, tip };
}

function showTip(wrap, tip, clientX, text) {
  const box = wrap.getBoundingClientRect();
  tip.textContent = text;
  tip.hidden = false;
  tip.style.left = Math.max(40, Math.min(box.width - 40, clientX - box.left)) + "px";
}

export function sparkline(buckets, { from, to, step, color = SERIES.cowrie, label = "events over time" }) {
  const pts = densify(buckets, from, to, step);
  const H = 40;
  const { wrap, s, tip } = frame("spark", H, label);
  const max = Math.max(1, ...pts.map((p) => p.count));
  if (!pts.some((p) => p.count)) {
    wrap.append(el("div", { class: "note", text: "no events in range" }));
    return wrap;
  }
  const x = (i) => (pts.length > 1 ? (i / (pts.length - 1)) * W : W / 2);
  const y = (v) => H - 2 - (v / max) * (H - 6);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.count).toFixed(1)}`).join(" ");
  s.append(
    svg("path", { class: "spark-area", d: `${line} L${W} ${H} L0 ${H} Z`, fill: color }),
    svg("path", { class: "spark-line", d: line, stroke: color }),
    svg("line", { class: "axis", x1: 0, x2: W, y1: H - 0.5, y2: H - 0.5 }),
  );
  on(wrap, "pointermove", (e) => {
    const box = wrap.getBoundingClientRect();
    const i = Math.max(0, Math.min(pts.length - 1, Math.round(((e.clientX - box.left) / box.width) * (pts.length - 1))));
    showTip(wrap, tip, e.clientX, `${bucketLabel(pts[i].t, step)} · ${int(pts[i].count)}`);
  });
  on(wrap, "pointerleave", () => { tip.hidden = true; });
  return el("div", {}, wrap, el("div", { class: "chart-meta" }, el("span", { text: bucketLabel(pts[0].t, step) }), el("span", { text: "peak " + int(max) }), el("span", { text: "now" })));
}

/* Bar histogram of event counts. Drag across it to zoom: onZoom(from, to) in epoch seconds. */
export function histogram(buckets, { from, to, step, onZoom = null, color = SERIES.cowrie }) {
  const pts = densify(buckets, from, to, step);
  const H = 100;
  const { wrap, s, tip } = frame("hist", H, "events per " + secs(step) + " bucket" + (onZoom ? "; drag to zoom" : ""));
  const max = Math.max(1, ...pts.map((p) => p.count));
  const bw = W / Math.max(1, pts.length);
  const bars = pts.map((p, i) => {
    const h = p.count ? Math.max(1.5, (p.count / max) * (H - 4)) : 0;
    return svg("rect", { class: "bar", x: (i * bw + bw * 0.1).toFixed(2), y: (H - h).toFixed(2), width: (bw * 0.8).toFixed(2), height: h.toFixed(2), fill: color });
  });
  const sel = svg("rect", { class: "sel", y: 0, height: H, x: 0, width: 0, visibility: "hidden" });
  s.append(...bars, svg("line", { class: "axis", x1: 0, x2: W, y1: H - 0.5, y2: H - 0.5 }), sel);
  const idx = (clientX) => {
    const box = wrap.getBoundingClientRect();
    return Math.max(0, Math.min(pts.length - 1, Math.floor(((clientX - box.left) / box.width) * pts.length)));
  };
  let drag = null, hot = null;
  on(wrap, "pointermove", (e) => {
    if (!pts.length) return;
    const i = idx(e.clientX);
    if (hot !== i) {
      if (hot != null) bars[hot].setAttribute("class", "bar");
      bars[i].setAttribute("class", "bar hot");
      hot = i;
    }
    showTip(wrap, tip, e.clientX, `${bucketLabel(pts[i].t, step)} · ${int(pts[i].count)}`);
    if (drag != null) {
      const a = Math.min(drag, i), b = Math.max(drag, i);
      sel.setAttribute("x", (a * bw).toFixed(2));
      sel.setAttribute("width", ((b - a + 1) * bw).toFixed(2));
      sel.setAttribute("visibility", "visible");
    }
  });
  on(wrap, "pointerleave", () => {
    tip.hidden = true;
    if (hot != null) bars[hot].setAttribute("class", "bar");
    hot = null;
  });
  if (onZoom) {
    on(wrap, "pointerdown", (e) => { if (pts.length) { drag = idx(e.clientX); wrap.setPointerCapture(e.pointerId); } });
    const end = (e) => {
      if (drag == null) return;
      const i = idx(e.clientX), a = Math.min(drag, i), b = Math.max(drag, i);
      drag = null;
      sel.setAttribute("visibility", "hidden");
      if (b > a || pts.length === 1) onZoom(pts[a].t, pts[b].t + step);
    };
    on(wrap, "pointerup", end);
    on(wrap, "pointercancel", () => { drag = null; sel.setAttribute("visibility", "hidden"); });
  }
  const meta = el("div", { class: "chart-meta" },
    el("span", { text: pts.length ? bucketLabel(pts[0].t, step) : "" }),
    el("span", { text: `${secs(step)} buckets · peak ${int(max)}` + (onZoom ? " · drag to zoom" : "") }),
    el("span", { text: pts.length ? bucketLabel(pts[pts.length - 1].t + step, step) : "" }));
  return el("div", {}, wrap, meta);
}

/* Inter-request gap distribution. Bins come from the server; the burst (<= 1.5 s) and pause
   (15-45 s) windows of the burst_pause_cadence signal are shaded behind the bars. */
export function gapHistogram(bins) {
  const H = 120;
  const { wrap, s, tip } = frame("gaps", H, "distribution of gaps between consecutive requests");
  const max = Math.max(1, ...bins.map((b) => b.count));
  const bw = W / bins.length;
  const name = (b) => (b.hi == null ? `≥ ${secs(b.lo)}` : `${secs(b.lo)} – ${secs(b.hi)}`);
  bins.forEach((b, i) => {
    const zone = (b.hi != null && b.hi <= 1.5) || (b.lo >= 15 && b.hi != null && b.hi <= 45);
    if (zone) s.append(svg("rect", { class: "bar-zone", x: (i * bw).toFixed(2), y: 0, width: bw.toFixed(2), height: H }));
  });
  bins.forEach((b, i) => {
    const h = b.count ? Math.max(1.5, (b.count / max) * (H - 6)) : 0;
    s.append(svg("rect", { class: "bar", x: (i * bw + 2).toFixed(2), y: (H - h).toFixed(2), width: (bw - 4).toFixed(2), height: h.toFixed(2), fill: SERIES.decoy }));
    const hit = svg("rect", { class: "bar-hit", x: (i * bw).toFixed(2), y: 0, width: bw.toFixed(2), height: H });
    on(hit, "pointermove", (e) => showTip(wrap, tip, e.clientX, `${name(b)} · ${int(b.count)} gaps`));
    s.append(hit);
  });
  s.append(svg("line", { class: "axis", x1: 0, x2: W, y1: H - 0.5, y2: H - 0.5 }));
  on(wrap, "pointerleave", () => { tip.hidden = true; });
  const labels = el("div", { class: "xlabels", "aria-hidden": "true" });
  bins.forEach((b, i) => {
    if (i === 0 || i % 2) return;
    const span = el("span", { text: secs(b.lo) });
    span.style.left = ((i / bins.length) * 100).toFixed(2) + "%";
    labels.append(span);
  });
  return el("div", {}, wrap, labels,
    el("div", { class: "chart-meta" }, el("span", { text: "gap between consecutive requests (log-spaced bins)" }), el("span", { text: "shaded: burst ≤ 1.5 s, pause 15–45 s" })));
}

/* Cross-protocol timeline: one lane per log type, one tick per event, bait uses highlighted. */
export function swimlanes(items, from, to) {
  const H = 90, lanes = ["cowrie", "decoy", "suricata"];
  const times = items.map((i) => Date.parse(i.ts) / 1000).filter((t) => Number.isFinite(t));
  const lo = times.length ? Math.min(...times) : from, hi = times.length ? Math.max(...times) : to;
  const span = Math.max(1, hi - lo);
  const { wrap, s, tip } = frame("", H, "events over time by log type");
  lanes.forEach((_, li) => s.append(svg("line", { class: "axis", x1: 0, x2: W, y1: (li + 1) * 30 - 0.5, y2: (li + 1) * 30 - 0.5 })));
  for (const it of items) {
    const li = lanes.indexOf(it.log_type), t = Date.parse(it.ts) / 1000;
    if (li < 0 || !Number.isFinite(t)) continue;
    const x = (((t - lo) / span) * (W - 4) + 2).toFixed(1);
    s.append(svg("line", { class: it.bait ? "tick bait" : "tick", x1: x, x2: x, y1: li * 30 + 5, y2: li * 30 + 25, stroke: SERIES[it.log_type] }));
  }
  on(wrap, "pointermove", (e) => {
    const box = wrap.getBoundingClientRect();
    showTip(wrap, tip, e.clientX, bucketLabel(lo + ((e.clientX - box.left) / box.width) * span, 1));
  });
  on(wrap, "pointerleave", () => { tip.hidden = true; });
  const labels = el("div", { class: "lane-labels", "aria-hidden": "true" }, lanes.map((l) => el("span", { text: l })));
  return el("div", {},
    el("div", { class: "lanes" }, labels, wrap),
    el("div", { class: "chart-meta" }, el("span", { text: bucketLabel(lo, 1) }), el("span", { text: "yellow ticks: bait used" }), el("span", { text: bucketLabel(hi, 1) })));
}

export function legend(names) {
  return el("div", { class: "legend" }, names.map((n) => {
    const i = el("i");
    i.style.setProperty("--lc", SERIES[n] || "#8a8aa8");
    return el("span", {}, i, n);
  }));
}
