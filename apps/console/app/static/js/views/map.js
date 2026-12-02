/* Traffic map: where sources connect from (country and network of the last hop) and which sensor they hit.
   Three stacked layers share one coordinate system: an SVG of land, a canvas of flows, an SVG of marks.
   The same numbers are in the tables below it, and those are the stronger half: read the map as orientation. */

import * as api from "../api.js";
import { SERIES } from "../charts.js";
import { bandChip, button, chip, el, link, logTypeChip, meter, on, panel, setText, svg, swap, table } from "../dom.js";
import { int, si, time } from "../fmt.js";
import { BORDERS, LAND, SCALE } from "../geo/land.js";
import { FLOW_CAP, H, LOG_TYPES, UNSCORED, W, attributionUrl, bandKey, graticule, legendItems, nodeLabel, nodeStyle, pathData, pickFlows, place,
  radius, sizeKey, sortAsns, validCountry } from "../geo/mapmath.js";
import { buildHash, navigate, rangeParams, rangePicker, resolveRange } from "../state.js";

const REFRESH_MS = 60000;
const ASN_ROWS = 40;
const LABELLED = 6;

const setAttr = (node, name, value) => { if (node.getAttribute(name) !== String(value)) node.setAttribute(name, String(value)); };
const flag = (node, cls, yes) => { if (node.classList.contains(cls) !== yes) node.classList.toggle(cls, yes); };
const pct = (v, of) => ((v / of) * 100).toFixed(2) + "%";

/* Band chip that keeps "not scored" apart from "unlikely" (dom.js bandChip folds unknown bands into unlikely). */
const bandCell = (band) => (bandKey(band) === UNSCORED ? chip("unscored", "chip-st chip-none") : bandChip(band));

/* swap() that puts keyboard focus back on the control with the same data-k after a rebuild. */
function swapKeep(node, key, build) {
  if (node._key === key) return;
  const k = node.contains(document.activeElement) ? document.activeElement.getAttribute("data-k") : null;
  swap(node, key, build);
  if (k == null) return;
  for (const c of node.querySelectorAll("[data-k]")) if (c.getAttribute("data-k") === k) { c.focus({ preventScroll: true }); break; }
}

/* A row of mutually exclusive buttons. */
function choice(label, options, current, onPick) {
  const buttons = options.map(([value, text]) => {
    const b = button(text, () => {
      for (const o of buttons) setAttr(o, "aria-pressed", String(o === b));
      onPick(value);
    }, { class: "btn seg", "aria-pressed": String(value === current) });
    return b;
  });
  return el("div", { class: "fld", role: "group", "aria-label": label }, el("span", { "aria-hidden": "true", text: label }), el("span", { class: "segs" }, buttons));
}

/* ---- flows: one canvas, redrawn at most 30 times a second, only while something moves ---- */
function flowLayer(canvas, wrap, onScale) {
  const g = canvas.getContext("2d");
  const still = document.createElement("canvas"); // the arcs, drawn once per change and blitted each frame
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const stop = new AbortController();
  let flows = [], wanted = true, k = 1, raf = 0, last = 0, stale = true, gone = false, shown = false;

  const hidden = () => document.hidden || document.documentElement.classList.contains("page-hidden");
  const moving = () => wanted && !reduced.matches && !hidden() && flows.length > 0;

  function arcs() {
    still.width = canvas.width;
    still.height = canvas.height;
    const s = still.getContext("2d");
    s.lineCap = "round";
    const calm = !moving();
    for (const f of flows) {
      s.globalAlpha = f.dim ? 0.05 : f.hot ? 0.75 : (calm ? 0.2 : 0.1) + 0.22 * f.weight;
      s.lineWidth = (f.hot ? 1.6 : 1) * Math.max(1, k * 0.9);
      s.strokeStyle = f.color;
      s.beginPath();
      s.moveTo(f.from[0] * k, f.from[1] * k);
      s.quadraticCurveTo(f.ctrl[0] * k, f.ctrl[1] * k, f.to[0] * k, f.to[1] * k);
      s.stroke();
    }
    stale = false;
  }

  function paint(now) {
    if (stale) arcs();
    g.clearRect(0, 0, canvas.width, canvas.height);
    if (still.width && still.height) g.drawImage(still, 0, 0);
    if (!moving()) return;
    const size = Math.max(1.2, 1.5 * k);
    for (const f of flows) {
      if (f.dim) continue;
      g.fillStyle = f.color;
      for (let i = 0; i < f.pulses; i++) {
        const t = (now / 3600 * f.pace + f.phase + i / f.pulses) % 1;
        for (let tail = 0; tail < 4; tail++) {
          const u = t - tail * 0.018;
          if (u < 0) break;
          const fade = Math.sin(Math.PI * u); // in at the country, out at the sensor
          const u2 = 1 - u;
          g.globalAlpha = fade * (f.hot ? 1 : 0.85) * (1 - tail * 0.24);
          g.beginPath();
          g.arc((u2 * u2 * f.from[0] + 2 * u2 * u * f.ctrl[0] + u * u * f.to[0]) * k, (u2 * u2 * f.from[1] + 2 * u2 * u * f.ctrl[1] + u * u * f.to[1]) * k,
            size * (1 - tail * 0.16), 0, 6.2832);
          g.fill();
        }
      }
    }
    g.globalAlpha = 1;
  }

  function dispose() {
    gone = true;
    cancelAnimationFrame(raf);
    observer.disconnect();
    stop.abort();
  }

  function tick(now) {
    raf = 0;
    if (!canvas.isConnected) { dispose(); return; }
    if (now - last >= 32) { last = now; paint(now); }
    if (moving()) raf = requestAnimationFrame(tick);
  }

  /* Draw now; keep drawing only while pulses are moving. */
  function kick() {
    if (gone) return;
    // once the view has been on the page, finding it gone means it was replaced: let go of timers and listeners
    if (!canvas.isConnected) { if (shown) dispose(); return; }
    shown = true;
    stale = true;
    if (moving()) { if (!raf) raf = requestAnimationFrame(tick); }
    else { cancelAnimationFrame(raf); raf = 0; paint(performance.now()); }
  }

  function fit() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(1, Math.round(wrap.clientWidth * dpr)), h = Math.max(1, Math.round(wrap.clientHeight * dpr));
    if (canvas.width !== w) canvas.width = w;
    if (canvas.height !== h) canvas.height = h;
    k = w / W;
    onScale(wrap.clientWidth / W);
    kick();
  }

  const observer = new ResizeObserver(fit);
  observer.observe(wrap);
  document.addEventListener("visibilitychange", () => setTimeout(kick, 0), { signal: stop.signal }); // after main.js sets .page-hidden
  reduced.addEventListener("change", kick, { signal: stop.signal });

  return {
    set(next) { flows = next; kick(); },
    motion(yes) { wanted = yes; kick(); },
    reduced: () => reduced.matches,
  };
}

/* ---- the view ---- */
function build(route, range) {
  const p = route.params;
  const st = {
    range,
    mode: p.m === "type" ? "type" : "band",
    size: p.s === "sources" ? "sources" : "events",
    sel: validCountry(p.c),
    asn: /^\d{1,10}$/.test(p.a || "") ? Number(p.a) : null,
    motion: p.fx !== "off",
    sort: { key: "events", dir: -1 },
    allAsns: false,
    data: null,
    rove: null,
  };
  const marks = new Map(); // country -> { g, hit, dot, ring, node, at, r }
  let order = [];          // countries by events, the arrow-key order

  const viewParams = () => ({ c: st.sel, a: st.asn, m: st.mode === "type" ? "type" : null, s: st.size === "sources" ? "sources" : null, fx: st.motion ? null : "off" });
  /* Selections and modes live in the address so a view can be shared, but changing one must not reload the view. */
  const remember = () => history.replaceState(null, "", buildHash("map", null, { ...rangeParams(st.range), ...viewParams() }));

  /* -- layers -- */
  const grat = graticule(30);
  const base = svg("svg", { class: "map-base", viewBox: `0 0 ${W} ${H}`, "aria-hidden": "true", focusable: "false" },
    svg("path", { class: "map-edge", d: grat.edge }),
    svg("path", { class: "map-grat", d: grat.grid }),
    svg("path", { class: "map-land", d: pathData(LAND, SCALE, true), "fill-rule": "evenodd" }),
    svg("path", { class: "map-borders", d: pathData(BORDERS, SCALE, false) }));
  const canvas = el("canvas", { class: "map-fx", "aria-hidden": "true" });
  const nodeLayer = svg("g", { class: "map-nodes" });
  const sensorLayer = svg("g", { class: "map-sensors" });
  const top = svg("svg", { class: "map-top", viewBox: `0 0 ${W} ${H}`, role: "group",
    "aria-label": "World map of traffic sources by country. One tab stop: arrow keys move between countries from busiest to quietest, Enter selects. The tables below hold the same numbers." },
    nodeLayer, sensorLayer);
  const labels = el("div", { class: "map-labels", "aria-hidden": "true" });
  const tip = el("div", { class: "tip map-tip", hidden: true });
  const wrap = el("div", { class: "map" }, base, canvas, top, labels, tip);
  const legendBox = el("div", { class: "map-legend" });
  // the size key is drawn in the map's own units, so its dots are the size of the dots on the map at any width
  const fx = flowLayer(canvas, wrap, (k) => legendBox.style.setProperty("--map-k", k.toFixed(3)));

  function showTip(at, r, text) {
    setText(tip, text);
    tip.hidden = false;
    const w = wrap.clientWidth, half = Math.min(150, w / 2 - 4);
    tip.style.left = Math.max(half, Math.min(w - half, (at[0] / W) * w)).toFixed(1) + "px";
    tip.style.top = pct(Math.max(0, at[1] - r - 4), H);
  }
  const hideTip = () => { tip.hidden = true; };

  /* -- panels -- */
  const rangeTag = el("span", { class: "tag" });
  const motionBtn = button("", () => {
    st.motion = !st.motion;
    fx.motion(st.motion);
    paintControls();
    remember();
  }, { class: "btn seg" });
  const controls = panel("Traffic map", { span: "span-12", tag: rangeTag },
    el("p", { class: "prose", text: "Where honeypot traffic connects from, by country and network of the last hop, and which sensor it reached. The networks table is the better evidence; the map is for orientation." }),
    el("div", { class: "toolbar" },
      rangePicker(range, (rp) => navigate("map", null, { ...rp, ...viewParams() })),
      choice("Weight by", [["events", "events"], ["sources", "sources"]], st.size, (v) => { st.size = v; remember(); paint(); }),
      choice("Colour by", [["band", "agent-likelihood"], ["type", "log type"]], st.mode, (v) => { st.mode = v; remember(); paint(); }),
      el("div", { class: "fld", role: "group", "aria-label": "Flow animation" }, el("span", { "aria-hidden": "true", text: "Flows" }), motionBtn)));

  const mapTag = el("span", { class: "tag" });
  const dynNotes = el("div");
  const mapPanel = panel("Sources by country", { span: "span-8 map-main", tag: mapTag }, wrap, legendBox,
    el("p", { class: "note", text: "A location is where the last hop's network is registered: VPN, proxy and cloud addresses show the provider, not the operator. Dots sit at country centres, not at the source." }),
    el("p", { class: "note", text: "Only the top-ranked sources in a range are scored (about 50), so most countries are unscored. Unscored means not assessed; it does not mean unlikely." }),
    el("p", { class: "note", text: "Dot size and flow strength are on a logarithmic scale over the four decades below the largest value, so one very loud campaign stands out without shrinking every other country to a point. Weight by sources counts distinct addresses instead of events. Tooltips and tables give the exact numbers. A sensor's own outbound traffic is not a source and is not drawn." }),
    dynNotes);

  const detailBox = el("div", { class: "map-detail" });
  const detailTag = el("span", { class: "tag" });
  const detailPanel = panel("Country", { span: "span-4 map-side", accent: "acc-magenta", tag: detailTag }, detailBox);

  const asnTag = el("span", { class: "tag" });
  const asnHead = el("tr");
  const asnBody = el("tbody");
  const asnNote = el("div");
  const asnCols = [["asn", "ASN"], ["org", "organisation"], ["hosting", "kind"], ["countries", "countries"], ["sources", "sources", true], ["events", "events", true], ["max_band", "max band"]];
  const asnTh = asnCols.map(([key, label, r]) => {
    const th = el("th", { scope: "col", class: r ? "r" : null });
    th.append(button(label, () => {
      st.sort = { key, dir: st.sort.key === key ? -st.sort.dir : key === "org" || key === "asn" ? 1 : -1 };
      paintAsns();
    }, { class: "sort", title: "sort by " + label }));
    asnHead.append(th);
    return th;
  });
  const asnPanel = panel("Networks", { span: "span-12", accent: "acc-purple", tag: asnTag },
    el("div", { class: "table-wrap map-scroll" }, el("table", { class: "tbl" },
      el("caption", { class: "note", text: "Networks (autonomous systems) the sources belong to. Selecting an AS number highlights its countries on the map." }),
      el("thead", {}, asnHead), asnBody)),
    asnNote);

  const countryBox = el("div");
  const sensorBox = el("div");
  const countryPanel = panel("Countries", { span: "span-8" }, countryBox);
  const sensorPanel = panel("Sensors", { span: "span-4 map-side", accent: "acc-green" }, sensorBox,
    el("p", { class: "note", text: "Flows on the map end at these. A sensor's position is its hosting region, not a street address." }));

  const attribution = el("span");
  const stamp = el("span");
  const foot = el("p", { class: "note map-foot" }, attribution, stamp);

  const node = el("div", { class: "grid" }, controls, mapPanel, detailPanel, asnPanel, countryPanel, sensorPanel);

  /* -- selection -- */
  function select(country, { toggle = true } = {}) {
    st.sel = toggle && st.sel === country ? null : country;
    if (st.sel) st.rove = st.sel;
    remember();
    paint();
  }
  function selectAsn(asn) {
    st.asn = st.asn === asn ? null : asn;
    remember();
    paint();
  }

  function nodeKeys(e, country) {
    const i = order.indexOf(country);
    let j = null;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") j = Math.min(order.length - 1, i + 1);
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") j = Math.max(0, i - 1);
    else if (e.key === "Home") j = 0;
    else if (e.key === "End") j = order.length - 1;
    else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(country); return; }
    else if (e.key === "Escape" && st.sel) { select(st.sel); return; }
    if (j == null) return;
    e.preventDefault();
    st.rove = order[j];
    for (const [c, m] of marks) setAttr(m.g, "tabindex", c === st.rove ? "0" : "-1");
    marks.get(st.rove).g.focus();
  }

  function makeMark(country) {
    const hit = svg("circle", { class: "mn-hit" }), ring = svg("circle", { class: "mn-ring" }), dot = svg("circle", { class: "mn-dot" });
    const g = svg("g", { class: "mn", role: "button", tabindex: "-1", "data-k": "n:" + country }, hit, ring, dot);
    const m = { g, hit, ring, dot, node: null, at: [0, 0], r: 0 };
    const tipText = () => `${m.node.name || country} · ${int(m.node.events)} events · ${int(m.node.sources)} sources · ` +
      (st.mode === "type" ? LOG_TYPES.filter((lt) => m.node.events_by_log_type?.[lt]).map((lt) => `${lt} ${int(m.node.events_by_log_type[lt])}`).join(", ") || "no events"
        : bandKey(m.node.max_band) === UNSCORED ? "unscored" : `max band ${m.node.max_band} (${int(m.node.scored)} scored)`);
    on(g, "click", () => select(country));
    on(g, "keydown", (e) => nodeKeys(e, country));
    on(g, "pointerenter", () => showTip(m.at, m.r, tipText()));
    on(g, "pointerleave", hideTip);
    on(g, "focus", () => showTip(m.at, m.r, tipText()));
    on(g, "blur", hideTip);
    return m;
  }

  /* -- painting: every function below only touches what differs from what is already on screen -- */
  function paintControls() {
    const off = fx.reduced();
    setText(motionBtn, off ? "static (reduced motion)" : st.motion ? "pause" : "play");
    setAttr(motionBtn, "aria-label", off ? "Flow animation is off because reduced motion is set" : st.motion ? "Pause flow animation" : "Play flow animation");
    if (motionBtn.disabled !== off) motionBtn.disabled = off;
  }

  function paintMap() {
    const d = st.data;
    const located = d.nodes.map((n) => [n, place(n.lon, n.lat)]).filter(([, at]) => at);
    const max = Math.max(1, ...located.map(([n]) => Number(n[st.size]) || 0));
    const asn = st.asn != null ? d.asns.find((a) => a.asn === st.asn) : null;
    const lit = asn ? new Set(asn.countries) : null;
    const seen = new Set();
    for (const [n, at] of located) {
      seen.add(n.country);
      let m = marks.get(n.country);
      if (!m) { m = makeMark(n.country); marks.set(n.country, m); }
      const style = nodeStyle(n, st.mode), r = radius(n[st.size], max);
      Object.assign(m, { node: n, at, r, style });
      for (const c of [m.hit, m.ring, m.dot]) { setAttr(c, "cx", at[0].toFixed(1)); setAttr(c, "cy", at[1].toFixed(1)); }
      setAttr(m.hit, "r", Math.max(r + 2, 9).toFixed(1));
      setAttr(m.ring, "r", (r + 3.5).toFixed(1));
      setAttr(m.dot, "r", r.toFixed(1));
      setAttr(m.dot, "fill", style.color);
      setAttr(m.dot, "stroke", style.color);
      flag(m.g, "hollow", style.hollow);
      flag(m.g, "is-sel", st.sel === n.country);
      flag(m.g, "is-lit", !!lit && lit.has(n.country));
      flag(m.g, "is-dim", !!lit && !lit.has(n.country) && st.sel !== n.country);
      setAttr(m.g, "aria-label", nodeLabel(n));
      setAttr(m.g, "aria-pressed", String(st.sel === n.country));
    }
    for (const [c, m] of marks) if (!seen.has(c)) { m.g.remove(); marks.delete(c); }

    order = located.slice().sort((a, b) => b[0].events - a[0].events).map(([n]) => n.country);
    if (!marks.has(st.rove)) st.rove = marks.has(st.sel) ? st.sel : order[0] ?? null;
    for (const [c, m] of marks) setAttr(m.g, "tabindex", c === st.rove ? "0" : "-1");
    // big marks first so small ones stay on top and reachable; re-append only when the stacking changed
    const stack = [...marks.values()].sort((a, b) => b.r - a.r).map((m) => m.g);
    if (stack.length !== nodeLayer.childNodes.length || stack.some((g, i) => nodeLayer.childNodes[i] !== g)) {
      const focused = nodeLayer.contains(document.activeElement) ? document.activeElement : null;
      nodeLayer.replaceChildren(...stack);
      if (focused && focused.isConnected) focused.focus({ preventScroll: true });
    }

    const sensors = d.sensors.map((s) => [s, place(s.lon, s.lat)]).filter(([, at]) => at);
    swap(sensorLayer, JSON.stringify(sensors), () => sensors.map(([s, at]) => {
      const [x, y] = at, a = 8, b = 3;
      const g = svg("g", { class: "ms", role: "img", "aria-label": `Sensor ${s.id}${s.region ? " in " + s.region : ""}: ${int(s.events)} events` },
        svg("path", { class: "ms-box", d: `M${x} ${y - a}L${x + a} ${y}L${x} ${y + a}L${x - a} ${y}Z` }),
        svg("path", { class: "ms-core", d: `M${x} ${y - b}L${x + b} ${y}L${x} ${y + b}L${x - b} ${y}Z` }));
      const text = `sensor ${s.id} · ${[s.provider, s.region].filter(Boolean).join(" ")} · ${int(s.events)} events`;
      on(g, "pointerenter", () => showTip(at, a, text));
      on(g, "pointerleave", hideTip);
      return g;
    }));

    const named = order.slice(0, LABELLED).map((c) => marks.get(c));
    swap(labels, JSON.stringify([sensors, named.map((m) => [m.node.country, m.at, m.r])]), () => [
      ...named.map((m) => {
        const s = el("span", { class: "map-lab cc", text: m.node.country });
        s.style.left = pct(m.at[0], W);
        s.style.top = pct(m.at[1] + m.r + 2, H);
        return s;
      }),
      ...sensors.map(([s, at]) => {
        const span = el("span", { class: "map-lab sensor" + (at[0] > W * 0.8 ? " left" : ""), text: String(s.id) });
        span.style.left = pct(at[0], W);
        span.style.top = pct(at[1], H);
        return span;
      }),
    ]);

    const picked = pickFlows(d.nodes, d.sensors, FLOW_CAP, st.size);
    fx.set(picked.flows.map((f) => ({ ...f, color: marks.get(f.country)?.style.color ?? SERIES.cowrie,
      hot: st.sel === f.country, dim: st.sel ? st.sel !== f.country : !!lit && !lit.has(f.country) })));

    setText(mapTag, `${int(located.length)} countries · ${si(d.totals.events)} events · ${si(d.totals.sources)} sources`);
    swap(legendBox, st.mode + "|" + st.size + "|" + max, () => [
      el("span", { class: "map-legend-t", text: st.mode === "type" ? "busiest log type" : "highest agent-likelihood" }),
      ...legendItems(st.mode).map((it) => {
        const i = el("i", { class: it.hollow ? "sw hollow" : "sw" });
        i.style.setProperty("--lc", it.color);
        return el("span", {}, i, it.label);
      }),
      el("span", {}, el("i", { class: "sw sensor" }), "sensor"),
      el("span", { class: "dim" }, `dot size: ${st.size}, log scale`, sizeKey(max).map((k) => {
        const i = el("i", { class: "sw key" });
        i.style.setProperty("--d", (2 * k.r).toFixed(1));
        return el("span", {}, i, (k.atMost ? "≤ " : "") + si(k.value));
      })),
    ]);

    const lost = d.sensors.filter((s) => !place(s.lon, s.lat)).map((s) => String(s.id));
    const offMap = d.nodes.length - located.length;
    const notes = [
      d.nodes.length ? null : ["note", "No located sources in this range."],
      d.unlocated.sources || d.unlocated.events ? ["note", `Not on the map: ${int(d.unlocated.sources)} sources (${int(d.unlocated.events)} events) whose address is in no located network.`] : null,
      d.truncated ? ["note", "This range has more sources than one query reads: the map and tables cover the busiest ones only, so quiet countries and networks may be missing."] : null,
      picked.capped ? ["note", `Flows drawn: the ${int(picked.flows.length)} busiest of ${int(picked.total)} country-to-sensor pairs, by ${st.size}.`] : null,
      lost.length ? ["note", `No position is known for sensor ${lost.join(", ")}: its traffic is counted but no flow is drawn to it.`] : null,
      offMap > 0 ? ["note", `${int(offMap)} countries came without coordinates and are only in the table.`] : null,
      ...Object.entries(d.errors).map(([i, m]) => ["note err", `${i}: ${m}`]),
    ].filter(Boolean);
    swap(dynNotes, JSON.stringify(notes), () => notes.map(([cls, text]) => el("p", { class: cls, text })));
  }

  function countryDetail(n) {
    const types = LOG_TYPES.map((lt) => [lt, Number(n.events_by_log_type?.[lt]) || 0]);
    const sensors = Object.entries(n.by_sensor || {}).sort((a, b) => b[1] - a[1]);
    const most = Math.max(1, ...types.map(([, v]) => v), ...sensors.map(([, v]) => v));
    const bar = (head, v, color) => el("div", { class: "map-bar" }, head, meter(v / most, { color }), el("span", { class: "n", text: int(v) }));
    return [
      el("div", { class: "map-detail-h" }, el("strong", { text: n.name || n.country }), chip(n.country), bandCell(n.max_band),
        button("clear", () => select(n.country), { class: "btn btn-mini", "data-k": "clear", "aria-label": "Clear the selected country" })),
      el("div", { class: "kpis" },
        el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "events" }), el("div", { class: "kpi-v", text: si(n.events) })),
        el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "sources" }), el("div", { class: "kpi-v", text: si(n.sources) })),
        el("div", { class: "kpi" }, el("div", { class: "kpi-l", text: "scored" }), el("div", { class: "kpi-v", text: int(n.scored) }))),
      el("h3", { text: "Events by log type" }),
      types.map(([lt, v]) => bar(logTypeChip(lt), v, SERIES[lt])),
      el("h3", { text: "Events by sensor" }),
      sensors.length ? sensors.map(([sid, v]) => bar(el("span", { class: "v", text: sid, title: sid }), v, null)) : el("p", { class: "note", text: "none recorded" }),
      el("h3", { text: "Top networks" }),
      table(["ASN", { label: "organisation", wrap: true }, { label: "sources", r: true }, { label: "events", r: true }],
        (n.top_asns || []).map((a) => ["AS" + a.asn, el("span", { class: "chips" }, el("span", { text: a.org || "—" }), a.hosting ? chip("hosting", "chip-host") : null), int(a.sources), int(a.events)]),
        { empty: "no network data" }),
      el("h3", { text: "Top sources" }),
      table(["source", { label: "events", r: true }, "band", { label: "score", r: true }],
        (n.top_sources || []).map((s) => [link(buildHash("sources", s.src_ip, rangeParams(st.range)), s.src_ip, { "data-k": "ip:" + s.src_ip }), int(s.events), bandCell(s.band), s.score == null ? "—" : String(s.score)]),
        { empty: "no sources listed" }),
    ].flat();
  }

  function paintDetail() {
    const d = st.data;
    const n = st.sel ? d.nodes.find((x) => x.country === st.sel) : null;
    setText(detailTag, n ? "selected" : st.sel ? st.sel : "none selected");
    if (n) return swapKeep(detailBox, JSON.stringify(["sel", n, rangeParams(st.range)]), () => countryDetail(n));
    const busiest = d.nodes.slice().sort((a, b) => b.events - a.events).slice(0, 8);
    const most = Math.max(1, ...busiest.map((x) => x.events));
    swapKeep(detailBox, JSON.stringify(["none", st.sel, busiest.map((x) => [x.country, x.name, x.events])]), () => [
      st.sel ? el("p", { class: "note", text: `${st.sel} has no located traffic in this range.` }) : null,
      el("p", { class: "note", text: "Select a country on the map or in the table to see its networks and its busiest sources." }),
      busiest.length ? el("h3", { text: "Busiest countries" }) : null,
      busiest.map((x) => el("div", { class: "map-bar" },
        button(x.name || x.country, () => select(x.country), { class: "val v", "data-k": "pick:" + x.country, "aria-label": `Select ${x.name || x.country}` }),
        meter(x.events / most), el("span", { class: "n", text: int(x.events) }))),
    ].flat());
  }

  function paintAsns() {
    const d = st.data;
    asnCols.forEach(([key], i) => {
      const dir = st.sort.key === key ? (st.sort.dir > 0 ? "ascending" : "descending") : null;
      if (dir) setAttr(asnTh[i], "aria-sort", dir); else asnTh[i].removeAttribute("aria-sort");
    });
    const sorted = sortAsns(d.asns, st.sort.key, st.sort.dir);
    const rows = st.allAsns ? sorted : sorted.slice(0, ASN_ROWS);
    setText(asnTag, `${int(d.asns.length)} networks`);
    swapKeep(asnBody, JSON.stringify([rows, st.asn]), () => rows.length ? rows.map((a) => {
      const chosen = st.asn === a.asn, cs = a.countries || [];
      const cell = (cls, ...kids) => el("td", { class: cls || null }, ...kids);
      const text = (cls, v) => el("td", { class: cls || null, text: v, title: v });
      return el("tr", { class: chosen ? "is-open" : null },
        cell("", button("AS" + a.asn, () => selectAsn(a.asn), { class: "val", "aria-pressed": String(chosen), "data-k": "asn:" + a.asn,
          "aria-label": `AS${a.asn}: ${chosen ? "stop highlighting" : "highlight"} its countries on the map` })),
        text("org", a.org || "—"),
        cell("", a.hosting ? chip("hosting", "chip-host") : el("span", { class: "dim", text: "—" })),
        text("", cs.slice(0, 12).join(" ") + (cs.length > 12 ? ` +${cs.length - 12}` : "") || "—"),
        text("r", int(a.sources)), text("r", int(a.events)), cell("", bandCell(a.max_band)));
    }) : [el("tr", {}, el("td", { colspan: asnCols.length, class: "dim", text: "no networks in this range" }))]);
    swapKeep(asnNote, JSON.stringify([sorted.length, st.allAsns]), () => sorted.length > ASN_ROWS ? el("p", { class: "note" },
      st.allAsns ? `all ${int(sorted.length)} networks shown ` : `first ${ASN_ROWS} of ${int(sorted.length)} in this order `,
      button(st.allAsns ? "show fewer" : "show all", () => { st.allAsns = !st.allAsns; paintAsns(); }, { class: "btn btn-mini", "data-k": "more" })) : null);
  }

  function paintTables() {
    const d = st.data;
    const byEvents = d.nodes.slice().sort((a, b) => b.events - a.events);
    swapKeep(countryBox, JSON.stringify([byEvents, st.sel]), () => {
      const t = table(["country", { label: "sources", r: true }, { label: "events", r: true }, { label: "cowrie", r: true }, { label: "decoy", r: true },
        { label: "suricata", r: true }, "max band", "top network"],
        byEvents.map((n) => [
          button(`${n.name || n.country} (${n.country})`, () => select(n.country), { class: "val", "aria-pressed": String(st.sel === n.country), "data-k": "c:" + n.country }),
          int(n.sources), int(n.events), ...LOG_TYPES.map((lt) => int(n.events_by_log_type?.[lt] ?? 0)), bandCell(n.max_band),
          n.top_asns?.[0] ? `AS${n.top_asns[0].asn} ${n.top_asns[0].org || ""}`.trim() : null]),
        { empty: "no located sources in this range", caption: "The map as a table: every country on it, busiest first. Selecting a country opens its detail." });
      t.classList.add("map-scroll");
      return t;
    });
    swap(sensorBox, JSON.stringify(d.sensors), () => table(["sensor", "provider", "region", { label: "events", r: true }, "on map"],
      d.sensors.map((s) => [s.id, s.provider, s.region, int(s.events), place(s.lon, s.lat) ? "yes" : "no position"]), { empty: "no sensors" }));
  }

  function paintFoot() {
    const db = st.data.geo_db;
    swap(attribution, JSON.stringify(db), () => {
      const href = attributionUrl(db), credit = db.attribution || "IP geolocation database";
      return [href ? link(href, credit) : el("span", { text: credit }),
        el("span", { text: ` (${[db.name, db.build].filter(Boolean).join(", build ")}) · land outlines: Natural Earth, public domain · ` })];
    });
    setText(stamp, `updated ${time(Date.now() / 1000)} UTC · refreshes every minute while visible`);
  }

  function paint() {
    hideTip();
    paintControls();
    paintMap();
    paintDetail();
    paintAsns();
    paintTables();
  }

  function update(data, nextRange) {
    st.range = nextRange;
    st.data = data;
    setText(rangeTag, `${time(data.from)} → ${time(data.to)} UTC`);
    paint();
    paintFoot();
  }

  node._map = { update };
  return { node, foot, update };
}

/* Shown instead of an empty map when the console has no geolocation database. */
function noDatabase(data, range, key) {
  const t = data.totals || { sources: 0, events: 0 };
  const node = el("div", { class: "grid" },
    panel("Traffic map", { span: "span-12", accent: "acc-yellow", tag: el("span", { class: "tag", text: "no geolocation database" }) },
      el("div", { class: "toolbar" }, rangePicker(range, (rp) => navigate("map", null, rp))),
      el("div", { class: "empty map-empty" },
        el("strong", { text: "The map has nothing to place sources with." }),
        el("p", { text: "This console has no IP geolocation database installed, so it cannot tell which country or network an address belongs to. Events are still collected and every other view works as usual." }),
        el("p", { text: "Once the database is installed (see the console README), this view fills in on its own; it checks again every minute." }),
        el("p", { class: "dim", text: `In this range: ${int(t.sources)} sources and ${int(t.events)} events, none of them located.` })),
      Object.entries(data.errors || {}).map(([i, m]) => el("p", { class: "note err", text: `${i}: ${m}` }))));
  node._map = { key, update: null };
  return node;
}

/* The contract's lists and counters, with blanks filled so a partial answer still renders. */
function tidy(d) {
  return { ...d, sensors: d.sensors || [], nodes: d.nodes || [], asns: d.asns || [], errors: d.errors || {},
    unlocated: { sources: 0, events: 0, ...d.unlocated }, totals: { sources: 0, events: 0, ...d.totals } };
}

export async function render(root, route, ctx) {
  const range = resolveRange(route.params);
  const live = ctx.refresh && root.firstElementChild && root.firstElementChild._map ? root.firstElementChild._map : null;
  if (!live) root.replaceChildren(el("div", { class: "empty", text: "loading map…" }));
  const data = tidy(await api.get("/api/v1/map", { from: range.from, to: range.to }));
  if (!ctx.alive()) return;
  if (data.geo_db) {
    // on a refresh the view on screen takes the new numbers in place: selection, focus, scroll and animation carry on
    if (live && live.update) live.update(data, range);
    else {
      const view = build(route, range);
      root.replaceChildren(view.node, view.foot);
      view.update(data, range);
    }
  } else {
    const key = JSON.stringify([data.totals, data.errors, rangeParams(range)]);
    if (!live || live.key !== key) root.replaceChildren(noDatabase(data, range, key));
  }
  ctx.refreshIn(REFRESH_MS);
}
