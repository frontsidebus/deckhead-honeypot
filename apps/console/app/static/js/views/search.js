import { eventAnalyser } from "../analysis.js";
import * as api from "../api.js";
import { SERIES, histogram } from "../charts.js";
import { button, el, meter, on, panel } from "../dom.js";
import { int, qvalue } from "../fmt.js";
import { navigate, rangeParams, rangePicker, resolveRange } from "../state.js";
import { columnPicker, exportButtons, hitsTable } from "../table.js";

const PAGE_SIZES = [25, 50, 100, 250, 500];
const DEFAULT_INDEX = "deckhead-decoy";
let catalogue = null; // /api/v1/indexes, fetched once per page load

export async function indexes() {
  if (!catalogue) catalogue = api.get("/api/v1/indexes").catch((e) => { catalogue = null; throw e; });
  return catalogue;
}

export function addFilter(query, field, value, negate) {
  const clause = `${negate ? "NOT " : ""}${field}:${qvalue(value)}`;
  const q = (query || "").trim();
  if (!q || q === "*") return negate ? "* AND " + clause : clause;
  return /\sOR\s/i.test(q) ? `(${q}) AND ${clause}` : `${q} AND ${clause}`;
}

/* Query input with field-name completion: an ARIA combobox over the index's field list. */
function queryBox(value, getFields, onSubmit) {
  const list = el("ul", { class: "suggest", role: "listbox", id: "q-suggest", hidden: true });
  const input = el("input", { type: "search", id: "q", value, placeholder: 'field:value AND NOT other:"a phrase"', autocomplete: "off", spellcheck: "false",
    role: "combobox", "aria-autocomplete": "list", "aria-expanded": "false", "aria-controls": "q-suggest", maxlength: "2000" });
  let items = [], active = -1;
  const word = () => {
    const m = /(?:^|[\s(])([A-Za-z_][\w.\-]*)$/.exec(input.value.slice(0, input.selectionStart));
    return m ? m[1] : "";
  };
  const close = () => { list.hidden = true; items = []; active = -1; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant"); };
  const mark = () => {
    items.forEach((li, i) => li.setAttribute("aria-selected", String(i === active)));
    if (active >= 0) { input.setAttribute("aria-activedescendant", items[active].id); items[active].scrollIntoView({ block: "nearest" }); }
  };
  const accept = (field) => {
    const pos = input.selectionStart, w = word();
    input.value = input.value.slice(0, pos - w.length) + field + ":" + input.value.slice(pos);
    const caret = pos - w.length + field.length + 1;
    input.setSelectionRange(caret, caret);
    close();
    input.focus();
  };
  const open = () => {
    const w = word().toLowerCase();
    if (w.length < 1 || /^(and|or|not)$/.test(w)) return close();
    const fields = getFields();
    const hits = [...fields.filter((f) => f.toLowerCase().startsWith(w)), ...fields.filter((f) => !f.toLowerCase().startsWith(w) && f.toLowerCase().includes(w))].slice(0, 10);
    if (!hits.length) return close();
    items = hits.map((f, i) => on(el("li", { role: "option", id: "q-opt-" + i, text: f }), "mousedown", (e) => { e.preventDefault(); accept(f); }));
    active = -1;
    list.replaceChildren(...items);
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
  };
  on(input, "input", open);
  on(input, "blur", () => setTimeout(close, 100));
  on(input, "keydown", (e) => {
    if (!list.hidden && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      active = (active + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
      mark();
    } else if (!list.hidden && active >= 0 && (e.key === "Enter" || e.key === "Tab")) {
      e.preventDefault();
      accept(items[active].textContent);
    } else if (e.key === "Escape") close();
    else if (e.key === "Enter") onSubmit();
  });
  return { input, node: el("label", { class: "fld grow" }, "Query", el("span", { class: "combo" }, input, list)) };
}

/* A question in plain language, turned into a query by the model. The query lands in the query box
   and runs like a typed one; what was asked, and what the model says its query matches, stays above
   the results until the query is changed. */
let asked = null; // the last answer of /api/v1/search/ask, kept across the navigation it causes

function askBox(state, analysis, limits, go) {
  const a = analysis || {};
  const mine = () => asked && asked.index === state.index && asked.query === state.q;
  const input = el("input", { type: "text", id: "ask", value: mine() ? asked.text : "", autocomplete: "off", disabled: !a.enabled,
    maxlength: String(limits.max_question_len || 400),
    placeholder: a.enabled ? "in plain language: failed ssh logins as root in the last 6 hours" : a.problem || "off: no model endpoint is configured" });
  const note = el("p", { class: "note", role: "status", "aria-live": "polite" });
  const paint = () => {
    note.setAttribute("class", "note");
    note.textContent = mine()
      ? `${asked.model || "the model"} wrote the query above for “${asked.text}”${asked.explanation ? ": " + asked.explanation : "."}${asked.range_limited ? " The period asked for is longer than the console searches; the range is the longest it allows." : ""} Read it before relying on what it finds.`
      : "";
  };
  const submit = async () => {
    const text = input.value.trim();
    if (!a.enabled || text.length < 3 || btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "writing…";
    note.setAttribute("class", "note");
    note.textContent = "waiting for the model to write a query…";
    try {
      const d = await api.post("/api/v1/search/ask", { index: state.index, text, from: state.range.from, to: state.range.to });
      asked = { ...d, text };
      // a period the question named: a preset when it is one, else the exact range it came to
      const rp = d.range ? { r: d.range } : d.range_s ? { from: d.from, to: d.to } : null;
      go({ index: d.index, q: d.query, offset: 0, ...(rp ? { rangeParams: rp } : {}) });
      paint(); // the route did not change when the same query came back
    } catch (e) {
      note.setAttribute("class", "note err");
      note.textContent = e.message;
    }
    btn.disabled = false;
    btn.textContent = "Ask";
  };
  const btn = button("Ask", submit, { class: "btn", disabled: !a.enabled, title: a.enabled ? "have the model write a query for this question" : null });
  on(input, "keydown", (e) => { if (e.key === "Enter") submit(); });
  paint();
  return el("div", { class: "ask" }, el("div", { class: "toolbar" }, el("label", { class: "fld grow" }, "Ask", input), btn), note);
}

function facetPanel(index, state, meta, go) {
  const body = el("div", { text: "" }, el("p", { class: "note", text: "loading facets…" }));
  const p = panel("Facets", { accent: "acc-purple" }, body);
  api.post("/api/v1/facets", { index, query: state.q, from: state.range.from, to: state.range.to, fields: meta.facet_fields.slice(0, 12), size: 8 })
    .then((d) => {
      const blocks = Object.entries(d.facets).filter(([, f]) => f.buckets.length || f.error).map(([field, f]) => {
        const max = Math.max(1, ...f.buckets.map((b) => b.count));
        return el("div", { class: "facet" },
          el("div", { class: "facet-h" }, el("span", { text: field }), el("span", { class: "dim", text: f.error ? "unavailable" : String(f.buckets.length) })),
          f.error ? el("p", { class: "note err", text: f.error }) : null,
          f.buckets.map((b) => el("div", {},
            el("div", { class: "facet-row" },
              el("span", { class: "v", text: String(b.value), title: String(b.value) }),
              el("span", { class: "n", text: int(b.count) }),
              el("span", { class: "ops" },
                button("+", () => go({ q: addFilter(state.q, field, b.value, false), p: 0 }), { class: "btn btn-mini", "aria-label": `filter ${field} is ${b.value}` }),
                button("−", () => go({ q: addFilter(state.q, field, b.value, true), p: 0 }), { class: "btn btn-mini neg", "aria-label": `exclude ${field} ${b.value}` }))),
            meter(b.count / max, { color: SERIES.suricata }))));
      });
      body.replaceChildren(...(blocks.length ? blocks : [el("p", { class: "note", text: "no facet values in this result" })]));
    })
    .catch((e) => body.replaceChildren(el("p", { class: "note err", text: e.message })));
  return p;
}

export function pager(count, offset, limit, maxOffset, go) {
  const last = Math.min(count, offset + limit);
  return el("div", { class: "pager" },
    button("‹ prev", () => go(Math.max(0, offset - limit)), { disabled: offset <= 0 }),
    el("span", { text: count ? `${int(offset + 1)}–${int(last)} of ${int(count)}` : "0 results" }),
    button("next ›", () => go(offset + limit), { disabled: last >= count || offset + limit > maxOffset }));
}

export async function render(root, route, ctx) {
  const cat = await indexes();
  if (!ctx.alive()) return;
  const p = route.params;
  const meta = cat.indexes.find((i) => i.index === p.i) || cat.indexes.find((i) => i.index === DEFAULT_INDEX) || cat.indexes[0];
  const state = {
    index: meta.index, q: p.q || "*", range: resolveRange(p), offset: Math.max(0, Number(p.p) || 0),
    limit: PAGE_SIZES.includes(Number(p.n)) ? Number(p.n) : 50, sort: p.s === "asc" ? "asc" : "desc",
    cols: p.c ? p.c.split(",").filter((c) => /^[A-Za-z_][\w.\-]*$/.test(c)).slice(0, 16) : meta.default_columns,
  };
  if (!state.cols.length) state.cols = meta.default_columns;
  const go = (patch, opts) => {
    const s = { ...state, ...patch };
    const custom = s.cols.join(",") !== (cat.indexes.find((i) => i.index === s.index) || meta).default_columns.join(",");
    navigate("search", null, {
      i: s.index, q: s.q === "*" ? null : s.q, ...(patch.rangeParams || rangeParams(state.range)), p: s.offset || null,
      n: s.limit === 50 ? null : s.limit, s: s.sort === "asc" ? "asc" : null, c: custom && s.index === state.index ? s.cols.join(",") : null,
    }, opts);
  };

  const indexSel = el("select", { id: "ix" }, cat.indexes.map((i) => el("option", { value: i.index, text: i.log_type + (i.ok ? "" : " (unavailable)"), selected: i.index === state.index })));
  on(indexSel, "change", () => go({ index: indexSel.value, offset: 0, q: "*" }));
  const qb = queryBox(state.q === "*" ? "" : state.q, () => meta.fields, () => submit());
  const submit = () => go({ q: qb.input.value.trim() || "*", offset: 0 });
  const sizeSel = el("select", {}, PAGE_SIZES.map((n) => el("option", { value: n, text: String(n), selected: n === state.limit })));
  on(sizeSel, "change", () => go({ limit: Number(sizeSel.value), offset: 0 }));
  const sortSel = el("select", {}, el("option", { value: "desc", text: "newest first", selected: state.sort === "desc" }), el("option", { value: "asc", text: "oldest first", selected: state.sort === "asc" }));
  on(sortSel, "change", () => go({ sort: sortSel.value, offset: 0 }));
  const bar = panel("Search", { tag: el("span", { class: "tag", text: meta.ok ? `${int(meta.docs)} docs indexed` : "index unavailable" }) },
    el("div", { class: "toolbar" },
      el("label", { class: "fld" }, "Index", indexSel), qb.node,
      rangePicker(state.range, (rp) => go({ rangeParams: rp, offset: 0 })),
      el("label", { class: "fld" }, "Order", sortSel), el("label", { class: "fld" }, "Page", sizeSel),
      button("Run", submit, { class: "btn btn-go" })),
    el("p", { class: "note", text: "Lucene-style: field:value, \"phrases\", AND / OR / NOT, field:[a TO b], field:IN [a b], field:* for exists. Click a value to filter on it, Alt-click to exclude it." }),
    askBox(state, cat.analysis, cat.limits, go));

  const results = el("div", { class: "stack" }, el("div", { class: "empty", text: "searching…" }));
  const side = el("div", { class: "stack" });
  root.replaceChildren(bar, el("div", { class: "search-body" }, side, results));
  if (ctx.focusQuery) qb.input.focus();

  let d;
  try {
    d = await api.post("/api/v1/search", { index: state.index, query: state.q, from: state.range.from, to: state.range.to, limit: state.limit, offset: state.offset, sort: state.sort });
  } catch (e) {
    if (ctx.alive()) results.replaceChildren(el("div", { class: "empty note err", text: e.message }));
    return;
  }
  if (!ctx.alive()) return;
  const onFilter = (field, value, negate) => go({ q: addFilter(state.q, field, value, negate), offset: 0 });
  const allCols = [...new Set([...state.cols, ...meta.fields])];
  results.replaceChildren(
    panel("Events over time", { tag: el("span", { class: "tag", text: `${int(d.count)} events · ${d.took_ms ?? "?"} ms` }) },
      histogram(d.histogram.buckets, { from: d.from, to: d.to, step: d.histogram.interval_s, color: SERIES[meta.log_type], onZoom: (a, b) => go({ rangeParams: { from: a, to: b }, offset: 0 }) })),
    panel("Events", { accent: "acc-magenta", tag: el("span", { class: "toolbar" },
        columnPicker(allCols, state.cols, (cols) => go({ cols }, { replace: true })), ...exportButtons(() => d.hits, () => state.cols, state.index)) },
      pager(d.count, d.offset, d.limit, cat.limits.max_offset, (offset) => go({ offset })),
      hitsTable(d.hits, state.cols, { onFilter, analyse: eventAnalyser(state.index, cat.analysis) })));
  side.replaceChildren(facetPanel(state.index, state, meta, (patch) => go({ ...patch, offset: 0 })));
}
