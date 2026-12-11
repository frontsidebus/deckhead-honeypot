/* Hits table shared by Search and Hunts: selectable columns, expandable rows with pretty JSON,
   click-to-filter values, the model's reading of one event on request, and client-side export of
   the current page. */

import { eventReading } from "./analysis.js";
import { button, el, on } from "./dom.js";
import { cell, flatten, pick, time } from "./fmt.js";

function valueCell(field, value, onFilter) {
  const td = el("td");
  const text = field === "timestamp" ? time(value, true) : cell(value);
  if (!text) { td.textContent = "—"; td.setAttribute("class", "dim"); return td; }
  td.title = cell(value, 2000);
  const scalar = value != null && typeof value !== "object";
  if (onFilter && scalar && field !== "timestamp" && !field.startsWith("_")) {
    td.append(on(el("button", { type: "button", class: "val", text, "aria-label": `filter ${field} is ${text}; hold Alt to exclude` }),
      "click", (e) => onFilter(field, value, e.altKey)));
  } else td.textContent = text;
  return td;
}

function detail(hit, onFilter, analyse) {
  const dl = el("dl", { class: "kv" });
  for (const [k, v] of flatten(hit)) {
    if (k.startsWith("_")) continue;
    const scalar = v != null && typeof v !== "object";
    const ops = el("span", { class: "ops" });
    if (onFilter && scalar && k !== "timestamp") {
      ops.append(button("+", () => onFilter(k, v, false), { class: "btn btn-mini", "aria-label": `filter ${k} is this value`, title: "filter for this value" }),
        button("−", () => onFilter(k, v, true), { class: "btn btn-mini neg", "aria-label": `exclude ${k} with this value`, title: "exclude this value" }));
    }
    dl.append(el("dt", { text: k }), ops, el("dd", { text: cell(v, 4000) }));
  }
  const pre = el("pre", { class: "json", tabindex: "0", "aria-label": "event JSON" });
  pre.textContent = JSON.stringify(hit, (k, v) => (k.startsWith("_") ? undefined : v), 2);
  return el("div", {}, analyse ? eventReading(hit, analyse) : null, dl, el("details", {}, el("summary", { class: "note", text: "raw JSON" }), pre));
}

/* hits: raw documents. columns: dotted field names. onFilter(field, value, negate) or null.
   analyse: an `eventAnalyser` (analysis.js) to offer a reading of each event, or null. */
export function hitsTable(hits, columns, { onFilter = null, empty = "no events match", analyse = null } = {}) {
  const head = el("tr", {}, el("th", { scope: "col" }, el("span", { class: "dim", text: "" })), columns.map((c) => el("th", { scope: "col", text: c })));
  const body = el("tbody");
  if (!hits.length) body.append(el("tr", {}, el("td", { colspan: columns.length + 1, class: "dim", text: empty })));
  hits.forEach((hit, i) => {
    const toggle = el("button", { type: "button", class: "btn btn-mini", "aria-expanded": "false", "aria-label": "show event " + (i + 1), text: "▸" });
    const row = el("tr", {}, el("td", {}, toggle), columns.map((c) => valueCell(c, pick(hit, c), onFilter)));
    let open = null;
    const flip = () => {
      if (open) { open.remove(); open = null; }
      else { open = el("tr", { class: "detail" }, el("td", { colspan: columns.length + 1 }, detail(hit, onFilter, analyse))); row.after(open); }
      toggle.setAttribute("aria-expanded", String(!!open));
      toggle.textContent = open ? "▾" : "▸";
      row.setAttribute("class", open ? "is-open" : "");
    };
    on(toggle, "click", flip);
    on(row, "dblclick", flip);
    body.append(row);
  });
  return el("div", { class: "table-wrap" }, el("table", { class: "tbl" }, el("thead", {}, head), body));
}

export function columnPicker(all, selected, onChange) {
  const menu = el("div", { class: "cols-menu" });
  for (const f of all) {
    const box = el("input", { type: "checkbox", checked: selected.includes(f) });
    on(box, "change", () => {
      const next = box.checked ? [...selected, f] : selected.filter((x) => x !== f);
      if (next.length) onChange(next); else box.checked = true;
    });
    menu.append(el("label", {}, box, f));
  }
  return el("details", { class: "cols" }, el("summary", { class: "btn", text: `columns (${selected.length})` }), menu);
}

/* ---- export of the page in view; built in the browser, nothing is requested from the server ---- */
export function download(name, mime, text) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = el("a", { download: name });
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* CSV cell: quoted, and neutralised against spreadsheet formula injection (the data is hostile). */
export function csvCell(v) {
  let s = cell(v, 32000);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

export function toCsv(hits, columns) {
  return [columns.map(csvCell).join(","), ...hits.map((h) => columns.map((c) => csvCell(pick(h, c))).join(","))].join("\r\n") + "\r\n";
}

export function exportButtons(getHits, getColumns, name) {
  const stamp = () => new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const clean = (h) => JSON.stringify(h, (k, v) => (k.startsWith("_") ? undefined : v));
  return [
    button("CSV", () => download(`${name}-${stamp()}.csv`, "text/csv", toCsv(getHits(), getColumns())), { title: "export this page as CSV" }),
    button("NDJSON", () => download(`${name}-${stamp()}.ndjson`, "application/x-ndjson", getHits().map(clean).join("\n") + "\n"), { title: "export this page as NDJSON" }),
  ];
}
