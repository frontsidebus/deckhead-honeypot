/* Formatting. Everything returns plain strings. */

export const int = (v) => (v == null ? "—" : Math.round(v).toLocaleString("en-US"));

export function si(v) {
  if (v == null) return "—";
  const a = Math.abs(v);
  if (a >= 1e9) return (v / 1e9).toFixed(2) + "G";
  if (a >= 1e6) return (v / 1e6).toFixed(a >= 1e7 ? 1 : 2) + "M";
  if (a >= 1e4) return (v / 1e3).toFixed(1) + "k";
  return Math.round(v).toLocaleString("en-US");
}

/* A sensor's own outbound traffic (fleet API `outbound`) in one cell: events, then the busiest destination ports.
   null means nothing was measured: the sensor's address has not been learned yet (`learned` false), or it
   has and Suricata could not be asked. */
export function outbound(o, learned = true) {
  if (o == null) return learned ? "—" : "not learned yet";
  const ports = (o.top_ports || []).map((p) => ":" + p.port).join(" ");
  return int(o.events_24h ?? 0) + (ports ? " · " + ports : "");
}

export function bytes(v) {
  if (v == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + " " + u[i];
}

export function age(s) {
  if (s == null) return "—";
  if (s < 90) return Math.round(s) + "s";
  if (s < 5400) return Math.round(s / 60) + "m";
  if (s < 172800) return (s / 3600).toFixed(1) + "h";
  return (s / 86400).toFixed(1) + "d";
}

export function secs(v) {
  if (v == null) return "—";
  if (v < 1) return Math.round(v * 1000) + " ms";
  if (v < 120) return v.toFixed(v < 10 ? 2 : 1) + " s";
  return age(v);
}

/* seconds relative to a moment: "−2.31 s", "+4.0 s", "0" */
export function offset(v) {
  if (v == null || Number.isNaN(v)) return "—";
  if (v === 0) return "0";
  return (v < 0 ? "\u2212" : "+") + secs(Math.abs(v));
}

/* The state of the signals' analysis (brief API `analysis`) in one line. */
export function analysisStatus(a) {
  if (!a || !a.enabled) return (a && a.problem) || "analysis off: no model endpoint is configured";
  const model = a.model ? " · " + a.model : "";
  if (a.running) return (a.generated_at != null ? "analysing again…" : "analysing…") + model;
  if (a.generated_at != null) return `analysed ${age(a.age_s)} ago${a.duration_s != null ? " in " + secs(a.duration_s) : ""}${model}`;
  return (a.error ? "analysis failed" : "not analysed yet") + model;
}

const pad = (n) => String(n).padStart(2, "0");

/* epoch seconds or an RFC 3339 string -> "MM-DD HH:MM:SS" in UTC */
export function time(v, withMs = false) {
  if (v == null) return "—";
  const d = new Date(typeof v === "number" ? v * 1000 : v);
  if (Number.isNaN(d.getTime())) return String(v);
  const base = `${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
  return withMs ? base + "." + String(d.getUTCMilliseconds()).padStart(3, "0") : base;
}

export function bucketLabel(t, stepS) {
  const d = new Date(t * 1000);
  const day = `${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  if (stepS >= 86400) return day;
  const hm = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  return stepS >= 60 ? `${day} ${hm}` : `${hm}:${pad(d.getUTCSeconds())}`;
}

/* epoch seconds -> "YYYY-MM-DD HH:MM[:SS]" in UTC, the form parseUtc reads back.
   Seconds are kept when set, so a range zoomed from a chart survives Apply unchanged. */
export function formatUtc(t) {
  const d = new Date(Math.floor(t) * 1000);
  const s = d.getUTCSeconds();
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}` + (s ? ":" + pad(s) : "");
}

const UNIT_S = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
const ABS_RE = /^(\d{4})-(\d{2})-(\d{2})(?:(?:\s+|t)(\d{2}):(\d{2})(?::(\d{2}))?z?)?$/i;
const REL_RE = /^now(?:\s*-\s*(\d+)([smhdw]))?$/i;
const MIN_S = Date.UTC(2000, 0, 1) / 1000, MAX_S = Date.UTC(2101, 0, 1) / 1000;

/* "YYYY-MM-DD[ HH:MM[:SS]]" (UTC), "now" or "now-<n><s|m|h|d|w>" -> epoch seconds, else null.
   A date without a time is midnight; with `end` it is the next midnight, so a "to" date covers its whole day.
   Fields are checked by hand because Date.parse reads a bare date-time as local time and rolls 02-30 into March. */
export function parseUtc(text, nowS, { end = false } = {}) {
  const s = String(text ?? "").trim();
  const rel = REL_RE.exec(s);
  if (rel) {
    const t = Math.floor(nowS) - (rel[1] ? Number(rel[1]) * UNIT_S[rel[2].toLowerCase()] : 0);
    return t >= MIN_S && t < MAX_S ? t : null;
  }
  const m = ABS_RE.exec(s);
  if (!m) return null;
  const [y, mo, d, h, mi, sec] = m.slice(1).map((v) => Number(v ?? 0));
  if (y < 2000 || y > 2100) return null;
  const date = new Date(Date.UTC(y, mo - 1, d, h, mi, sec));
  if (date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d || date.getUTCHours() !== h || date.getUTCMinutes() !== mi || date.getUTCSeconds() !== sec) return null;
  return date.getTime() / 1000 + (end && m[4] == null ? 86400 : 0);
}

/* A cell value as text: arrays joined, objects as compact JSON, long values clipped. */
export function cell(v, max = 240) {
  if (v == null) return "";
  let s;
  if (Array.isArray(v)) s = v.map((x) => (x != null && typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ");
  else if (typeof v === "object") s = JSON.stringify(v);
  else s = String(v);
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

/* Read "a.b.c" from nested objects or flat dotted keys. */
export function pick(obj, path) {
  if (obj == null || typeof obj !== "object") return undefined;
  if (Object.prototype.hasOwnProperty.call(obj, path)) return obj[path];
  const parts = path.split(".");
  for (let i = parts.length - 1; i > 0; i--) {
    const head = parts.slice(0, i).join(".");
    if (Object.prototype.hasOwnProperty.call(obj, head)) {
      const v = pick(obj[head], parts.slice(i).join("."));
      if (v !== undefined) return v;
    }
  }
  return undefined;
}

export function flatten(obj, prefix = "", out = []) {
  for (const [k, v] of Object.entries(obj || {})) {
    const key = prefix ? prefix + "." + k : k;
    if (v != null && typeof v === "object" && !Array.isArray(v)) flatten(v, key, out);
    else out.push([key, v]);
  }
  return out;
}

/* Quickwit term or phrase for a value. */
export function qvalue(v) {
  const s = String(v);
  return /^[A-Za-z0-9_.\-]+$/.test(s) ? s : '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}
