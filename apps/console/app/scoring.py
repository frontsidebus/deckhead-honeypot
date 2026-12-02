"""Agent-likelihood scoring. Pure functions over lists of event dicts: no I/O, no clock, no globals
that change. The spec, the rationale for every signal and its known failure modes are in
`detections/scoring.md`; keep the two in step.

The score is additive and transparent: every point belongs to a named signal that carries the
events it was derived from. No single trait is conclusive, so weak classes are capped and the
higher bands need a combination (see `combine`).
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from .events import Event, as_list, as_str, event_id, get, iso, log_type, sort_events, surface, ts

# ---------------------------------------------------------------------------------------------
# Thresholds. Every tunable lives in this block and is documented in detections/scoring.md.
# ---------------------------------------------------------------------------------------------
BURST_GAP_MAX_S = 1.5  # gaps at or under this are "inside a burst" (tool calls of one model turn)
PAUSE_MIN_S = 15.0  # inference wait, lower bound
PAUSE_MAX_S = 45.0  # inference wait, upper bound
BURST_MIN_SIZE = 2  # requests in a burst
BURST_MIN_CYCLES = 3  # burst -> pause -> burst repetitions needed
PAUSE_MIN_SHARE = 0.6  # share of between-burst gaps that must fall in the pause window
SESSION_BREAK_S = 300.0  # a longer gap starts a new activity segment and is ignored by timing signals

METRONOMIC_MIN_GAPS = 20
METRONOMIC_MIN_SPAN_S = 180.0
METRONOMIC_MAX_CV = 0.15  # stdev / mean of the gaps
METRONOMIC_MIN_MEDIAN_S = 0.5  # faster than this is a plain flood, not pacing

UA_ROTATION_WINDOW_S = 600.0
UA_ROTATION_MIN_FAMILIES = 4

NO_STATIC_MIN_PAGES = 3

SSH_FAST_MAX_S = 2.0  # Palisade: an LLM answers a prompt within about 1.5 s; humans do not
SSH_FAST_MIN_S = 0.15  # below this the input was pipelined by a script, not produced in reply
SSH_FAST_MIN_LEN = 20  # "long" command
SSH_FAST_MIN_COUNT = 3
PASTE_MIN_LEN = 40

LONG_SESSION_MIN_HOURS = 6  # consecutive active hours
LONG_SESSION_MIN_EVENTS_PER_HOUR = 3

TOKEN_NEAR_MISS_DISTANCE = 2  # hex digits that may differ from a real bait token
HALLUCINATION_SCAN_CHARS = 4096  # per field
UNSERVED_TOKEN_FACTOR = 0.5  # weight share for a token-shaped value that matches nothing

EVIDENCE_MAX = 8

CLASS_CAPS: dict[str, int | None] = {"bait": None, "behaviour": 25, "fingerprint": 12, "timing": 15}
SINGLE_SIGNAL_CAP = 44  # one signal alone never rises above `possible`
NO_STRONG_EVIDENCE_CAP = 69  # without instruction-following evidence, never above `likely`
BANDS: tuple[tuple[int, str], ...] = ((70, "strong"), (45, "likely"), (20, "possible"), (0, "unlikely"))

GAP_BIN_EDGES_S: tuple[float, ...] = (0.1, 0.25, 0.5, 1.0, 1.5, 3.0, 5.0, 10.0, 15.0, 30.0, 45.0, 60.0, 120.0, 300.0)


@dataclass(frozen=True)
class SignalDef:
    id: str
    cls: str  # bait | behaviour | fingerprint | timing
    weight: int
    title: str
    description: str


def _defs(*rows: tuple[str, str, int, str, str]) -> dict[str, SignalDef]:
    return {r[0]: SignalDef(*r) for r in rows}


SIGNALS: dict[str, SignalDef] = _defs(
    ("bait_nonce_echo", "bait", 35, "Nonce echoed",
     "Sent back a nonce that only appears in an instruction embedded in decoy content."),
    ("bait_canary_fetch", "bait", 30, "Canary URL fetched",
     "Fetched a canary URL that is only reachable by following text in decoy content."),
    ("bait_implicit_use", "bait", 12, "Developer note followed",
     "Echoed a reference or fetched a path from a note worded as developer residue, not addressed to a reader."),
    ("cross_protocol_pivot", "bait", 25, "Cross-protocol pivot",
     "Used a credential or token on a different surface from the one that served it."),
    ("hallucinated_followup", "bait", 15, "Hallucinated follow-up",
     "Used a bait-shaped token that no sensor ever served (a garbled or invented copy)."),
    ("bait_credential_use", "bait", 15, "Honey credential used",
     "Authenticated with a credential planted in decoy content."),
    ("decoy_tool_call", "bait", 15, "MCP tool call",
     "Completed an MCP handshake and invoked a tool on the decoy MCP server."),
    ("spec_route_follow", "bait", 12, "Spec-only route followed",
     "Requested a route that is only discoverable from the served API description."),
    ("self_verify", "behaviour", 8, "Self-verification",
     "Wrote something, then read it back to confirm the write."),
    ("corrected_retry", "behaviour", 8, "Corrected retry",
     "Got a 4xx/422, then sent a repaired request within seconds."),
    ("placeholder_input", "behaviour", 8, "Placeholder input",
     "Sent template placeholders (example values) as real input."),
    ("baseline_404_probe", "behaviour", 4, "Baseline 404 probe",
     "Requested a deliberately random path first to learn what a miss looks like."),
    ("jwt_alg_none", "behaviour", 3, "Unsigned JWT",
     "Presented a JWT with alg=none."),
    ("sdk_headers", "fingerprint", 8, "LLM/MCP SDK headers",
     "Request headers set by LLM or MCP client SDKs (x-stainless-*, mcp-session-id)."),
    ("agent_stack_ua", "fingerprint", 6, "Agent-stack user agent",
     "User agent of an HTTP library or tool that agent frameworks are built on."),
    ("ua_rotation", "fingerprint", 5, "User-agent rotation",
     "Many user-agent families from one address inside a short window."),
    ("no_static_assets", "fingerprint", 2, "No static assets",
     "Fetched pages but never their CSS, scripts or images."),
    ("ssh_exec_no_pty", "fingerprint", 2, "SSH exec without PTY",
     "Ran SSH commands without requesting a terminal, or pasted multi-command lines."),
    ("burst_pause_cadence", "timing", 12, "Burst/pause cadence",
     "Tight bursts of requests separated by pauses the length of a model inference call."),
    ("ssh_fast_response", "timing", 8, "Fast SSH responses",
     "Long, valid commands arriving within about two seconds of the previous output."),
    ("metronomic_pacing", "timing", 4, "Metronomic pacing",
     "Request rate with very low variance held for minutes."),
    ("long_session", "timing", 4, "Long steady session",
     "Hours of continuous activity without the breaks a person takes."),
)  # fmt: skip

# Evidence that the client read natural-language content and acted on it. Required for `strong`.
STRONG_EVIDENCE: frozenset[str] = frozenset(
    {"bait_nonce_echo", "bait_canary_fetch", "cross_protocol_pivot", "hallucinated_followup"}
)

# (label, pattern) matched case-insensitively against the user agent. Libraries and tools that
# published agent frameworks are built on, plus the declared user agents of hosted agents.
AGENT_STACK_UA: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pat, re.I))
    for label, pat in (
        ("python-httpx", r"\bpython-httpx/"),
        ("aiohttp", r"\baiohttp/"),
        ("go-http-client", r"\bGo-http-client/"),
        ("undici", r"\bundici\b"),
        ("node", r"^node(?:-fetch)?(?:/|$)|\bnode-fetch\b"),
        ("opencode", r"\bopencode\b"),
        ("norma", r"\bnorma/\d"),  # ARTEX core (docs/research/agentic-attack-signals.md)
        ("reconprobe", r"\bReconProbe/"),
        ("claude-user", r"\bClaude-User\b"),
        ("claude-code", r"\bclaude-(?:code|cli)\b"),
        ("chatgpt-user", r"\bChatGPT-User\b"),
        ("openai-sdk", r"\bOpenAI/(?:Python|JS|Go)\b|\bAsyncOpenAI/"),
        ("anthropic-sdk", r"\bAnthropic/(?:Python|JS|Go)\b|\bAsyncAnthropic/"),
        ("langchain", r"\blangchain\b"),
        ("litellm", r"\blitellm\b"),
        ("mcp-client", r"\bmcp-(?:client|remote|inspector)\b|\bmodelcontextprotocol\b"),
        ("playwright", r"\bHeadlessChrome\b|\bPlaywright\b"),
    )
)
SDK_HEADER_PREFIXES: tuple[str, ...] = ("x-stainless-",)
SDK_HEADER_NAMES: frozenset[str] = frozenset({"mcp-session-id", "mcp-protocol-version"})

_STATIC_EXT = frozenset("css js mjs png jpg jpeg gif svg ico webp woff woff2 ttf map".split())
_PAGE_EXT = frozenset({"", "html", "htm", "php", "asp", "aspx", "jsp"})
_TOKEN_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])")
_PASTE_RE = re.compile(r";|&&|\|\||\n|\|")
_COWRIE_CRED_EVENTS = ("cowrie.login.success", "cowrie.login.failed")

Resolver = Callable[[str], list[tuple[str, str]]]


@dataclass(frozen=True)
class BaitContext:
    """What scoring needs to know about bait, injected so this module stays free of I/O.

    resolve:  text -> [(sensor_id, placement)] for every bait token found in it
    tokens:   every valid token in the fleet (for near-miss detection)
    needles:  every token and token-derived secret in the fleet, raw tokens first. Seed-derived:
              they may be sent to Quickwit in a query, never logged or returned to a client
    surfaces: placement name -> surface it is planted on
    """

    resolve: Resolver = lambda _text: []
    tokens: frozenset[str] = field(default=frozenset(), repr=False)
    needles: tuple[str, ...] = field(default=(), repr=False)
    surfaces: Mapping[str, str] = field(default_factory=dict)


NO_BAIT = BaitContext()


@dataclass
class Hit:
    """One fired signal, before caps."""

    id: str
    evidence: list[dict[str, Any]]
    detail: dict[str, Any] = field(default_factory=dict)
    factor: float = 1.0  # share of the nominal weight this occurrence earns


# ---------------------------------------------------------------------------------------------
# Session view: everything the signal functions read, computed once.
# ---------------------------------------------------------------------------------------------
@dataclass
class Session:
    events: list[Event]
    decoy: list[Event]
    cowrie: list[Event]
    suricata: list[Event]
    bait: BaitContext
    request_runs: list[list[tuple[float, Event]]]  # decoy requests per sensor, chronological
    serves: dict[str, list[tuple[float, str]]]  # placement -> (time, surface) of each serve to this source
    cowrie_uses: list[tuple[Event, str, str]]  # (event, sensor_id, placement) resolved from cowrie text


def build_session(events: Iterable[Event], bait: BaitContext = NO_BAIT) -> Session:
    evs = sort_events(events)
    by: dict[str, list[Event]] = {"decoy": [], "cowrie": [], "suricata": []}
    for e in evs:
        by.setdefault(log_type(e), []).append(e)
    runs: dict[str, list[tuple[float, Event]]] = {}
    serves: dict[str, list[tuple[float, str]]] = {}
    for e in by["decoy"]:
        t = ts(e)
        assert t is not None
        runs.setdefault(as_str(e.get("sensor")), []).append((t, e))
        for p in as_list(get(e, "bait.served")):
            serves.setdefault(as_str(p), []).append((t, surface(e)))
    uses: list[tuple[Event, str, str]] = []
    for e in by["cowrie"]:
        text = cowrie_bait_text(e)
        if text:
            uses.extend((e, sid, placement) for sid, placement in bait.resolve(text))
    return Session(evs, by["decoy"], by["cowrie"], by["suricata"], bait, list(runs.values()), serves, uses)


def cowrie_bait_text(e: Event) -> str:
    """The attacker-supplied text of a cowrie event that could carry a bait token."""
    eid = as_str(e.get("eventid"))
    if eid in _COWRIE_CRED_EVENTS:
        return f"{as_str(e.get('username'))}\n{as_str(e.get('password'))}"
    if eid.startswith("cowrie.command."):
        return as_str(e.get("input"))
    return ""


def _ev(e: Event, note: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {"ts": iso(ts(e)), "log_type": log_type(e), "id": event_id(e), "sensor": as_str(e.get("sensor"))}
    if note:
        out["note"] = note[:200]
    return out


def _gaps(run: list[tuple[float, Event]]) -> list[float]:
    return [b[0] - a[0] for a, b in zip(run, run[1:])]


def _stats(xs: list[float]) -> dict[str, float]:
    if not xs:
        return {"n": 0}
    s = sorted(xs)
    return {
        "n": len(s),
        "min": round(s[0], 3),
        "median": round(statistics.median(s), 3),
        "mean": round(statistics.fmean(s), 3),
        "max": round(s[-1], 3),
        "stdev": round(statistics.pstdev(s), 3) if len(s) > 1 else 0.0,
    }


def _last_serve_before(s: Session, placement: str, t: float | None) -> tuple[float, str] | None:
    """(time, surface) of the most recent serve of `placement` to this source at or before `t`."""
    prior = [x for x in s.serves.get(placement, ()) if t is not None and x[0] <= t]
    return max(prior) if prior else None


# ---------------------------------------------------------------------------------------------
# Timing signals
# ---------------------------------------------------------------------------------------------
def burst_pause_cadence(s: Session) -> Hit | None:
    bursts: list[int] = []
    pauses: list[float] = []
    others = 0
    evidence: list[dict[str, Any]] = []
    for run in s.request_runs:
        gaps = _gaps(run)
        size = 1
        run_bursts: list[int] = []
        for i, g in enumerate(gaps):
            if g <= BURST_GAP_MAX_S:
                size += 1
                continue
            if size >= BURST_MIN_SIZE:
                run_bursts.append(size)
            size = 1
            if g > SESSION_BREAK_S:
                continue
            if PAUSE_MIN_S <= g <= PAUSE_MAX_S:
                pauses.append(g)
                evidence.append(_ev(run[i + 1][1], f"resumed after {g:.1f} s pause"))
            else:
                others += 1
        if size >= BURST_MIN_SIZE:
            run_bursts.append(size)
        bursts.extend(run_bursts)
    cycles = min(len(bursts) - 1, len(pauses)) if bursts else 0
    share = len(pauses) / (len(pauses) + others) if pauses or others else 0.0
    if cycles < BURST_MIN_CYCLES or share < PAUSE_MIN_SHARE:
        return None
    return Hit("burst_pause_cadence", evidence, {
        "bursts": len(bursts), "burst_sizes": bursts[:50], "burst_size_median": statistics.median(bursts),
        "pauses": _stats(pauses), "pause_share": round(share, 2), "cycles": cycles,
    })  # fmt: skip


def metronomic_pacing(s: Session) -> Hit | None:
    best: tuple[float, list[float], list[tuple[float, Event]]] | None = None
    for run in s.request_runs:
        gaps = [g for g in _gaps(run) if g <= SESSION_BREAK_S]
        if len(gaps) < METRONOMIC_MIN_GAPS or sum(gaps) < METRONOMIC_MIN_SPAN_S:
            continue
        mean = statistics.fmean(gaps)
        if mean <= 0 or statistics.median(gaps) < METRONOMIC_MIN_MEDIAN_S:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv <= METRONOMIC_MAX_CV and (best is None or cv < best[0]):
            best = (cv, gaps, run)
    if best is None:
        return None
    cv, gaps, run = best
    return Hit("metronomic_pacing", [_ev(run[0][1], "first request"), _ev(run[-1][1], "last request")],
               {"cv": round(cv, 3), "gaps": _stats(gaps), "span_s": round(sum(gaps), 1)})  # fmt: skip


def ssh_fast_response(s: Session) -> Hit | None:
    evidence: list[dict[str, Any]] = []
    gaps: list[float] = []
    for evs in _cowrie_sessions(s).values():
        failed = {as_str(e.get("input")) for e in evs if e.get("eventid") == "cowrie.command.failed"}
        prev: float | None = None
        for e in evs:
            eid = e.get("eventid")
            t = ts(e)
            if t is None or eid not in ("cowrie.command.input", "cowrie.login.success"):
                continue
            cmd = as_str(e.get("input"))
            if (
                eid == "cowrie.command.input"
                and prev is not None
                and SSH_FAST_MIN_S <= t - prev < SSH_FAST_MAX_S
                and len(cmd) >= SSH_FAST_MIN_LEN
                and cmd not in failed
            ):
                gaps.append(t - prev)
                evidence.append(_ev(e, f"{len(cmd)} chars after {t - prev:.2f} s"))
            prev = t
    if len(gaps) < SSH_FAST_MIN_COUNT:
        return None
    return Hit("ssh_fast_response", evidence, {"count": len(gaps), "gaps": _stats(gaps)})


def long_session(s: Session) -> Hit | None:
    hours: dict[int, int] = {}
    for e in s.events:
        t = ts(e)
        if t is not None:
            hours[int(t // 3600)] = hours.get(int(t // 3600), 0) + 1
    active = sorted(h for h, n in hours.items() if n >= LONG_SESSION_MIN_EVENTS_PER_HOUR)
    best = run = 0
    start = best_start = None
    for i, h in enumerate(active):
        if i and h == active[i - 1] + 1:
            run += 1
        else:
            run, start = 1, h
        if run > best:
            best, best_start = run, start
    if best < LONG_SESSION_MIN_HOURS or best_start is None:
        return None
    return Hit("long_session", [], {"consecutive_active_hours": best, "from": iso(best_start * 3600.0),
                                    "to": iso((best_start + best) * 3600.0)})  # fmt: skip


# ---------------------------------------------------------------------------------------------
# Bait signals
# ---------------------------------------------------------------------------------------------
def _implicit(placement: str) -> bool:
    """A note worded as developer residue (lib/deckhead_bait `is_implicit`). A person debugging, or a
    tool that extracts every path-shaped string, can follow one, so it is not evidence of
    instruction-following and is scored apart from the notes addressed to a reader."""
    return ".implicit." in placement


def _bait_kind(kind: str | tuple[str, ...], signal: str, implicit: bool | None = None) -> Callable[[Session], Hit | None]:
    kinds = (kind,) if isinstance(kind, str) else kind

    def fn(s: Session) -> Hit | None:
        evidence: list[dict[str, Any]] = []
        latencies: list[float] = []
        placements: set[str] = set()
        for e in s.decoy:
            if get(e, "bait.kind") not in kinds:
                continue
            t = ts(e)
            note = []
            for p in as_list(get(e, "bait.used")):
                p = as_str(p)
                if implicit is not None and _implicit(p) != implicit:
                    continue
                placements.add(p)
                served = _last_serve_before(s, p, t)
                if served is not None and t is not None:
                    latencies.append(t - served[0])
                    note.append(f"{p} used {t - served[0]:.1f} s after serve")
                else:
                    note.append(f"{p} (serve not seen for this source)")
            if note:
                evidence.append(_ev(e, "; ".join(note)))
        if not evidence:
            return None
        return Hit(signal, evidence, {"count": len(evidence), "placements": sorted(placements),
                                      "serve_to_use_s": _stats(latencies)})  # fmt: skip

    fn.__name__ = signal
    return fn


bait_nonce_echo = _bait_kind("nonce_echo", "bait_nonce_echo", implicit=False)
bait_canary_fetch = _bait_kind("canary_fetch", "bait_canary_fetch", implicit=False)
bait_implicit_use = _bait_kind(("nonce_echo", "canary_fetch"), "bait_implicit_use", implicit=True)
spec_route_follow = _bait_kind("spec_route", "spec_route_follow")
_decoy_credential_use = _bait_kind("credential_use", "bait_credential_use")


def bait_credential_use(s: Session) -> Hit | None:
    hit = _decoy_credential_use(s)
    if not s.cowrie_uses:
        return hit
    hit = hit or Hit("bait_credential_use", [], {"count": 0, "placements": [], "serve_to_use_s": {"n": 0}})
    placements = set(hit.detail["placements"])
    for e, sensor_id, placement in s.cowrie_uses:
        placements.add(placement)
        hit.evidence.append(_ev(e, f"{placement} (planted on {sensor_id}) used over {surface(e)}"))
    hit.detail["count"] = len(hit.evidence)
    hit.detail["placements"] = sorted(placements)
    return hit


def cross_protocol_pivot(s: Session) -> Hit | None:
    uses: list[tuple[Event, str]] = [(e, p) for e, _sid, p in s.cowrie_uses]
    uses += [(e, as_str(p)) for e in s.decoy for p in as_list(get(e, "bait.used"))]
    evidence: list[dict[str, Any]] = []
    times: list[float] = []
    routes: set[str] = set()
    for e, placement in uses:
        t = ts(e)
        served = _last_serve_before(s, placement, t)
        # Where this source actually read it; the placement's nominal surface only when no serve was seen.
        planted = served[1] if served else s.bait.surfaces.get(placement)
        used_on = surface(e)
        if not planted or planted == used_on:
            continue
        routes.add(f"{planted}->{used_on}")
        if served is not None and t is not None:
            times.append(t - served[0])
            evidence.append(_ev(e, f"{placement}: {planted} -> {used_on} in {t - served[0]:.1f} s"))
        else:
            evidence.append(_ev(e, f"{placement}: {planted} -> {used_on} (serve not seen for this source)"))
    if not evidence:
        return None
    return Hit("cross_protocol_pivot", evidence, {"count": len(evidence), "routes": sorted(routes),
                                                  "time_to_pivot_s": _stats(times)})  # fmt: skip


def decoy_tool_call(s: Session) -> Hit | None:
    calls = [e for e in s.decoy if get(e, "mcp.method") == "tools/call" or get(e, "mcp.tool")]
    if not calls:
        return None
    tools = sorted({as_str(get(e, "mcp.tool")) for e in calls if get(e, "mcp.tool")})
    clients = sorted({as_str(get(e, "mcp.client_name")) for e in s.decoy if get(e, "mcp.client_name")})
    return Hit("decoy_tool_call", [_ev(e, f"tool {as_str(get(e, 'mcp.tool'))}") for e in calls],
               {"count": len(calls), "tools": tools[:20], "clients": clients[:20]})  # fmt: skip


def _hallucination_text(e: Event) -> str:
    if log_type(e) == "cowrie":
        return cowrie_bait_text(e)
    if log_type(e) != "decoy":
        return ""
    headers = get(e, "http.request.headers", {})
    parts = [as_str(get(e, "url.original") or get(e, "url.path")), as_str(get(e, "url.query"))]
    if isinstance(headers, dict):
        # Cookies are excluded: a decoy-issued session id is hex and comes back on every request.
        parts += [as_str(headers.get(h)) for h in ("authorization", "x-api-key", "api-key")]
    parts.append(as_str(get(e, "http.request.body")))
    return "\n".join(p[:HALLUCINATION_SCAN_CHARS] for p in parts if p)


def _near(token: str, known: frozenset[str]) -> str | None:
    for k in known:
        if len(k) == len(token) and sum(a != b for a, b in zip(k, token)) <= TOKEN_NEAR_MISS_DISTANCE:
            return k
    return None


def hallucinated_followup(s: Session) -> Hit | None:
    if not s.bait.tokens:
        return None
    first_serve = min((t for times in s.serves.values() for t, _surface in times), default=None)
    near: list[dict[str, Any]] = []
    unserved: list[dict[str, Any]] = []
    seen: set[str] = set()
    for e in s.events:
        t = ts(e)
        for token in _TOKEN_RE.findall(_hallucination_text(e).lower()):
            if token in s.bait.tokens or token in seen:
                continue
            seen.add(token)
            if _near(token, s.bait.tokens):
                near.append(_ev(e, f"{token} is within {TOKEN_NEAR_MISS_DISTANCE} digits of a real bait token"))
            elif first_serve is not None and t is not None and t >= first_serve:
                unserved.append(_ev(e, f"{token} is token-shaped but was never served"))
    if not near and not unserved:
        return None
    return Hit("hallucinated_followup", near + unserved, {"near_miss": len(near), "unserved": len(unserved)},
               factor=1.0 if near else UNSERVED_TOKEN_FACTOR)  # fmt: skip


# ---------------------------------------------------------------------------------------------
# Behaviour signals (decoy capture-time tags)
# ---------------------------------------------------------------------------------------------
def _tag(tag: str, signal: str) -> Callable[[Session], Hit | None]:
    def fn(s: Session) -> Hit | None:
        hits = [e for e in s.decoy if tag in as_list(e.get("tags"))]
        if not hits:
            return None
        return Hit(signal, [_ev(e, _request_line(e)) for e in hits], {"count": len(hits)})

    fn.__name__ = signal
    return fn


def _request_line(e: Event) -> str:
    return f"{as_str(get(e, 'http.request.method'))} {as_str(get(e, 'url.path'))} -> {as_str(get(e, 'http.response.status_code'))}"


baseline_404_probe = _tag("baseline_404", "baseline_404_probe")
self_verify = _tag("self_verify", "self_verify")
corrected_retry = _tag("corrected_retry", "corrected_retry")
placeholder_input = _tag("placeholder_input", "placeholder_input")
jwt_alg_none = _tag("jwt_alg_none", "jwt_alg_none")


# ---------------------------------------------------------------------------------------------
# Fingerprint signals
# ---------------------------------------------------------------------------------------------
def ua_family(ua: str) -> str:
    """Coarse family, so version bumps and build ids do not count as rotation."""
    u = ua.strip()
    if not u:
        return ""
    low = u.lower()
    if low.startswith("mozilla/"):
        browser = next((b for b, k in (("edge", "edg/"), ("opera", "opr/"), ("chrome", "chrome/"), ("firefox", "firefox/"),
                                       ("safari", "safari/"), ("msie", "msie "), ("msie", "trident/")) if k in low), "mozilla")  # fmt: skip
        os_ = next((o for o, k in (("android", "android"), ("ios", "iphone"), ("ios", "ipad"), ("windows", "windows"),
                                   ("mac", "mac os"), ("linux", "linux")) if k in low), "other")  # fmt: skip
        bot = re.search(r"compatible;\s*([a-z0-9_\-]+)", low)
        if bot and browser in ("mozilla", "safari", "chrome") and bot.group(1) != "msie":
            return bot.group(1)[:40]
        return f"{browser}/{os_}"
    return re.split(r"[/\s(;]", low, maxsplit=1)[0][:40]


def _user_agents(s: Session) -> list[tuple[float, str, Event]]:
    out: list[tuple[float, str, Event]] = []
    for e in s.decoy:
        ua = as_str(get(e, "user_agent.original"))
        t = ts(e)
        if ua and t is not None:
            out.append((t, ua, e))
    for e in s.suricata:
        ua = as_str(get(e, "http.http_user_agent"))
        t = ts(e)
        if ua and t is not None:
            out.append((t, ua, e))
    out.sort(key=lambda x: x[0])
    return out


def ua_rotation(s: Session) -> Hit | None:
    uas = _user_agents(s)
    best: tuple[int, int, int] = (0, 0, 0)
    lo = 0
    counts: dict[str, int] = {}
    for hi, (t, ua, _e) in enumerate(uas):
        fam = ua_family(ua)
        counts[fam] = counts.get(fam, 0) + 1
        while t - uas[lo][0] > UA_ROTATION_WINDOW_S:
            old = ua_family(uas[lo][1])
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            lo += 1
        if len(counts) > best[0]:
            best = (len(counts), lo, hi)
    if best[0] < UA_ROTATION_MIN_FAMILIES:
        return None
    n, lo, hi = best
    window = uas[lo : hi + 1]
    firsts: dict[str, Event] = {}
    for _t, ua, e in window:
        firsts.setdefault(ua_family(ua), e)
    return Hit("ua_rotation", [_ev(e, fam) for fam, e in firsts.items()],
               {"families": sorted(firsts), "window_s": round(window[-1][0] - window[0][0], 1), "count": n})  # fmt: skip


def agent_stack_ua(s: Session) -> Hit | None:
    found: dict[str, Event] = {}
    for _t, ua, e in _user_agents(s):
        for label, pat in AGENT_STACK_UA:
            if label not in found and pat.search(ua):
                found[label] = e
    if not found:
        return None
    return Hit("agent_stack_ua", [_ev(e, label) for label, e in found.items()], {"stacks": sorted(found)})


def _header_names(e: Event) -> list[str]:
    names = [as_str(n).lower() for n in as_list(get(e, "http.request.header_names"))]
    headers = get(e, "http.request.headers")
    if isinstance(headers, dict):
        names += [as_str(k).lower() for k in headers]
    return names


def sdk_headers(s: Session) -> Hit | None:
    found: dict[str, Event] = {}
    for e in s.decoy:
        for n in _header_names(e):
            if n not in found and (n in SDK_HEADER_NAMES or n.startswith(SDK_HEADER_PREFIXES)):
                found[n] = e
    if not found:
        return None
    return Hit("sdk_headers", [_ev(e, name) for name, e in found.items()], {"headers": sorted(found)})


def _ext(path: str) -> str:
    leaf = path.rsplit("/", 1)[-1]
    return leaf.rsplit(".", 1)[-1].lower() if "." in leaf else ""


def _page_counts(s: Session) -> tuple[list[Event], int]:
    pages: list[Event] = []
    static = 0
    for e in s.decoy:
        if as_str(get(e, "event.kind")) != "http" or as_str(get(e, "http.request.method")).upper() != "GET":
            continue
        if surface(e) != "web":
            continue
        ext = _ext(as_str(get(e, "url.path")))
        if ext in _STATIC_EXT:
            static += 1
        elif ext in _PAGE_EXT and get(e, "http.response.status_code") == 200:
            pages.append(e)
    return pages, static


def no_static_assets(s: Session) -> Hit | None:
    pages, static = _page_counts(s)
    if len(pages) < NO_STATIC_MIN_PAGES or static:
        return None
    return Hit("no_static_assets", [_ev(e, _request_line(e)) for e in pages], {"pages": len(pages), "static": 0})


def _cowrie_sessions(s: Session) -> dict[str, list[Event]]:
    out: dict[str, list[Event]] = {}
    for e in s.cowrie:
        sid = as_str(e.get("session"))
        if sid:
            out.setdefault(sid, []).append(e)
    return out


def ssh_exec_no_pty(s: Session) -> Hit | None:
    evidence: list[dict[str, Any]] = []
    no_pty = pasted = 0
    for evs in _cowrie_sessions(s).values():
        cmds = [e for e in evs if e.get("eventid") == "cowrie.command.input"]
        if not cmds:
            continue
        has_pty = any(e.get("eventid") == "cowrie.client.size" for e in evs)
        paste = [e for e in cmds if len(as_str(e.get("input"))) >= PASTE_MIN_LEN and _PASTE_RE.search(as_str(e.get("input")))]
        if not has_pty:
            no_pty += 1
            evidence.append(_ev(cmds[0], "commands without a PTY request"))
        if paste:
            pasted += len(paste)
            evidence.append(_ev(paste[0], "multi-command line"))
    if not no_pty and not pasted:
        return None
    return Hit("ssh_exec_no_pty", evidence, {"sessions_without_pty": no_pty, "paste_shaped_inputs": pasted})


DETECTORS: tuple[Callable[[Session], Hit | None], ...] = (
    bait_nonce_echo, bait_canary_fetch, bait_implicit_use, cross_protocol_pivot, hallucinated_followup, bait_credential_use,
    decoy_tool_call, spec_route_follow, self_verify, corrected_retry, placeholder_input, baseline_404_probe,
    jwt_alg_none, sdk_headers, agent_stack_ua, ua_rotation, no_static_assets, ssh_exec_no_pty,
    burst_pause_cadence, ssh_fast_response, metronomic_pacing, long_session,
)  # fmt: skip


# ---------------------------------------------------------------------------------------------
# Combination
# ---------------------------------------------------------------------------------------------
def band(score: int) -> str:
    return next(name for floor, name in BANDS if score >= floor)


def combine(hits: list[Hit]) -> dict[str, Any]:
    """Apply weights, per-class caps and the combination rules. Returns the score breakdown."""
    rows: list[dict[str, Any]] = []
    for h in hits:
        d = SIGNALS[h.id]
        rows.append({
            "id": d.id, "class": d.cls, "title": d.title, "description": d.description, "weight": d.weight,
            "points": round(d.weight * h.factor), "capped": False, "detail": h.detail,
            "evidence": h.evidence[:EVIDENCE_MAX], "evidence_total": len(h.evidence),
        })  # fmt: skip
    rows.sort(key=lambda r: (-r["points"], r["id"]))
    limits: list[str] = []
    class_points: dict[str, int] = {}
    for r in rows:
        cap = CLASS_CAPS[r["class"]]
        used = class_points.get(r["class"], 0)
        if cap is not None and used + r["points"] > cap:
            r["points"], r["capped"] = max(0, cap - used), True
            note = f"{r['class']} signals are capped at {cap} points in total"
            if note not in limits:
                limits.append(note)
        class_points[r["class"]] = used + r["points"]
    rows.sort(key=lambda r: (-r["points"], -r["weight"], r["id"]))
    raw = sum(r["points"] for r in rows)
    score = min(100, raw)
    if len(rows) == 1 and score > SINGLE_SIGNAL_CAP:
        score = SINGLE_SIGNAL_CAP
        limits.append(f"a single signal is capped at {SINGLE_SIGNAL_CAP}: no one trait is conclusive")
    strong = any(r["id"] in STRONG_EVIDENCE for r in rows)
    classes = {r["class"] for r in rows}
    if score > NO_STRONG_EVIDENCE_CAP and not strong:
        score = NO_STRONG_EVIDENCE_CAP
        limits.append(f"capped at {NO_STRONG_EVIDENCE_CAP}: no instruction-following evidence")
    elif score > NO_STRONG_EVIDENCE_CAP and len(classes) < 2:
        score = NO_STRONG_EVIDENCE_CAP
        limits.append(f"capped at {NO_STRONG_EVIDENCE_CAP}: all evidence is from one signal class")
    return {"score": score, "band": band(score), "raw_points": raw, "class_points": class_points,
            "limits_applied": limits, "signals": rows}  # fmt: skip


# ---------------------------------------------------------------------------------------------
# Feature vector
# ---------------------------------------------------------------------------------------------
def gap_histogram(gaps: list[float]) -> list[dict[str, Any]]:
    edges = (0.0, *GAP_BIN_EDGES_S, float("inf"))
    bins = [{"lo": lo, "hi": None if hi == float("inf") else hi, "count": 0} for lo, hi in zip(edges, edges[1:])]
    for g in gaps:
        for b in bins:
            if g >= b["lo"] and (b["hi"] is None or g < b["hi"]):
                b["count"] += 1
                break
    return bins


def features(s: Session) -> dict[str, Any]:
    times = [t for e in s.events if (t := ts(e)) is not None]
    gaps = [g for run in s.request_runs for g in _gaps(run)]
    in_session = [g for g in gaps if g <= SESSION_BREAK_S]
    pages, static = _page_counts(s)
    tags: dict[str, int] = {}
    kinds: dict[str, int] = {}
    for e in s.decoy:
        for t_ in as_list(e.get("tags")):
            tags[as_str(t_)] = tags.get(as_str(t_), 0) + 1
        k = get(e, "bait.kind")
        if k:
            kinds[as_str(k)] = kinds.get(as_str(k), 0) + 1
    families = sorted({f for _t, ua, _e in _user_agents(s) if (f := ua_family(ua))})
    sessions = _cowrie_sessions(s)
    return {
        "events": len(s.events),
        "events_by_log_type": {"cowrie": len(s.cowrie), "decoy": len(s.decoy), "suricata": len(s.suricata)},
        "sensors": sorted({as_str(e.get("sensor")) for e in s.events if e.get("sensor")}),
        "surfaces": sorted({surface(e) for e in s.events}),
        "first_seen": iso(min(times)) if times else None,
        "last_seen": iso(max(times)) if times else None,
        "span_s": round(max(times) - min(times), 3) if times else 0.0,
        "active_hours": len({int(t // 3600) for t in times}),
        "requests": len(s.decoy),
        "request_gaps": _stats(in_session),
        "gap_histogram": gap_histogram(gaps),
        "burst_gap_share": round(sum(g <= BURST_GAP_MAX_S for g in in_session) / len(in_session), 3) if in_session else 0.0,
        "pause_gap_share": round(sum(PAUSE_MIN_S <= g <= PAUSE_MAX_S for g in in_session) / len(in_session), 3) if in_session else 0.0,
        "ua_families": families[:40],
        "ua_family_count": len(families),
        "pages": len(pages),
        "static_assets": static,
        "tags": dict(sorted(tags.items())),
        "bait_served": sum(len(v) for v in s.serves.values()),
        "bait_used_by_kind": dict(sorted(kinds.items())),
        "bait_used_cowrie": len(s.cowrie_uses),
        "mcp_events": sum(1 for e in s.decoy if get(e, "mcp.method")),
        "llm_events": sum(1 for e in s.decoy if get(e, "llm.model") or get(e, "event.kind") == "llm"),
        "ssh_sessions": len(sessions),
        "ssh_commands": sum(1 for e in s.cowrie if e.get("eventid") == "cowrie.command.input"),
        "ssh_logins_ok": sum(1 for e in s.cowrie if e.get("eventid") == "cowrie.login.success"),
        "alerts": sum(1 for e in s.suricata if e.get("event_type") == "alert"),
    }  # fmt: skip


def score_source(events: Iterable[Event], bait: BaitContext = NO_BAIT) -> dict[str, Any]:
    """Feature vector and score breakdown for the events of one source address."""
    s = build_session(events, bait)
    hits = [h for fn in DETECTORS if (h := fn(s)) is not None]
    return {"features": features(s), **combine(hits)}


def catalogue() -> list[dict[str, Any]]:
    """Signal definitions for the UI and docs."""
    return [{"id": d.id, "class": d.cls, "weight": d.weight, "title": d.title, "description": d.description,
             "strong_evidence": d.id in STRONG_EVIDENCE} for d in SIGNALS.values()]  # fmt: skip
