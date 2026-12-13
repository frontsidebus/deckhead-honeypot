"""Environment and hard limits. Every cap the API enforces is a named constant here."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

# The only indexes the console will ever name in a Quickwit URL path.
INDEXES: tuple[str, ...] = ("deckhead-cowrie", "deckhead-decoy", "deckhead-suricata")
LOG_TYPE_BY_INDEX: dict[str, str] = {i: i.removeprefix("deckhead-") for i in INDEXES}

MAX_HITS = 500  # per search page
MAX_OFFSET = 10_000  # deepest page start
MAX_QUERY_LEN = 2_000
MAX_RANGE_S = 31 * 86_400  # widest time range any endpoint accepts
DEFAULT_RANGE_S = 86_400
FUTURE_SLACK_S = 300  # tolerated clock skew for `to`
MAX_HISTOGRAM_BUCKETS = 120
MAX_FACET_FIELDS = 12
MAX_FACET_SIZE = 20
MAX_BODY_BYTES = 16 * 1024  # request bodies are small JSON objects
MAX_SOURCES = 50
DEFAULT_SOURCES = 25
SOURCE_EVENTS_PER_INDEX = 300  # events fetched per source and index when ranking
DETAIL_EVENTS_PER_INDEX = 500  # same, for one source's detail view
TIMELINE_MAX = 600
TRIPWIRE_MAX = 500
TRIPWIRE_COWRIE_SCAN = 500  # newest cowrie login/command events scanned client-side (backstop)
TRIPWIRE_PLACEMENTS_MAX = 200  # placement buckets read from the bait.served aggregation
BAIT_QUERY_CHARS = 12_000  # longest targeted cowrie bait query (one request); never client input
BAIT_QUERY_MAX_REQUESTS = 40  # targeted cowrie bait requests per lookup; needles beyond are left to the backstop
SERVE_LOOKUP_IPS = 100  # sources whose serves are fetched to compute serve -> use latency
BAIT_CHECK_EVENTS = 100  # newest decoy bait uses re-resolved by the seed self-check
BAIT_CHECK_TTL_S = 120.0  # how long a self-check result is reused
SERVE_LOOKBACK_S = 86_400  # how far before `from` a bait serve is still looked up
CONTEXT_DEFAULT = 10  # events shown each side of a bait use in the Tripwires view
CONTEXT_MAX = 50
CONTEXT_WINDOW_S = 86_400  # how far each side of the use is looked at
FLEET_LOOKBACK_S = 7 * 86_400
FLEET_STALE_S = 1_800  # a sensor whose newest event is older than this is flagged
QW_CONCURRENCY = 8
QW_TIMEOUT_S = 10.0
QW_CONNECT_TIMEOUT_S = 2.0
CACHE_TTL_S = 30.0
SCORE_CACHE_ENTRIES = 4 * MAX_SOURCES  # per-source scoring results remembered, so the 25- and 50-source rankings share them
# A range that ends "now" slides every second and would never hit the cache. The ranking and the map
# move such a range forward onto a grid of 1/RANGE_GRID_PARTS of its length (24 h: one minute), within
# these bounds, and reuse the answer until the grid moves. A range that ended earlier, or one too short
# for a 10 s step to be a sliver of it, is used as given.
RANGE_LIVE_S = 60  # `to` within this of the clock counts as "now"
RANGE_GRID_PARTS = 1_440
RANGE_GRID_MIN_S = 10
RANGE_GRID_MAX_S = 60  # also the longest such an answer is reused: a month's range is no staler than a day's
RANGE_GRID_MIN_SPAN_S = 900  # shortest range put on the grid (the 15-minute preset: moved by at most 1.1%)
# When the grid has moved, the answer for an earlier grid point is served at once while the one for the
# new point is built in the background, so a view that refreshes every minute never waits for a ranking.
# Only an answer that ends at most this far behind, and at most 1/RANGE_STALE_PARTS of the range, is
# served that way (24 h and 1 h: two minutes; 30 min: one; 15 min: 30 s). Its `from`/`to` say what it covers.
RANGE_STALE_S = 120
RANGE_STALE_PARTS = 30
# A sensor's own address is learned from Suricata (see ownaddr.py); nothing in the configuration names it.
OWN_LOOKBACK_S = MAX_RANGE_S  # evidence window: every range the API accepts that ends now is inside it
OWN_RECENT_S = 86_400  # second, short window: a rebuilt sensor's new address is not yet among a month's busiest destinations
OWN_DEST_BUCKETS = 50  # busiest destination addresses read per sensor and window
OWN_MIN_SOURCES = 25  # distinct sources that must have connected to an address before it can be a sensor's own
OWN_MAX_ADDRESSES = 6  # per sensor (IPv4, a reserved-address anchor, IPv6, and again after a rebuild); more is "contested"
OWN_TTL_S = 600.0  # how long the learned addresses are used before they are learned again (in the background)
OUTBOUND_TOP_PORTS = 5  # destination ports listed per sensor for its own outbound traffic
# A sensor answers its visitors from the port they connected to (22, 23, 80, ...), and Suricata logs some of those
# answers with the sensor as the source. What a sensor starts itself leaves from an ephemeral port: Linux picks
# from 32768 up. An event without a source port (ICMP) is neither and stays counted.
REPLY_SRC_PORT_BELOW = 32_768
MAX_SENSORS = 100

# Health data written by the mgmt host every two minutes (mgmt/scripts/health.py); a sensor
# reports its fingerprint every five (sensor/fingerprint.py). Stale means several were missed.
HEALTH_FILE_MAX_BYTES = 512 * 1024
HEALTH_FILE_STALE_S = 600
HEALTH_REPORT_STALE_S = 1_200
# Quickwit 0.9 aborts an aggregation that produces more than 65,000 buckets, sub-buckets included
# (searcher `aggregation_bucket_limit`; seen as HTTP 500 at 5,000 addresses x 20 sensors). The map's
# worst case is MAP_MAX_SOURCES * (1 + MAP_SENSORS_PER_SOURCE) + MAX_SENSORS and must stay below it.
QW_BUCKET_LIMIT = 65_000
MAP_MAX_SOURCES = 3_000  # distinct addresses read per index for the traffic map; beyond it the answer says `truncated`
MAP_SENSORS_PER_SOURCE = 20  # sensors counted per address (as in the source ranking)
MAP_DEFAULT_ASNS = 25  # fleet-wide networks listed by the map (`limit`)
MAP_MAX_ASNS = 100
MAP_NODE_TOP = 5  # networks and addresses listed per country
GEO_CACHE_ENTRIES = 50_000  # address lookups remembered (LRU)
GEO_ORG_MAX_CHARS = 80  # an AS organisation name is third-party text: clipped

# The Overview's signals (brief.py) and their analysis by a language model (analyst.py).
BRIEF_MAX_FINDINGS = 8
BRIEF_CLUSTER_MIN_SOURCES = 20  # sources sharing one SSH client fingerprint before it is called a cluster
BRIEF_CLUSTERS = 5  # busiest fingerprints looked at
BRIEF_SURGE_FACTOR = 3.0  # last hour against the median hour of the 23 before it
BRIEF_SURGE_MIN_EVENTS = 500  # and at least this many events in that hour
BRIEF_EXPECTED_OUTBOUND_PORTS = frozenset({53, 80, 123, 443})  # DNS, package mirrors, time, log shipping
ANALYST_DETAIL_SOURCES = 5  # sources whose recent events are sent with a finding
ANALYST_EVENTS_PER_SOURCE = 12
ANALYST_TEXT_CHARS = 160  # longest attacker-written string sent, per value
ANALYST_PROMPT_CHARS = 24_000  # the whole request; findings are dropped from the end to fit
ANALYST_MAX_TOKENS = 4_096
ANALYST_TIMEOUT_S = 180.0  # a local model can take a while
ANALYST_REFRESH_S = 1_800  # an analysis older than this is redone when the Overview is open
ANALYST_RETRY_S = 300  # after a failure, and the shortest gap between two runs asked for by hand
ANALYST_HEADLINE_CHARS = 200
ANALYST_ASSESSMENT_CHARS = 700
ANALYST_MEANING_CHARS = 500
ANALYST_STEP_CHARS = 260
ANALYST_STEPS = 3
ANALYST_HUNTS = 2  # saved hunts the model may recommend per finding
# What the analyst asks the model for by hand, and waits for: a query written from a question
# (`ASK_*`) and a reading of one event (`EVENT_*`). Both go through analyst.py.
ASK_TEXT_MIN = 3
ASK_TEXT_MAX = 400  # characters of the question
ASK_MAX_TOKENS = 1_024
ASK_TIMEOUT_S = 90.0  # per attempt, of at most two; nginx allows these two requests 300 s (10-console.tmpl)
ASK_EXPLANATION_CHARS = 300
ASK_RANGES: dict[str, int] = {"15m": 900, "1h": 3_600, "6h": 21_600, "24h": 86_400, "7d": 604_800, "30d": 2_592_000}  # the range picker's presets
ASK_UNITS: dict[str, int] = {"minutes": 60, "hours": 3_600, "days": 86_400}  # a period the question names: an amount of one of these
ASK_MAX_AMOUNT = 10_000
ASK_CONCURRENCY = 2  # requests of either kind waiting on the model at once; a third is refused
EVENT_BODY_BYTES = 128 * 1024  # an event posted for analysis: a decoy event carries up to 16 KiB of request body
EVENT_FIELDS = 80  # leaf fields of the event that are sent
EVENT_VALUE_CHARS = 600  # longest value sent, per field
EVENT_PROMPT_CHARS = 16_000  # the event's fields as sent; fields are dropped from the end to fit
EVENT_CONTEXT = 8  # events of the same source sent from each side of it, as one-line summaries
EVENT_MAX_TOKENS = 2_048
EVENT_TIMEOUT_S = 120.0
EVENT_SUMMARY_CHARS = 600
EVENT_CACHE_S = 1_800.0  # how long a reading of one event is reused
EVENT_CACHE_ENTRIES = 64
# The daily report (report.py): one UTC day's agent-likely sources, written to be shared.
REPORT_MAX_SOURCES = 25  # sources listed; the rest of the day's strong and likely ones are counted
REPORT_VALUE_CHARS = 200  # longest attacker-chosen string (a user agent, a client banner)
REPORT_FINGERPRINTS_PER_KIND = 5  # per source
REPORT_MAX_FINGERPRINTS = 60  # in the day's table
REPORT_MAX_AGE_DAYS = 400  # oldest day that can be asked for
REPORT_TTL_S = 900.0  # how long a finished day's report is reused; events can still arrive late
REPORT_LIVE_TTL_S = 60.0  # the same for the day that has not ended
ANALYST_URL_RE = re.compile(r"^https://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~\-/]*)?$")
ANALYST_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{0,95}$")

SENSOR_ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,95}$")
HUNT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")

# Histogram interval ladder: (seconds, Quickwit fixed_interval).
INTERVALS: tuple[tuple[int, str], ...] = (
    (10, "10s"), (30, "30s"), (60, "1m"), (300, "5m"), (900, "15m"), (1800, "30m"),
    (3600, "1h"), (10_800, "3h"), (21_600, "6h"), (43_200, "12h"), (86_400, "1d"),
)  # fmt: skip


def parse_sensor_ids(raw: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(accepted ids, problems). A problem names an entry by position, never by value: whatever was
    pasted into the variable by mistake must not end up in a log or in the browser."""
    entries = [p.strip() for p in raw.split(",")]
    bad = [i for i, s in enumerate(entries, 1) if s and not SENSOR_ID_RE.match(s)]
    ids = tuple(dict.fromkeys(s for s in entries if SENSOR_ID_RE.match(s)))
    problems = []
    if bad:
        where = ", ".join(str(i) for i in bad[:8]) + (", …" if len(bad) > 8 else "")
        problems.append(f"SENSOR_IDS: {len(bad)} malformed id(s) ignored (entry {where}); "
                        "an id is 1-32 lowercase letters, digits or '-'")  # fmt: skip
    if len(ids) > MAX_SENSORS:
        problems.append(f"SENSOR_IDS: {len(ids)} ids given, only the first {MAX_SENSORS} are used")
    return ids[:MAX_SENSORS], tuple(problems)


def parse_analyst(url: str, model: str, key: str) -> tuple[str, str, str, str]:
    """(url, model, key, problem). A half-configured or malformed setting turns the analysis off and
    says which variable is at fault, never its value: a key pasted into the wrong one must not be shown."""
    url, model, key = url.strip().rstrip("/"), model.strip(), key.strip()
    if not (url or model or key):
        return "", "", "", ""
    missing = [n for n, v in (("ANALYST_URL", url), ("ANALYST_MODEL", model), ("ANALYST_API_KEY", key)) if not v]
    if missing:
        return "", "", "", f"analysis is off: {', '.join(missing)} not set"
    if not ANALYST_URL_RE.match(url):
        return "", "", "", "analysis is off: ANALYST_URL must be https://host[:port][/path]"
    if not ANALYST_MODEL_RE.match(model):
        return "", "", "", "analysis is off: ANALYST_MODEL is not a model name"
    if any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in key):
        return "", "", "", "analysis is off: ANALYST_API_KEY contains whitespace or non-ASCII characters"
    return url, model, key, ""


@dataclass(frozen=True)
class Settings:
    quickwit_url: str = "http://127.0.0.1:7280"
    bait_seed: str = ""
    sensor_ids: tuple[str, ...] = ()
    sensor_id_problems: tuple[str, ...] = ()  # what was wrong with SENSOR_IDS, by position only
    bind: str = "127.0.0.1:3300"
    hunts_dir: Path = field(default_factory=lambda: Path("/opt/deckhead/detections/hunts"))
    # DB-IP Lite MMDB files, installed by mgmt/deploy.sh and mounted read-only. Optional: see geo.py.
    geo_country_db: Path = field(default_factory=lambda: Path("/opt/deckhead/geo/dbip-country-lite.mmdb"))
    geo_asn_db: Path = field(default_factory=lambda: Path("/opt/deckhead/geo/dbip-asn-lite.mmdb"))
    # Alarm states and sensor fingerprints, written on the mgmt host and mounted read-only. Optional: see health.py.
    health_file: Path = field(default_factory=lambda: Path("/opt/deckhead/health/health.json"))
    # The model that explains the Overview's signals: an OpenAI-compatible /chat/completions endpoint.
    # Optional; all three must be set. The key is sent to that endpoint only and never logged.
    analyst_url: str = ""
    analyst_model: str = ""
    analyst_key: str = field(default="", repr=False)
    analyst_problem: str = ""  # why the analysis is off although something was configured

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        e = os.environ if env is None else env
        url = e.get("QUICKWIT_URL", cls.quickwit_url).rstrip("/")
        if not re.match(r"^https?://[A-Za-z0-9.\-\[\]:]+$", url):
            raise ValueError("QUICKWIT_URL must be http(s)://host[:port] with no path")
        sensors, problems = parse_sensor_ids(e.get("SENSOR_IDS", ""))
        a_url, a_model, a_key, a_problem = parse_analyst(e.get("ANALYST_URL", ""), e.get("ANALYST_MODEL", ""), e.get("ANALYST_API_KEY", ""))
        return cls(
            quickwit_url=url,
            bait_seed=e.get("BAIT_SEED", ""),
            sensor_ids=sensors,
            sensor_id_problems=problems,
            bind=e.get("CONSOLE_BIND", cls.bind),
            hunts_dir=Path(e.get("HUNTS_DIR", "/opt/deckhead/detections/hunts")),
            geo_country_db=Path(e.get("GEO_COUNTRY_DB") or "/opt/deckhead/geo/dbip-country-lite.mmdb"),
            geo_asn_db=Path(e.get("GEO_ASN_DB") or "/opt/deckhead/geo/dbip-asn-lite.mmdb"),
            health_file=Path(e.get("HEALTH_FILE") or "/opt/deckhead/health/health.json"),
            analyst_url=a_url, analyst_model=a_model, analyst_key=a_key, analyst_problem=a_problem,
        )  # fmt: skip
