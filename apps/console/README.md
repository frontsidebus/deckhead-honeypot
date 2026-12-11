# Deckhead console

A log query and agent-signal analysis tool over Quickwit, for the three Deckhead indexes
(`deckhead-cowrie`, `deckhead-decoy`, `deckhead-suricata`). It runs on the mgmt node on
`127.0.0.1:3300` behind nginx `auth_request` + oauth2-proxy (Pocket ID).

| View | What it is for |
|---|---|
| Overview | **Signals** first: the findings of the last 24 hours that deserve a look, ranked, each with its facts, links to the evidence and (when a model is configured) what it likely means and what to hunt next. Then events and sources per log type over 24 h, bait served (events and distinct sources) and tripwire hits, top-scored sources, fleet health per sensor and log type, and what each sensor sent itself (outbound events and destination ports) |
| Search | Free query over one index: histogram (drag to zoom), hits table with selectable columns, expandable rows, click-to-filter, facets, paging, CSV/NDJSON export of the page; state lives in the URL hash. With a model configured: **Ask** turns a question in plain language into a query, and an open row has **analyse this event** (see "Asking the model") |
| Sources | Source addresses ranked by agent-likelihood; per source: score breakdown with evidence, request-gap histogram, cross-protocol timeline, fingerprints, bait uptake |
| Tripwires | Bait from serve to use: per placement how often and to how many sources it was served and when last, next to its uses; every use with serve→use latency; what the SSH token search covered and the seed/sensor self-check |
| Hunts | Saved queries from `detections/hunts`, run and browsed with the same table, "analyse this event" included |
| Report | One UTC day's agent-likely sources written to be shared: the sources, the behaviours they showed with how to look for each in other logs, and the client fingerprints seen. As a page, as Markdown for an agent to read, and as JSON. Names no sensor, no bait and nothing typed at a decoy (see "Daily report") |
| Map | Where the traffic came from: sources per country and per network (ASN), drawn towards the sensors they reached, sized on a logarithmic scale by events or by distinct sources, coloured by the highest agent-likelihood band among the scored sources. Context, not a signal (see "Traffic map") |

No framework and no build step: vanilla JS modules, inline SVG, hand-written CSS, self-hosted OFL
fonts.

## Layout

```
Dockerfile                 python:3.13-alpine by digest, two-stage venv, USER 10001; context = bundle root
Dockerfile.dockerignore    keeps the context to lib/ and apps/console/
requirements.txt           runtime pins with wheel hashes (installed with --require-hashes)
requirements-dev.txt       the same pins plus pytest
app/
  main.py                  Starlette app: routes, security headers, request-body checks
  config.py                environment and every hard limit
  validation.py            all client input passes through here
  quickwit.py              the only Quickwit client: readyz, describe, search; index allowlist
  service.py               endpoint logic: bounded searches in, shaped JSON out
  scoring.py               agent-likelihood signals and score (pure, no I/O)
  brief.py                 the Overview's signals: which findings to show first (pure)
  report.py                the daily report: what may be shared of a day's agent-likely sources, and its Markdown (pure)
  analyst.py               the only model client: findings, one event, or a question go out; a validated reading or query comes back
  tripwires.py             bait served/used correlation (pure)
  events.py                field access over nested/flat events, timestamps, one-line summaries
  bait.py                  adapter over lib/deckhead_bait
  hunts.py                 hunt YAML schema and loader
  fields.py                field catalogue, default columns, facet fields per index; what a model is told about the fields
  geo.py                   address -> country, AS number and organisation from two local DB-IP Lite files
  mmdb.py                  the MaxMind DB reader geo.py uses (standard library only)
  geodata.py               static tables: country label points, sensor region positions, hosting ASNs
  trafficmap.py            shapes per-address counts into the map's countries and networks (pure)
  ownaddr.py               which addresses are a sensor's own, decided from Suricata's flows (pure)
  static/                  index.html, app.css, js/ (dom, api, state, fmt, charts, table, analysis, views/*), fonts/
tests/                     pytest, offline; fake_quickwit.py and synth.py are reused by the smoke run
```

In the image the package is `/srv/deckhead_console` and the shared library is `/srv/lib`
(`PYTHONPATH=/srv:/srv/lib`); it starts with `python -m deckhead_console.main`.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `QUICKWIT_URL` | `http://127.0.0.1:7280` | Quickwit REST base. Scheme, host and port only; a path is refused at start. |
| `CONSOLE_BIND` | `127.0.0.1:3300` | Listen address. |
| `SENSOR_IDS` | empty | Comma-separated sensor ids (1-32 of `a-z0-9-`, at most 100). Drives "no data" in fleet health and bait resolution. A malformed entry is ignored, logged at start by position (never by value) and shown by the self-check. |
| `BAIT_SEED` | empty | Fleet bait seed (`/deckhead/bait-seed`). Without it, or without `SENSOR_IDS`, tokens in SSH logins and commands cannot be resolved; the header shows `BAIT OFF`. |
| `HUNTS_DIR` | `/opt/deckhead/detections/hunts` | Directory of hunt YAML files, mounted read-only. |
| `GEO_COUNTRY_DB` | `/opt/deckhead/geo/dbip-country-lite.mmdb` | DB-IP "IP to Country Lite" MMDB, mounted read-only. Missing or unreadable: the console starts, the map has no nodes and says why. |
| `GEO_ASN_DB` | `/opt/deckhead/geo/dbip-asn-lite.mmdb` | DB-IP "IP to ASN Lite" MMDB. Missing: the map works without networks. |
| `HEALTH_FILE` | `/opt/deckhead/health/health.json` | Alarm states and sensor fingerprints, written by `deckhead-health` on the mgmt host and mounted read-only. Missing: the "Sensor integrity and alarms" panel says so and nothing else changes. |
| `ANALYST_URL` | empty | Base URL of an OpenAI-compatible API (`https://host[:port]/v1`); the console posts to `/chat/completions` under it. `https` only. |
| `ANALYST_MODEL` | empty | Model name to ask for. |
| `ANALYST_API_KEY` | empty | Bearer key for that endpoint. All three or none: with one missing or malformed the analysis is off and the Signals panel says which variable, never its value. |
| `LOG_LEVEL` | `INFO` | Python log level. |

The seed is only used to recognise tokens found in events. The console never shows, derives for
display, or serves bait. The tokens and secrets derived from it are sent to Quickwit (loopback) as
search terms and nowhere else: they are not logged, not returned, and a Quickwit error for such a
query is replaced by a fixed message because Quickwit quotes the query it rejects.

### Self-check of `BAIT_SEED` and `SENSOR_IDS`

Both settings fail silently when wrong (SSH tokens simply stop resolving), so the console checks
them against data it already has and reports `bait_check` in `/api/v1/me` and `/api/v1/tripwires`:

- **Seed.** The decoy leaves its own bait unredacted in the request it logs and tags the event
  with `bait.used`. The console re-resolves the newest 100 such events (last 7 days) with its own
  seed and the event's sensor id. If it finds the placement the sensor tagged, the seed is
  confirmed; if a configured sensor has tagged uses and none resolves, that is a `warn`. Uses that
  cannot show a token (a JWT merely signed with a bait secret, a body cut at the log cap) count
  neither way. With no bait use yet there is nothing to compare: `unknown`, not `ok`.
- **Sensor ids.** Configured ids with no events in the last 7 days, and ids that send events but
  are not configured, are each a `warn`. Malformed entries in `SENSOR_IDS` too.

The header pill reads `BAIT · N SENSORS` only for `ok`; otherwise `· CHECK` (blinking, yellow) or
`· UNVERIFIED`, with the reasons as its tooltip and in the Tripwires view. The result is cached
for 2 minutes. Messages contain sensor ids and counts only.

## API

JSON, same-origin. Errors are `{"error": {"code", "message"}}`. Times are unix seconds; `from` is
inclusive, `to` exclusive; when omitted the range is the last 24 h. `POST` bodies must be
`application/json`, at most 16 KiB (128 KiB for `events/analyse`), with no unknown keys.

| Endpoint | Request | Response |
|---|---|---|
| `GET /healthz` | | `ok` |
| `GET /api/v1/me` | | `user`, `email` (sanitised `X-Forwarded-*`, display only), `quickwit_ready`, `bait_resolution`, `sensors_configured`, `bait_check {status: ok\|warn\|unknown, seed, sensors, messages[]}` |
| `GET /api/v1/indexes` | | per index: `docs`, `size_bytes`, `splits`, min/max timestamp, `fields` (contract fields plus names seen in recent hits), `default_columns`, `facet_fields`; `limits`; `analysis {enabled, model, problem}` (whether a model is configured) |
| `POST /api/v1/search` | `{index, query, from, to, limit, offset, sort}` | `hits`, `count`, `took_ms`, `histogram {interval_s, buckets[{t, count}]}` |
| `POST /api/v1/search/ask` | `{index, text, from?, to?}`: a question of 3 to 400 characters and the index selected | `index`, `query`, `range_s` (the period the question named, in seconds, or `null` for the range given), `range` (the preset of that length, if there is one), `range_limited` (the period was cut to 31 days), `from`, `to`, `count` (events the query matches in that range), `explanation`, `model`, `duration_s`. 409 when the analysis is off, 429 when two requests already wait on the model, 502 when the model failed or wrote no usable query |
| `POST /api/v1/events/analyse` | `{index, event}`: one hit as a search returned it | `summary`, `actor` (`scanner`, `bot`, `human`, `ai_agent`, `unclear`), `confidence`, `next_steps[]`, `hunts[]`, `model`, `generated_at`, `duration_s`, `sent {fields, fields_total, before, after}`. Same refusals |
| `POST /api/v1/facets` | `{index, query, from, to, fields[], size}` | `facets {field: {buckets[{value, count}], error?}}` |
| `GET /api/v1/hunts` | | `hunts[]` (schema in `detections/README.md`), `errors[]` for invalid files |
| `POST /api/v1/hunts/run` | `{id, from?, to?, limit?, offset?}` | as search, plus `hunt`, `groups[]` when the hunt has `group_by`, `_bait` per hit when it has `annotate: bait` |
| `GET /api/v1/overview` | | per index: events and distinct sources over 24 h, 15-minute series; `tripwire_hits`; `bait_served {events, sources}`. Suricata's `sources` leaves the sensors' own addresses out; `events` and the series are everything logged |
| `GET /api/v1/fleet` | | per sensor: `status` (`ok`, `degraded`, `no_data`), per log type `status` (`ok`, `stale`, `no_data`, `error`), `last`, `age_s`, `events_1h`, `events_24h`; `own_addresses[]` (learned, see "A sensor's own traffic"); `outbound {events_24h, top_ports[{port, count}]}`, or `null` while the address is not known; `own_min_sources` (how many distinct sources teach an address) |
| `GET /api/v1/brief` | | `findings[]` (at most 8, ranked): `id`, `kind` (`bait_use`, `agent_source`, `sensor_outbound`, `sensor_health`, `ssh_cluster`, `volume_surge`), `severity`, `title`, `subject {type, value}`, `facts[{label, value}]`, `pivots[{label, view, arg, params}]`, `analysis {meaning, confidence, next_steps[], hunts[]}` or `null`; `total` (findings before the cut); `analysis {enabled, problem, running, model, generated_at, age_s, duration_s, headline, assessment, error {at, message}, retry_after_s}`; `errors`. Asking for it starts an analysis when one is due (see "Signals") |
| `POST /api/v1/brief/analyse` | `{}` | Starts an analysis now; `analysis` as above. 409 when the analysis is off or one is running, 429 within five minutes of the last start |
| `GET /api/v1/report?date` | `date` is a UTC day, `YYYY-MM-DD`; the last finished day when omitted | `date`, `from`, `to`, `complete`, `generated_at`, `scope {sensors, surfaces}`, `totals {events, sources, ranked, distinct, by_band}`, `listed`, `not_listed`, `sources[]` (`src_ip`, `country`, `asn`, `network`, `score`, `band`, `first_seen`, `last_seen`, `events`, `surfaces`, `sensors_reached`, `signals[{id, class, title, points, detail}]`, `bait {uses, kinds, pivots, fastest_serve_to_use_s}`, `fingerprints {kind: [values]}`), `behaviours[{id, class, title, description, sources, detect}]`, `fingerprints[{kind, value, sources, strongest_band, src_ips}]`, `networks[]`, `caveats[]`, `withheld[]`, `geo`, `errors`, and `markdown` (the same report as text). 400 for a day that is malformed, in the future or more than 400 days old |
| `GET /api/v1/report.md?date` | as above | the Markdown alone, `text/markdown`, as an attachment |
| `GET /api/v1/sources?from&to&limit` | | ranked sources: events, sensors, protocols, `score`, `band`, fired `signals`; `from` and `to` are the range the answer covers (see "Caching") |
| `GET /api/v1/sources/{ip}?from&to` | | `score`, `band`, `signals[]` with evidence, `limits_applied`, `features`, `timeline[]`, `fingerprints`, `bait {served, used}`, `own_address_of[]` (sensor ids, when the address is a sensor's own) |
| `GET /api/v1/tripwires?from&to` | | `rows[]` (one per bait use); `by_placement[]`: every known or served placement with `uses`, `sources`, `pivots`, `median_latency_s`, `served`, `served_sources`, `last_served`, `known`, used ones first, then by serves; `funnel {served_events, served_sources, uses, use_sources}`; `by_kind`; `placements`; `scan` (`decoy_matched`, `decoy_fetched`, `cowrie_targeted`, `cowrie_targeted_requests`, `cowrie_targeted_truncated`, `cowrie_needles_skipped`, `cowrie_candidates`, `cowrie_scanned`); `bait_check` |
| `GET /api/v1/tripwires/context?ip&at&n` | | What one source did either side of a moment (`at`: RFC 3339, as in a row's `ts`; `n`: 1 to 50 per side, default 10), from all three logs within 24 hours: `before[]`, `at_events[]`, `after[]` (timeline entries with `offset_s`), `more_before`, `more_after`, `errors` |
| `GET /api/v1/map?from&to&limit` | | `sensors[]`, `nodes[]` (one per country), `asns[]` (top `limit` networks, default 25, at most 100), `unlocated`, `truncated`, `totals`, `geo_db`, `errors`; see "Traffic map" |
| `GET /api/v1/signals` | | the signal catalogue, class caps and bands |

`overview` and `signals` are additions to the original endpoint list: the first feeds the Overview
KPIs in one call, the second lets the UI and docs show the catalogue without duplicating it.

Limits (all in `config.py`): 500 hits per page, offset up to 10 000, queries up to 2000
characters, ranges up to 31 days and not in the future, at most 120 histogram buckets, 12 facet
fields of 20 values, 50 ranked sources, 10 s Quickwit timeout, 8 concurrent Quickwit requests.
`sort` is a direction on the timestamp (`desc` or `asc`), never a field. The expensive views
(overview, fleet, sources, tripwires, map) are cached for 30 s (see "Caching"). The map reads at
most 3,000 addresses per index and lists 5 networks and 5 addresses per country.

### Caching

Where the time goes. Ranking 50 sources fetches up to 300 events per source and index: 150
searches and, on a busy day, 15,000 documents or more. Quickwit spends its time on the documents,
not on the searches: measured on 0.9.3 held to two CPUs, those 150 requests take 2.4 to 2.5 s
whether they are sent one at a time or eight at once, 0.6 s with `max_hits: 30` and 0.1 s with
`max_hits: 0`, and both CPUs are busy throughout. So the fan-out is not made cheaper by batching
or by more concurrency, and scoring on fewer events would change the scores. The map is the same
ranking of 50 plus three aggregations and a few thousand database lookups (6,500 addresses in the
real DB-IP files: 0.2 s cold, under a millisecond once cached): it costs what `sources?limit=50`
costs, about twice the default `sources` request, which ranks 25. What the console can avoid is
doing it more than once, and making anyone wait for it twice:

- **A range that ends now is put on a grid.** "Last 24 h" used to end at a different second on
  every request, so no two requests shared a cache entry: the Overview, the Map and the Sources
  view each ranked the same sources again, and so did every refresh. `sources` and `map` now move
  a range whose `to` is within 60 s of the clock forward to the next multiple of 1/1440 of its
  length (24 h and longer: one minute; never less than 10 s) and keep its length. Nothing
  is indexed after "now", so the later end adds nothing; the start moves by at most 0.07% of a
  range of four hours or more and by less than 10 s of a shorter one (1.1% of the 15-minute
  preset). Ranges under 15 minutes are used as given. The answer is reused until the grid moves
  (at most 60 s, whatever the range). Its `from` and `to` say what it covers: `from` is the grid's
  start and `to` the server's clock when it was built, never a time that has not happened yet.
  A range that ended earlier is used exactly as given (and cached for 30 s, as before). The
  client's `from`/`to` are validated once, on arrival; the map hands the ranking the range it was
  given, so a browser clock a few seconds ahead cannot make the grid's end "in the future".
- **A refresh does not wait.** The Overview and the Map ask again every minute, and by then the
  grid has moved. If there is an answer for the same range ending at most two minutes earlier
  (and at most a thirtieth of the range: 15-minute ranges 30 s, 30-minute ranges one minute), it
  is returned at once and the answer for the new grid point is built in the background for the
  next request. An open tab therefore pays the ranking once, when it opens, and afterwards shows
  numbers one refresh old; the range in the view's header is the range of the numbers shown. If
  the background build fails, the error is reported by the next request that has nothing recent
  enough to show.
- **One build per answer.** Requests for an answer that is being computed wait for that
  computation instead of starting their own; an error goes to every waiter and is not remembered.
- **A source is scored once per range.** The Overview asks for 25 sources, the Sources view and
  the map for 50: the scoring of a source (its event fetches) is cached by address and range, so
  the larger ranking only scores what the smaller one did not.
- Timestamps are parsed once per distinct string (parsing was a quarter of the ranking's CPU).

Measured against a local Quickwit 0.9.3 with this repo's index configs, Quickwit held to two
CPUs: 1.1 million synthetic events (one campaign holding most), 6,500 sources, three sensors;
median of three runs, before -> after. Overview, then Map, then Sources within a minute:
1.3 + 2.5 + 2.4 s -> 1.3 + 1.3 + 0.0 s. The map again five seconds later: 2.5 s -> 1 ms. The map's
refresh a minute later, and every one after it: 2.5 s -> 1 ms. A single cold request, the first
after a restart or after the view was closed for more than two minutes: `sources?limit=50`
2.2-2.5 -> 2.35 s, `sources` (25) 1.2-1.3 -> 1.2 s, map 2.5 -> 2.45 s. That cold cost is Quickwit
reading up to 45,000 events and nothing in the console changes it.

What would change it is in the index configs, not here. Quickwit stores documents in compressed
blocks of 1 MB by default (`indexing_settings.docstore_blocksize`), and reading one event
decompresses its whole block. With `docstore_blocksize: 65536` on the three indexes and the same
data, the same cold requests took 0.34 s (`sources?limit=50`), 0.19 s (`sources`) and 0.52 s (map)
with identical answers, for 2% more disk. Quickwit 0.9.3 accepts the setting as an index update;
it applies to splits written afterwards. It is not set in `mgmt/quickwit/indexes/` today.

How the ranking is bounded: one terms aggregation per index finds the busiest addresses; every
address with a decoy bait use, or with an SSH login or command that carries bait, is added
regardless of volume (agents are often quiet) and counted by name if it is below the busiest-N
cut; each candidate is scored on its first 300 events per index plus all of its bait events, SSH
ones included. The detail view uses 500 per index and says when it is a sample. Sources that were
only *served* bait are not promoted: scanners are served bait all day and would fill the 50 slots.
A sensor's own outbound traffic is excluded in each of these queries (next section).

## Signals

The Overview opens with the findings of the last 24 hours, ranked. `brief.py` decides what is a
finding and in what order; nothing in that decision involves a model.

| Kind | What fires it | Rank |
|---|---|---|
| `sensor_outbound` | A sensor's own outbound traffic went to a port other than 53, 80, 123 or 443 | first: a sensor that talks to anything else may no longer be yours |
| `bait_use` | A source used bait (one finding per source, all its uses together); higher when it carried bait from one surface to another | next |
| `sensor_health` | A configured sensor is `degraded` or has `no_data` | next |
| `agent_source` | A source scored `strong` or `likely` and is not already listed for bait | by score |
| `ssh_cluster` | At least 20 sources share one HASSH in cowrie; with the username, password and banner most used among a sample of 50 of them | by size |
| `volume_surge` | A log's last full hour is at least 3 times its median hour and at least 500 events | last |

Each finding carries its facts and pivots: links into Sources, Search, Tripwires or a hunt, built by
the console from a view name and parameters.

The panel shows the analysis' headline and assessment first, then the findings as a list of closed
rows: severity, title, the first line of the reading (or the first two facts without one) and the
confidence. A row opens to its facts, reading, next steps and links; what is open stays open across
refreshes.

### The analysis

With `ANALYST_URL`, `ANALYST_MODEL` and `ANALYST_API_KEY` set, the findings are sent to that
endpoint (`analyst.py`) and each comes back with what it likely means, a confidence and up to three
next steps; the panel gets a headline and a short assessment. The request is a plain
OpenAI-compatible one: `/chat/completions`, a `json_schema` response format built per request, low temperature, a
bounded `max_tokens`. A server that rejects the schema is asked again without the llama-specific
`chat_template_kwargs`, then with plain `json_object`; the shape that worked is remembered.

- **When it runs.** In the background, when the Overview is open and there is no analysis yet, the
  last one is older than 30 minutes, or a finding appeared that it did not see. Never more often
  than every five minutes, also after a failure and for the "analyse now" button. A console nobody
  looks at asks nothing.
- **What is sent.** The findings (kind, severity, title, facts) and the titles of the saved hunts.
  For the first five findings about one source, twelve one-line event summaries from its timeline
  (its first four and its latest eight). Every string is cut to 160 characters and the whole
  request to 24,000; findings are dropped from the end to fit. Source addresses are sent. The
  sensors' own addresses are replaced by `[sensor]` in the event summaries and appear in no fact;
  the bait seed is never part of a request, and the API key only its `Authorization` header.
- **Bait.** Every bait token and bait-derived secret the console knows (`BaitContext.needles`) is
  replaced by `[bait]` in every string before it leaves; placements are named. A value that merely
  embeds a bait secret (a JWT signed with one) cannot be recognised this way.
- **Hostile input.** Event text is written by attackers and some of it is written for models. The
  system prompt says it is data, but the design does not rely on that: the model has no tools, its
  reply is parsed against the schema again (`parse_reply`), it can name findings and hunts only by
  the ids it was handed, and everything it writes is shown as text. It produces no link, no query
  and no markup that is interpreted. The worst a successful injection can do is make the text of
  the reading wrong, which is why the facts and the evidence links sit next to it.
- **Failure.** A malformed reply is repaired once (temperature 0, told what was wrong). Any other
  failure is state: the panel shows a fixed message with at most a status code (never the
  endpoint's own text) above findings that are unaffected.

The analysis is kept in memory: a restarted console asks again when the Overview is next opened.

### Asking the model

The same endpoint answers two requests the analyst makes by hand and waits for. Both are off, with
the control disabled and saying why, when `ANALYST_*` is not set. At most two wait on the model at
a time; the Overview's background run is separate.

**Ask (Search).** A question in plain language becomes a query. The model picks the index, writes
the query and, when the question names a period that ends now ("the last 12 hours"), says how
long it is; any length up to 31 days is used as asked, as a preset when it is one and as a custom
range otherwise. The console puts all three into the Search view and runs it like a typed query; the line under the box says which
model wrote it, for which question, and what the model says it matches.

- **What is sent.** The question (bait secrets replaced by `[bait]`), the index selected, and for
  each index its description, field names, which fields are tokenized and a few known values, all
  from `fields.py`. **Nothing recorded by a sensor**: no event, no field name seen in events, no
  facet value. A model that has read attacker text never writes a query, and the one that writes
  queries has read none.
- **What comes back** is checked before it is used (`parse_query_reply`): an allowlisted index,
  a query that passes what a typed one passes, naming only fields from the catalogue (plus
  `http.request.headers.*` on the decoy index), a period as an amount of minutes, hours or days.
  Then it is run once for its
  count. A reply that fails a check, or a query Quickwit refuses, goes back to the model once with
  the reason. The query can only read, through the same client as every other search.
- **A query only selects.** It cannot count or rank. Asked "which source sent the most requests",
  the model is told to select the events to be counted and to point at the Facets panel and the
  Sources view, which do the counting.
- **It can be wrong.** A query that parses can still miss the question: a value spelled as the
  model guessed, a tokenized field treated as exact. The query is always shown and editable, and
  the count is the first thing to look at.

**Analyse this event (Search, Hunts).** An open row has a button that sends that event to the
model and shows its reading in the row: what the event is, who is most likely behind it (`actor`,
`unclear` unless the facts say), a confidence, up to three next steps and saved hunts worth
running.

- **What is sent.** Up to 80 leaf fields of the event, each value cut to 600 characters and the
  whole event to 16,000; one-line summaries of up to eight events of the same source on each side
  of it, from all three logs (the Tripwires context); the bait placements the event used, by name;
  the titles of the saved hunts. Bait secrets are replaced by `[bait]` and the sensors' own
  addresses by `[sensor]` in every string, the event's destination address included. The row says
  how much was sent.
- **Hostile input.** As for the Overview: the reply is parsed against its schema again
  (`parse_event_reply`), hunts are named by id only, and every word is shown as text. An event that
  talks the model into something can make this one reading wrong and nothing else.
- **The event is the browser's copy** of a hit, posted back, because events have no id common to
  the three logs. The endpoint therefore sends what its caller gives it, which is someone who can
  already read every event; it is bounded and redacted as above either way.
- A reading is kept for 30 minutes (64 events); a failure is not kept.

## Daily report

Everything else in the console is for its operator. The Report view is the one answer meant to
leave: for defenders elsewhere, and as Markdown for the agents that write their detections. It
covers one UTC day (the last finished one by default; the running day is marked incomplete) and is
built on request from what Quickwit holds, so any day still indexed can be asked for again.

What is in it, for the sources that scored `strong` or `likely` (at most 25, by score):

- **Sources**: address, country and network, score and band, first and last seen, surfaces touched,
  how many sensors it reached, the signals it fired with their counts and timings, the bait it used
  as kinds and surface pairs (`web->ssh`) with the fastest serve-to-use time, and its fingerprints.
- **Behaviours**: every signal a listed source fired, with what it is and how to look for it in
  other logs (`report.DETECT`: where to look, the pattern with the thresholds `scoring.py` uses,
  and what makes it wrong). This is the part meant to become detections.
- **Client fingerprints**: JA4, JA3, HASSH, SSH banners, user agents, MCP client names and the LLM
  model names asked for, most shared first.
- Limits (a score is not attribution; an address is a lead with an expiry) and what was left out.

**It does not describe the fleet.** A reader who knew what the decoys serve could tell a sensor
from a real host, so `report.py` builds each entry by naming what goes in; nothing reaches the
report by not being removed.

- Sensors are a count. Their ids, addresses and host names are in no field, a TLS SNI is not a
  fingerprint here, and a source that is a sensor's own address is not listed.
- Bait is a kind and a pair of surfaces. No token, placement, decoy path or tool name.
- Nothing typed at a decoy: no credential, command, path, body or prompt. Part of that is other
  people's: the passwords tried over SSH are often somebody's real ones.
- A signal carries the detail keys on `ALLOWED_DETAIL` and never its evidence lines.
- Every attacker-chosen string has bait secrets and sensor addresses replaced, as for the model.

**Its readers include language models**, and a user agent can be written for them. In the Markdown
every attacker-chosen value is in a code span it cannot close (backticks, pipes and line breaks are
replaced), the preamble says a code span is data, and no such value is a heading, a link or a
line of its own. The page never renders the Markdown; it copies or downloads it.

The report is not published anywhere by the console: it is behind the same sign-in as everything
else, and a person decides where a day's file goes.

## Sensor integrity and alarms

`GET /api/v1/health` and the Overview panel of that name show two things the console cannot
work out from events, both read from `HEALTH_FILE` (`health.py`):

- **Alarms.** Every Deckhead CloudWatch alarm and its state. The two credential tripwires are
  always listed; the pipeline alarms only when they are not `OK`. A tripwire watches CloudTrail
  for the sensor role being used in a way no sensor uses it, from outside the sensors.
- **What each sensor reports about itself.** Hashes of its firewall rules, running images,
  bundle, configuration, units, accounts and ways in, its listening ports and whether an SSH
  server runs. A sensor is `changed` when its report differs from its own baseline, `stale`
  after 20 minutes without one, `invalid` when the report is not in the expected shape.
  Sensors must also agree with each other on the bundle, the listening ports and SSH.
  A new kernel on its own, on a sensor that has booted since its baseline, is not a change:
  sensors install their own updates and reboot. It is noted in the row and the sensor stays
  `unchanged`.

A firing alarm and a changed or invalid sensor are findings in the Signals panel. A tripwire
ranks above everything else there: it is the one signal a taken-over sensor cannot forge.

A report is written by a sensor, which is attacker-facing. `health.py` checks every field
against a shape (a 64-digit hash, a port list, a boolean, a short plain word, a timestamp),
drops everything else and marks the sensor `invalid`. A report under one sensor's prefix that
names another sensor is invalid. The collector caps a report at 16 KiB and the file at 512 KiB.

## A sensor's own traffic

Suricata watches the whole interface, so everything the sensor sends itself (DNS lookups, log
shipping over TLS, NTP, package mirrors) is indexed in `deckhead-suricata` with the sensor's
address as `src_ip`: on a quiet sensor that is close to half of its Suricata events. Cowrie and
the decoy only log what connects to them and are not affected. Counted as a source, the sensor
was the busiest "attacker" in its own data.

The console is not told the sensors' addresses (only their ids), so it learns them
(`app/ownaddr.py`, `Service.own_addresses`). The one thing only a sensor's address does is receive
flows from many different sources. An attacker that floods a sensor is a top *source*; a resolver
or upload endpoint is a destination of one source, the sensor. An address is taken for a sensor's
own only if all of this holds:

1. On that sensor, at least 25 distinct sources (`OWN_MIN_SOURCES`) sent traffic to it, in the
   last 24 h or the last 31 days. Two windows: 31 days is every range the API accepts that ends
   now and survives days without Suricata; the last day finds a rebuilt sensor's new address
   as soon as 25 sources have reached it, however busy the month's other destinations were. The request is `terms(sensor) > terms(dest_ip, 50) > cardinality(src_ip)`.
2. It is a unicast address (broadcast, multicast, link-local and loopback destinations are ignored).
3. It is not the source of any cowrie or decoy event in 31 days. Those are accepted TCP
   connections, which cannot be made with a forged source address: an address that ever logged
   in to a honeypot is somebody else's.
4. It sent nothing to another such destination on the same sensor. A sensor does not connect to
   itself; whoever connects to it is its client. This also covers an old address that a rebuilt
   sensor gave up and someone else was handed.
5. The sensor has at most 6 such destinations (`OWN_MAX_ADDRESSES`: IPv4, a reserved-address
   anchor, IPv6, and the same again after a rebuild). More is logged as contested and nothing is
   learned for that sensor.

Every doubt resolves towards "not the sensor's own", which is what the console showed before: the
address stays in the lists. If a check cannot be made (an index is down) nothing new is learned
and what was known is kept. What the rules themselves do not rule out: Suricata decodes tunnels
(GRE, IP-in-IP, Teredo), so someone whose forged inner packets reach the sensor chooses both
addresses of the resulting events. That can add a destination with many "sources", but it cannot
remove the sensor's real address or the sender's own flows towards it (rule 4), and it does
nothing for an address that ever completed a connection to cowrie or the decoy (rule 3). Hiding
an address would take forged tunnel traffic that also pushes the real address out of the sensor's
50 busiest destinations, for a source that only ever scanned. As deployed, such packets do not
arrive: the sensors' cloud firewalls (`terraform/modules/sensor-digitalocean`, `sensor-linode`, `sensor-aws`)
admit the honeypot TCP ports and ICMP and nothing else, so no GRE, IP-in-IP or UDP-encapsulated
packet reaches the interface Suricata listens on. The gap opens only if those firewalls are
widened to another protocol.

A sensor's address is not learned until 25 sources have reached it, which on a new or rebuilt
sensor takes as long as background scanning takes to find it. That is a normal state, not a
fault: the fleet table says `not learned yet` (the tooltip says what it waits for), the API has
`own_addresses: []` and `outbound: null`, and until then the address is listed as a source, as it
was before. A dash in that column means the address is known and Suricata could not be asked.

What is done with it:

- Left out, per sensor: `NOT ((sensor:"<id>" AND (src_ip:"<own>" ...)) OR ...)` is part of the
  Suricata queries of the ranking (the busiest-N aggregation, the by-name counts, the per-source
  event fetches), of the map (its 3,000-address aggregation, its sensor totals, its by-name
  counts) and of the Overview's source count. It is in the query, not applied afterwards, so the
  sensor does not take a slot of any cap. It is scoped to the sensor: the same address turning up
  as a source at another sensor is a source there.
- Not thrown away: `GET /api/v1/fleet` reports per sensor `own_addresses` and
  `outbound {events_24h, top_ports}` (the five busiest destination ports), and the Overview's
  fleet table shows them. DNS (53), log shipping (443) and time (123) are expected; anything else
  is a connection a honeypot made and deserves a look. The figure counts what the sensor *started*:
  events from a source port below 32768 are its answers to visitors (from port 22, 23, 80, ...),
  which Suricata sometimes logs with the sensor as the source, and are left out. Search, hunts and the fleet's per-log-type
  counts still see every event, and `GET /api/v1/sources/<own address>` still shows the traffic,
  with `own_address_of` saying what it is.
- Refreshed every 10 minutes in the background (requests keep using what is known); a failed
  attempt keeps the previous answer and is retried after 30 s. After a restart the first request
  that needs it waits for the learning: two aggregations and the checks of rules 3 and 4 (five more
  requests and 15 ms on the test set under "Caching").
- Ranges that end more than 31 days ago are outside the evidence window: an address the sensor
  had only then is not recognised, and shows as a source as before.

How bait is found in SSH events. Cowrie events carry no bait fields, so the console resolves
tokens in usernames, passwords and command lines itself. Two bounded lookups feed the resolver:

- **Token search** (whole range): `password:"<needle>" OR username:"<needle>" OR input:"<needle>"`
  for every token and every derived secret of every configured sensor, split into queries of at
  most 12 000 characters (`BAIT_QUERY_CHARS`; about 7 queries for two sensors), at most 40 per
  lookup (`BAIT_QUERY_MAX_REQUESTS`, roughly a dozen sensors; beyond that raw tokens are still
  all asked for and the remaining derived secrets are left to the scan below, which the view
  says). Each returns its newest 500 matches. Volume cannot bury these. It finds a needle that is
  the whole password or username (exact, case-sensitive: those fields are `raw`) or whole words of
  a command line (any case: `input` is tokenized).
- **Newest-N scan** (backstop): the newest 500 login and command events, resolved in the console.
  This is the only way a token inside a longer password (`pw-<token>`), glued to other letters or
  digits in a command, or an upper-cased token typed as a password is found, and only while the
  event is among the newest 500. Raw fields have one term per whole value, so no bounded query can
  express those.

Serve counts in the Tripwires view and the Overview tile come from one aggregation over
`bait.served` (terms, with `cardinality(src_ip)` and `max(timestamp)` per placement, up to 200
placements), never from fetched hits.

## Traffic map

`GET /api/v1/map` answers "where did this range's traffic come from" by country and by network.
It is orientation: an address is placed where a free database puts its last hop, so a VPN, proxy,
Tor exit or cloud address maps to the provider, a residential proxy looks like a home user, and a
country is one point. Nothing from the map feeds the score.

```
{ "from", "to",
  "sensors": [{ "id", "provider", "region", "lat", "lon", "events" }],
  "nodes":   [{ "country", "name", "lat", "lon", "sources", "events",
                "events_by_log_type": {"cowrie", "decoy", "suricata"}, "by_sensor": {"<sensor id>": events},
                "sources_by_sensor": {"<sensor id>": distinct addresses},
                "max_band", "scored",
                "top_asns":    [{ "asn", "org", "hosting", "sources", "events" }],
                "top_sources": [{ "src_ip", "events", "band", "score" }] }],
  "asns":    [{ "asn", "org", "hosting", "countries": [], "sources", "events", "max_band" }],
  "unlocated": { "sources", "events" }, "truncated", "totals": { "sources", "events" },
  "geo_db": { "name", "build", "attribution", "url" } | null,
  "errors": { "<index>" | "geo" | "scoring": "<message>" } }
```

How it is built and bounded:

- **One aggregation request per index, no hits.** `terms(src_ip, size 3000)` with a
  `terms(sensor, size 20)` sub-aggregation, plus `terms(sensor, size 100)` for the sensor totals.
  The 3,000 is `MAP_MAX_SOURCES`, per index. Quickwit 0.9.3 refuses an aggregation with more than
  65,000 buckets, sub-buckets included: measured on a real one, 3,000 addresses that each reached
  20 sensors is answered in about 0.2 s (6.8 MB of JSON) and 3,100 is an HTTP 500. The cap is set
  so that the worst case fits (`3000 * (1 + 20) + 100`), and a test holds that line.
- **`truncated`** is true when any index had more distinct addresses than the cap (Quickwit's
  `sum_other_doc_count`). Then `nodes`, `totals` and `by_sensor` cover the busiest 3,000 per index
  and undercount the rest; `sensors[].events` stays exact, it comes from its own aggregation.
- **A sensor is never a source.** Its own outbound traffic is excluded in the queries (see "A
  sensor's own traffic"), so it is in no node, network or total, takes none of the 3,000 slots,
  and `sensors[].events` is what reached the sensor, not what it sent.
- **Weighting.** One brute-force campaign can hold most of a range's events. Drawn with area in
  proportion to events, its country was the only visible mark and every other one sat at the
  minimum size. Dot radius and flow strength are now logarithmic between a floor and the largest
  value (`weight = log(v / floor) / log(max / floor)`, `mapmath.js`). The floor is four decades
  below the largest value and never below 1: a logarithm from 1 spends most of its length on
  values no country has when the leader is in the millions, and drew a country with a sixtieth of
  the leader's events at 13.2 of 17, next to the leader. With the floor that country is at 11.2,
  one with a thousandth at 7.3, and whatever has less than a ten-thousandth at the minimum of 4;
  proportional area had the runner-up at 5.7. The floor follows the largest value only, so a
  refresh does not resize every dot because one quiet country came or went. The scale separates
  and orders, it does not let sizes be read as amounts: the legend carries a size key (the floor,
  a middle power of ten, the maximum) drawn at the size the dots have on the map at its current
  width, and tooltips,
  accessible names and the tables give the exact numbers. "Weight by" switches dots and flows
  between events and distinct sources (`sources`, `sources_by_sensor`), which is the other way to
  keep a few very loud addresses from dominating. The choice is kept in the address (`s=sources`).
- **Bands** come from the Sources ranking for the same range (the same cache entry when that view
  asks for 50). Only those 50 sources are scored: every other source has `band: null` and
  `score: null`, and a country none of whose sources was scored has `max_band: null`. Null means
  "not scored", never "unlikely". `scored` says how many of a country's sources were. When the cap
  was hit, the scored sources are counted by name in one more request per index, so a quiet bait
  user is not lost behind 3,000 scanners. `top_sources` lists scored sources first, best score
  first, then the busiest.
  A map request for a range nobody has ranked yet therefore costs what the Sources view costs
  (about 50 sources times three indexes) on top of its own three aggregations; both are cached.
- **`limit`** (1 to 100, default 25) bounds `asns`. `nodes` holds every country seen (at most
  250), busiest first; `top_asns` and `top_sources` hold 5 each. No address appears anywhere but
  `top_sources`.
- **`unlocated`**: private, loopback, link-local, CGNAT, documentation, benchmarking, multicast and
  reserved addresses (never looked up), addresses the database does not have, and country codes the
  table has no point for (DB-IP's `ZZ`). `totals` = located + unlocated. A network with only
  unlocated sources still appears in `asns`, with `countries: []`.
- **`sensors`**: every configured sensor and every sensor that sent events. Its position is its
  provider region's city, from a static table keyed on the sensor id (`do-nyc3-01` -> New York);
  `provider` is `digitalocean`, `linode` or `aws` (or the id's first segment when it is none of them); an
  unknown region gives `lat: null, lon: null`, never a guess.
- **`hosting`** is true for about 60 curated AS numbers (large clouds, VPS and server hosters, two
  AI vendors, a few scanning organisations) in `geodata.py`. The list is incomplete by design: an
  unflagged network is "not on the list", not "residential".

The databases. Two DB-IP Lite MMDB files, IP to Country and IP to ASN, fetched and sha256-verified
by `mgmt/deploy.sh` and mounted read-only; the console process downloads nothing and sends no
address anywhere. They are opened once at start (about 18 MB in memory), lookups are cached (LRU,
50,000 addresses). The licence is CC BY 4.0 and asks for a link back wherever the data is shown:
`geo_db` carries `IP Geolocation by DB-IP` and `https://db-ip.com`, and the Map view renders them.
Keep that link if the view changes. If the country file is missing, unreadable or not a DB-IP Lite
database, `geo_db` is null, `nodes` and `asns` are empty, everything is `unlocated`, and
`errors.geo` says so in plain words; every other endpoint is unaffected. If only the ASN file is
missing, the map works without networks. AS organisation names are third-party text: stripped of
control characters, cut at 80 characters, rendered with `textContent` like event data.

Why there is a reader in `mmdb.py` instead of the `maxminddb` package: the package has no
pure-Python wheel, only per-platform wheels around a C extension, which would add two more
per-architecture hashes to `requirements.txt` and a C parser to this container for one function
call. The format is small and public. The reader was compared with `maxminddb` 3.3.0 on both
databases of the pinned month: 322,000 random IPv4, IPv6 and IPv4-mapped addresses per file, no
difference; its tests build fixtures with a writer whose output `maxminddb` also accepts. A
lookup costs 5 to 20 microseconds. One deliberate difference: an IPv4-mapped IPv6 address is
looked up as its IPv4 address.

Static tables in `geodata.py`: country names and label points are generated from Natural Earth
10m admin-0 (public domain); region positions are city points from Natural Earth populated places,
for the region slugs DigitalOcean and Linode list and for 29 AWS regions.

## Quickwit mappings the console depends on

Index configs are in `mgmt/quickwit/indexes/`. The console was run end to end against them on
Quickwit 0.9.3. What it needs:

All three indexes:

- `timestamp`: datetime, `timestamp_field`, **fast** (sort, `date_histogram`, `max`).
- `sensor`, `src_ip`: text, `raw` tokenizer, **fast** (`terms`, `cardinality`; exact match
  `src_ip:"<addr>"`). `src_ip` must not be an `ip` field. The map needs nothing more: countries
  and networks are added in the console at query time, not indexed.
- Existence queries (`field:*`) are used on `bait.kind`, `bait.used`, `bait.served` and, in hunts,
  on dynamic header fields: the field must be fast or the index must have
  `index_field_presence: true`.

Fast fields used for facets and hunt groups (text ones `raw`, or tokenized with
`fast: {normalizer: raw}`):

- `deckhead-decoy`: `persona`, `event.kind`, `http.request.method`,
  `http.response.status_code`, `url.path`, `user_agent.original`, `bait.kind`, `bait.used`,
  `bait.served`, `tags`, `llm.model`, `llm.auth_scheme`, `mcp.method`, `mcp.client_name`,
  `mcp.client_version`, `mcp.tool`. Indexed for queries: `llm.tools_count` (numeric),
  `http.request.headers.*` (dynamic).
- `deckhead-cowrie`: `eventid` (raw: the console queries it with exact phrases), `session`,
  `username`, `password`, `version`, `hassh`, `protocol`. The bait token search needs `username`
  and `password` indexed `raw` and `input` tokenized with `record: position` (a derived secret
  such as `sk-…` is a phrase of several tokens). Changing those tokenizers changes what it finds.
- `bait.served` must stay a fast `raw` field in `deckhead-decoy`: it is the terms field of the
  serve aggregation.
- `deckhead-suricata`: `event_type`, `app_proto`, `dest_port`, `alert.signature`, `tls.ja4`,
  `tls.ja3.hash`, `tls.sni`, `ssh.client.hassh.hash`, `ssh.client.software_version`,
  `http.http_user_agent`. Learning a sensor's own address needs `dest_ip` as a fast `raw` text
  field (a terms aggregation, and exact matches spelled as Suricata logged the address) and the
  outbound figure needs `dest_port` fast and `src_port` indexed as a number.

A facet on a field that is not fast does not break the page: the facets endpoint retries per field
and reports that one as unavailable.

Quickwit behaviour the code relies on, checked against 0.9.3: `sort_by: "timestamp"` is
descending and `"-timestamp"` ascending; `date_histogram` keys are milliseconds; `max` on a
datetime field is nanoseconds (`events.normalise_epoch` accepts any unit); dynamic fields are raw
and fast by default; `cardinality` and `max` work as sub-aggregations of `terms` on a multi-valued
field, and `cardinality` two `terms` levels down; a query that is only a negation
(`NOT (sensor:"a" AND src_ip:"b")`) is accepted and matches everything else; `terms` on the
numeric `dest_port` returns numeric keys; an aggregation that would return more than 65,000 buckets (sub-buckets included) is
answered with HTTP 500, and `terms` reports what it cut in `sum_other_doc_count`; a phrase on a
`raw` field matches the whole value only and on a `default` field matches
lower-cased alphanumeric tokens in sequence; a 12 000-character OR query (and a 76 000-character
one) is accepted and answered in milliseconds; a rejected query is quoted back in the error.

## Security model

- **No auth in the app.** nginx `auth_request` and oauth2-proxy decide who gets in. The app binds
  loopback and reads `X-Forwarded-User` / `X-Forwarded-Email` only to show who is signed in, after
  stripping everything outside `[\w.@+\- ]`. Anyone who can reach port 3300 directly has full
  read access, so nothing but nginx may reach it.
- **Read-only towards Quickwit.** Quickwit has no auth, so the console is its only client and
  `quickwit.py` can express exactly three requests: `GET /health/readyz`,
  `GET /api/v1/indexes/<index>/describe`, `POST /api/v1/<index>/search`. `<index>` is checked
  against the three-entry allowlist inside the client as well as in validation. No client input
  reaches a URL path; addresses are parsed with `ipaddress` and quoted into queries; field names
  must match a strict pattern. A test asserts that a full pass over every endpoint produces only
  those request shapes.
- **One optional outbound connection.** Only when `ANALYST_*` is set, and only to that endpoint:
  the Overview's findings, an event the analyst picked, or a question the analyst typed go to a
  model, and a reading (text) or a query (checked, read-only, shown) comes back. What is sent,
  what is withheld and why a hostile event cannot use the model against the analyst is under
  "Signals".
- **One answer written to be shared.** The daily report is built from an allowlist so that it
  names no sensor, no bait and nothing typed at a decoy, and so that an attacker's string cannot
  act as Markdown in it ("Daily report"). The console sends it nowhere.
- **Event data is hostile.** Every string in an event was chosen by an attacker. The front end
  never parses a string as markup: `static/js/dom.js` builds nodes with `textContent` and an
  attribute blocklist, and `link()` only produces in-app hash routes or `https:` URLs.
  `tests/test_static_safety.py` bans `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`
  and related sinks anywhere in the shipped JS. CSV export prefixes cells that start with
  `= + - @` so a spreadsheet does not run them.
- **Headers on every response**, errors and static files included:
  `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; font-src
  'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none';
  form-action 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `X-Content-Type-Options: nosniff`, same-origin COOP/CORP. So: no inline scripts, styles or
  handlers anywhere; layout values that depend on data are set through the CSSOM.
- **Cross-site requests.** The `POST` endpoints only read, but they still require
  `Content-Type: application/json` (which a cross-site form cannot send without a preflight the
  app never answers) and refuse `Sec-Fetch-Site` values other than `same-origin`/`none`.
- **Seed-derived values stay inside.** See Environment: needles go to Quickwit only; a test
  asserts none appears in any response, error or log line when the events hold no bait.
- **No outbound connections but Quickwit.** Geolocation is two local files; the app has no code
  path that fetches them or sends an address to a service.
- **Bounded work.** Every request to Quickwit carries a time range, a hit cap and bounded
  aggregation sizes; upstream errors are passed on as short text and internal errors as a
  generic message.
- **Container.** Non-root (10001), read-only root filesystem, `cap_drop: [ALL]`,
  `no-new-privileges`; detections and the geolocation databases are mounted read-only. It needs no
  writable path besides `/tmp`.

Credentials in events: the decoy redacts non-bait bearer tokens before they are logged; cowrie
passwords are attacker guesses and are shown as they were typed. Access to the console is access
to all of that, so keep the Pocket ID group small.

## Testing

```
python3 -m venv .venv && .venv/bin/pip install -r apps/console/requirements-dev.txt
.venv/bin/python -m pytest apps/console/tests -q -p no:cacheprovider
```

Offline and fast. `fake_quickwit.py` is an in-memory stand-in whose response shapes were copied
from a real 0.9.3 and which applies each field's tokenizer from `mgmt/quickwit/indexes/*.yaml`
(raw = whole value, default = tokens); `synth.py` builds agent-, scanner- and human-shaped event sets. The suite covers
every endpoint, the allowlist and limits (index injection, path traversal, oversize and malformed
input, bad ranges), security headers, each scoring signal with near-misses and the combination
rules, every shipped hunt against the schema, the map (reader, lookups, tables, endpoint), a
sensor's own address (learning, each rule with the forged-evidence case it is there for, what every
view leaves out), the caches, and the JS safety checks. Tests import the real `lib/deckhead_bait`. The map's databases are generated in
the test from documentation ranges by `tests/mmdb_writer.py`; no real database is committed.

Smoke run against a real Quickwit (what was done before this was handed over):

```
docker build -f apps/console/Dockerfile -t deckhead-console .          # from the bundle root
docker run -d --name qw --network n quickwit/quickwit:0.9.3 run
# create the three indexes from mgmt/quickwit/indexes/*.yaml, ingest NDJSON built with tests/synth.py
docker run -d --network n --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -e CONSOLE_BIND=0.0.0.0:3300 -e QUICKWIT_URL=http://qw:7280 -e SENSOR_IDS=... -e BAIT_SEED=... \
  -v "$PWD/detections:/opt/deckhead/detections:ro" -p 127.0.0.1:13300:3300 deckhead-console
```

## Extending

**A hunt**: add a YAML file under `detections/hunts/` (schema and checklist in
`detections/README.md`). No code change, no restart.

**A signal**: in `app/scoring.py` add a `SignalDef` row, a detector `fn(Session) -> Hit | None`
named after the signal id, its thresholds in the constants block, and the function in `DETECTORS`.
Add a positive and a near-miss test, and a row in `detections/scoring.md` with its source and how
it can be wrong. The UI picks it up from the API.

**A view**: add `static/js/views/<name>.js` exporting `render(root, route, ctx)`; register it in
`views` in `main.js`, in `VIEWS` in `state.js`, and add a tab link in `index.html`. Build DOM only
with `dom.js` helpers, check `ctx.alive()` after every `await`, keep state in the hash with
`navigate()`. If it needs data, add a method to `Service`, a route in `main.py`, and tests for the
endpoint and its validation.

**Front-end rules**: animate only `transform` and `opacity`; no
`backdrop-filter`, no animated `box-shadow` or `filter`; honour `prefers-reduced-motion`; nothing
polls or animates while the tab is hidden; rebuild DOM only when the data changed. Colours: cyan,
magenta and purple identify cowrie, decoy and suricata everywhere; green, yellow and red are
reserved for status; score bands always carry their label.
