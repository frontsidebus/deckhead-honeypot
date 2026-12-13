# Console

## In plain language

The console is the web application your analysts use. It is the only place
where the collected data is meant to be read. After signing in, an analyst
can:

- see at a glance what deserves attention from the last 24 hours;
- see every visitor ranked by how strongly its behaviour suggests an AI
  agent was in control, with the evidence for each point of the score;
- follow each piece of bait from the moment it was shown to a visitor to the
  moment it was used;
- search the raw records freely;
- produce a daily report of agent-like visitors that is written to be safe
  to share with other teams;
- see on a map where the traffic came from.

Why it exists: raw honeypot logs are large and mostly background noise from
scanners. The console's job is to separate the few visitors worth a human's
time from the rest, and to show its reasoning so that an analyst can
disagree with it.

Two things a manager should know:

- **Everything in it was written by attackers.** The console shows passwords
  that were tried and commands that were typed. Access is decided by
  membership of one group in your sign-in service; keep that group small.
- **A score is evidence about behaviour, not an accusation.** It says how
  much the requests looked machine-reasoned. It does not say who was behind
  them, and an IP address is not an identity.
  [detections.md](detections.md) explains how the score can be wrong.

Optional, and off by default: the console can ask an AI model you nominate to
explain its findings in plain words. Turning that on sends event data to that
model's operator.

## Views

| View | What it is for |
|---|---|
| Overview | "Signals" first: the findings of the last 24 hours that deserve a look, ranked, each with its facts and links to the evidence. Then event and source counts per log type, bait served and used, top-scored sources, health per sensor and log type, sensor integrity and alarm states, and what each sensor sent itself. |
| Search | A free query over one index: histogram, hits table, expandable rows, click-to-filter, facets, CSV or NDJSON export of the page. |
| Sources | Source addresses ranked by agent-likelihood. Per source: the score broken down by signal with evidence, a request-gap histogram, a cross-protocol timeline, fingerprints, bait uptake. |
| Tripwires | Bait from serve to use: per placement how often and to how many sources it was served, each use with the delay from serve to use. |
| Hunts | Saved queries from `detections/hunts`. |
| Report | One UTC day's agent-likely sources, written to be shared: as a page, as Markdown and as JSON. It names no sensor, no bait and nothing typed at a decoy. |
| Map | Sources per country and per network, drawn towards the sensors they reached. Context, not a signal. |

## How it works

A Python (Starlette) application, `apps/console/app/`, with a front end of
plain JavaScript modules and no build step. It runs in a container on the
management node, listening on `127.0.0.1:3300`, behind nginx and
oauth2-proxy.

- **It has no login of its own.** nginx and oauth2-proxy decide who gets in.
  The application reads the forwarded user name only to display it. Anyone
  who could reach port 3300 directly would have full read access, which is
  why it listens on loopback only.
- **It is read-only towards Quickwit.** Its one Quickwit client can make
  three kinds of request (readiness, describe an index, search), against a
  fixed list of the three Deckhead indexes.
- **Scoring** (`scoring.py`) is a pure function of one source's events: no
  model, no training, no hidden state. The same events always give the same
  score. The specification is `detections/scoring.md`.
- **Bait resolution** uses `lib/deckhead_bait` with the fleet's bait seed and
  the list of sensor ids, to recognise a token found in any event and say
  which sensor and which placement it came from. The console never displays
  or serves bait.
- **Geolocation** is done at query time from two local database files
  (DB-IP Lite, country and network). Events carry no country field, and no
  address is ever sent to an outside service. The data is licensed CC BY 4.0
  and the map shows the required attribution.
- **A sensor's own traffic** is recognised from Suricata's flow records and
  left out of the source rankings.
- **The map places sensors from their ids.** The prefix (`do`, `li`, `aws`)
  names the provider and the middle part the region; a static table in
  `geodata.py` gives each region a position. A sensor in a region that is
  not in the table (the table has 29 AWS regions) is listed without a
  position.

### Treating event data as hostile

Every string in every event was chosen by an attacker, and the console is
where a person looks at it. So:

- The front end never parses a string as markup. Nodes are built with
  `textContent`; a test bans `innerHTML`, `eval` and similar anywhere in the
  shipped JavaScript.
- A strict Content-Security-Policy allows no inline script or style and no
  outside origin.
- Links are either in-app routes or `https:` URLs.
- CSV export prefixes cells that begin with `=`, `+`, `-` or `@`, so that a
  spreadsheet does not run them.
- The daily report is built from an allowlist of fields, so that an
  attacker's string cannot act as Markdown in it.

### The optional analysis

When the three Parameter Store values `/deckhead/analyst/url`,
`/deckhead/analyst/model` and `/deckhead/analyst/api-key` are set, the
console can send to that one HTTPS endpoint (any OpenAI-compatible API): the
Overview's findings, one event an analyst picked, or a question an analyst
typed, and show the model's reading or a suggested query. It asks only while
someone has the Overview open, and never more than once every five minutes.
A suggested query is validated, read-only and shown before it runs.

Before turning it on, decide whether sending this data to that service is
acceptable, and give the key a spending limit there.
`apps/console/README.md`, "Signals" and "Asking the model", say exactly what
is sent and what is withheld.

## Inputs, outputs and interfaces

| Direction | What |
|---|---|
| In | Quickwit on `127.0.0.1:7280` |
| In | Environment: `SENSOR_IDS`, `BAIT_SEED`, `HUNTS_DIR`, `GEO_COUNTRY_DB`, `GEO_ASN_DB`, `HEALTH_FILE`, `ANALYST_*` (set by the compose file and `mgmt/deploy.sh`) |
| In | `detections/hunts/*.yaml`, mounted read-only and read on every request |
| In | `/var/lib/deckhead/health/health.json`, written by the host every two minutes: alarm states and sensor fingerprints |
| Out | A JSON API under `/api/v1/` and static files, same-origin only |
| Out (optional) | HTTPS requests to the analysis endpoint |

The API is documented endpoint by endpoint in
[`apps/console/README.md`](../../apps/console/README.md), "API".

Hard limits (all in `app/config.py`): 500 hits per page, queries up to 2000
characters, time ranges up to 31 days, 10-second Quickwit timeout, 8
concurrent Quickwit requests. The expensive views are cached for 30 seconds.

## Configuration

| Setting | Where | Effect |
|---|---|---|
| `sensor_ids` | core stack (in CI, derived from `DECKHEAD_SENSORS`) | Which sensors the console expects. Without them, bait found in SSH sessions cannot be resolved and missing sensors cannot be reported. |
| `console_group` | core stack | Who may sign in. |
| `console_label` | core stack | The host name. |
| `/deckhead/analyst/*` | Parameter Store | The optional analysis. |
| Geolocation database month | `mgmt/deploy.sh`, set with `scripts/geo-db-pin.sh` | The map's data. |

The console checks its own bait settings against the data: the pill in the
header reads `BAIT · N SENSORS` when the seed and sensor list are confirmed,
and `CHECK` or `UNVERIFIED` otherwise, with the reason in its tooltip.

## How it fails and how you notice

| Symptom | Cause | What to do |
|---|---|---|
| 500 on every page | The sign-in gate has no client. | [mgmt-node.md](mgmt-node.md). |
| The header shows `BAIT OFF` | `SENSOR_IDS` or the bait seed did not reach the console. | Bring the core stack's `sensor_ids` in step with the fleet, apply, `make mgmt-sync`. |
| The header shows `· CHECK` | A configured sensor sends nothing, or a sensor sends events but is not configured. | The tooltip names the ids. Fix `sensor_ids`. |
| A sensor shows `no_data` or `stale` | It is not shipping. | [sensors.md](sensors.md). |
| A new sensor's own address appears under Sources for a while | The console has not yet learned the address (it needs traffic from 25 different sources). | Wait; it corrects itself at the next refresh. |
| The map is empty and says the database is not installed | The geolocation download failed or its pinned month expired. | `scripts/geo-db-pin.sh`, commit, deploy. |
| "Sensor integrity and alarms" says the data is stale | `deckhead-health` on the host has not written for 10 minutes. | On the node: `sudo journalctl -u deckhead-health`. |
| Searches time out | The range is too wide for the node's size, or Quickwit is short of memory. | Narrow the range; see `mgmt/README.md`, "Troubleshooting". |
| "analysis failed" in the Signals panel | The endpoint was unreachable or answered badly; the line beneath gives the reason. | Check the three parameters; the endpoint must be reachable from the node on 443. |

## Code and tests

| What | Where |
|---|---|
| Application | `apps/console/app/` |
| Front end | `apps/console/app/static/` |
| Image | `apps/console/Dockerfile` |
| Python tests (offline, against a fake Quickwit) | `apps/console/tests/` |
| JavaScript tests | `node --test apps/console/tests/js/*.test.mjs` (pytest also runs them) |
| End to end with the real decoy image | `make e2e` |
| Full reference | [`apps/console/README.md`](../../apps/console/README.md) |

```
python3 -m venv .venv-console
.venv-console/bin/pip install -r apps/console/requirements-dev.txt
.venv-console/bin/python -m pytest apps/console/tests -q -p no:cacheprovider
```
