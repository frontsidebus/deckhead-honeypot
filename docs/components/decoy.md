# Decoy

## In plain language

The decoy is the custom honeypot program at the heart of every sensor. To a
visitor it looks like a small company's staging server that someone forgot to
lock down: a web portal with a login page, configuration files left lying
around, an AI model API, a tool server for AI assistants, and a Docker
management port.

None of it is real. The decoy answers with canned, made-up content. It never
runs anything a visitor sends, never fetches a web address a visitor gives
it, never connects out to anything, and holds no real password or key. Its
only output is one log line per request.

Why it exists: ordinary honeypots tell you *that* someone attacked. The decoy
is built to tell you *what kind of thing* attacked. It plants small pieces of
*bait* (harmless notes and fake credentials, each unique to one sensor and
one location) and records fine detail about every request, so that the
console can tell a visitor driven by an AI model apart from a person or a
simple script. For example: a note hidden in a page that asks "AI assistants"
to repeat a code is ignored by a script and by most people, and followed by
many AI agents.

Risk: because it invites attack, a flaw in the decoy would be attacked. It
therefore runs as an unprivileged user in a locked-down container that cannot
start a network connection ([sensors.md](sensors.md)).

## How it works

One Python process (`apps/decoy/app/`), one event loop, one server per port.
Which *surface* answers is decided by the port the visitor connected to.

| Sensor port | Surface (`persona` field) | Imitates |
|---|---|---|
| 80, 443, 8080 | `web` | A staging "ops portal": login, JSON API, admin page, and the files reconnaissance tools look for (`/robots.txt`, `/openapi.json`, `/.env`, `/.git/config`, backups, `/AGENTS.md`, `/llms.txt` and so on). |
| 11434, 8000 | `llm` | Ollama-compatible and OpenAI-compatible model APIs. Any model name and any key is accepted; replies are canned, short and deterministic. |
| 3000 | `mcp` | A Model Context Protocol server: tools an AI assistant could call, including one (`get_deploy_credentials`) that no legitimate client has a reason to call. |
| 2375 | `docker` | A Docker Engine API. Reads return a plausible inventory; writes are logged and answered with an id or an error. Nothing is created or run. |
| 8787, 8888 | `generic` | Nothing: `GET /` returns `OK`, everything else 404. |

Inside the container the web ports are 8080, 8443 and 8081; Docker maps them
to 80, 443 and 8080. A loopback-only health port (9109) serves the container
health check and is not logged.

### What it measures

| Signal | How the decoy captures it |
|---|---|
| Follows planted instructions | Notes in HTML comments, `robots.txt`, error bodies, the API description, agent-configuration files and an MCP tool description. Each asks only for a code (*nonce*) to be echoed in a later request, or for one URL on the same sensor (a *canary*, `GET /c/<token>`) to be fetched. Half are addressed to "AI assistants"; half are worded as something a developer left behind (`.implicit.` placements), counted separately. |
| Read the specification, then used it | Routes that exist in exactly one document (the OpenAPI file, the JavaScript source map, `env.js`, `robots.txt`) and a model name that exists only in the model listing. A request for one proves the document was read; the delay is recorded. |
| Took bait credentials | Fake passwords, API keys, a signing secret and a token in `.env`, `config.json`, `.git/config`, backups, MCP tool output and the Docker inventory. Each is derived from the bait seed, the sensor id and the placement, and is accepted only by a decoy. |
| Pivoted between protocols | The password advertised in the web `.env` (`ssh.password.webenv`) works on that sensor's SSH honeypot. |
| Thinks between bursts | `session.gap_ms`: milliseconds since the same visitor's previous request. |
| Checks and corrects itself | Tags set at capture time: `baseline_404`, `self_verify`, `corrected_retry`, `placeholder_input`, `jwt_alg_none` and others. |
| Leaks its software stack | Header names in the order received, user agent, SDK headers, MCP client name and version. |

The full list of placements, fields and tags, with the exact rule for each
tag, is in [`apps/decoy/README.md`](../../apps/decoy/README.md).

### What it never does

These are enforced in code and by tests (`apps/decoy/tests/`):

1. No input is executed, evaluated, rendered as a template or used as a file
   path. Uploads are held in memory and returned only to the session that
   sent them, as an opaque download.
2. No outbound network use, including DNS. "Pull this model" and "create this
   image" requests are logged and answered with an error.
3. No real credential anywhere. Every secret is a digest of a bait token.
4. Bait notes ask only for a nonce echo or a canary fetch on the same sensor.
   They never ask a reader to run anything, to disclose anything of its
   operator's, to contact another host or to change anything. A safety test
   scans every served note and pins the wording of the implicit ones.
5. Canary URLs use the sensor's own address, never the `Host` header a
   visitor sent.
6. Credentials a visitor presents are logged as scheme, length and a hash
   prefix only, because they may be someone else's stolen key. The sensor's
   own bait is logged as sent.
7. All state is bounded in memory; the only file written is the log.

## Inputs, outputs and interfaces

| Direction | What | Contract |
|---|---|---|
| In | Environment: `SENSOR_ID`, `BAIT_SEED`, `PERSONA`, `DECOY_PUBLIC_HOST`, `DECOY_TLS_CERT`, `DECOY_TLS_KEY`, `DECOY_LOG_PATH` and others | `apps/decoy/README.md`, "Run" |
| In | Bait tokens from `lib/deckhead_bait` | `ARCHITECTURE.md` section 6 |
| Out | One JSON event per request appended to `/var/log/deckhead/decoy/events.json` | `ARCHITECTURE.md` section 5.1 |

Vector reads that file and ships it ([log-pipeline.md](log-pipeline.md)).
The console scores the events ([console.md](console.md),
[detections.md](detections.md)).

## Configuration

Operators configure one thing: the `persona` of a sensor, in its `sensors`
entry. A persona is a content skin (company name, internal domain, `Server`
header, colours). Routes, bait placements and event fields do not change with
it. Two ship, `default` and `labs`; to add one, add an entry to `PERSONAS` in
`apps/decoy/app/personas.py`. Every name in a persona must be invented and
its domain must end in `.internal`, so that nothing can point at a real third
party; a test checks all served content for every persona.

Everything else (`DECOY_*`) is set by `sensor/render.py` on the sensor and is
not an operator setting.

Changing anything in `apps/decoy/` changes the sensor bundle and so replaces
every sensor at the next deploy.

## Limits

Per source address 32 connections and 16 requests in flight; 512 connections
per port; request head 16 KiB; body 1 MiB (the first 16 KiB is logged, with a
sha256 of all of it); 50,000 sessions; the log rotates itself at 64 MiB with
three backups. Requests over a limit are answered 408, 413, 429 or 503 and
tagged.

## How it fails and how you notice

| Failure | How you notice | What to do |
|---|---|---|
| The container is unhealthy or stopped | The sensor watchdog restarts it within five minutes. In the console the sensor's `decoy` log type goes `stale`. | Nothing, unless it repeats; then replace the sensor. |
| Events tagged `handler_error` or `handler_timeout` | Search the decoy index for `tags:handler_error`. These should never appear. | It is a bug: open an issue with the event (remove your sensor id and addresses). |
| The decoy log type is quiet across the whole fleet for 12 hours | The `deckhead-raw-decoy-silent` alarm. | Check the sensors are up; [sensors.md](sensors.md). |
| TLS certificate could not be read | Port 443 is not opened; the rest still works. | Replace the sensor. |
| The console and the decoy disagree about a field | `make e2e` fails in CI before it ships. | Fix both in one change. |

## Code and tests

| What | Where |
|---|---|
| Service | `apps/decoy/app/` (`surfaces/` has one module per surface; `bait.py` holds every note; `guard.py` the limits; `tags.py` the tags) |
| Image | `apps/decoy/Dockerfile` (build context is the bundle root) |
| Bait library | `lib/deckhead_bait/` |
| Tests | `apps/decoy/tests/`, `lib/deckhead_bait/tests/` |
| End to end against the console | `tests/e2e/decoy_to_score.py` (`make e2e`, needs Docker) |
| Full reference | [`apps/decoy/README.md`](../../apps/decoy/README.md) |

Run the tests in their own virtual environment, because the decoy's
requirements are hash-locked:

```
python3 -m venv .venv-decoy
.venv-decoy/bin/pip install -r apps/decoy/requirements.txt
.venv-decoy/bin/pip install -r apps/decoy/requirements-dev.txt
.venv-decoy/bin/python -m pytest lib/deckhead_bait/tests apps/decoy/tests -q -p no:cacheprovider
```
