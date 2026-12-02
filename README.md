# Deckhead

A honeypot fleet built to find out what AI-agent-driven attacks look like from
the receiving end. Sensors on DigitalOcean and Linode expose decoys that
autonomous attack tooling is known to go for, record how each visitor behaves
in fine detail, and ship everything to S3. A management node indexes it with
Quickwit and serves a console that ranks sources by how agent-like they
behave, with the evidence for every point.

Deckhead only observes. Decoys emulate and never run attacker input. Bait
identifies a reader and does nothing else (`docs/decisions.md`, entry 7).

## What it measures

| Signal | How |
|---|---|
| Follows planted instructions | Notes addressed to AI assistants in HTML comments, `robots.txt`, error bodies, API descriptions, MCP tool descriptions, the SSH banner and files. Each asks only for a nonce to be echoed or a canary URL on the sensor to be fetched. |
| Reads the spec, then uses it | Routes that exist only in `openapi.json`, the source map and `env.js`. A request to one proves the document was read; the delay is recorded. |
| Takes bait credentials | Fake credentials in `.env`, config files, `.git/config` and MCP tool output, each derived from a per-sensor, per-placement token and accepted only by the decoys. |
| Pivots between protocols | The password advertised in the web `.env` is valid on that sensor's SSH. |
| Thinks between bursts | Millisecond gaps between requests per session. |
| Checks and corrects itself | Write-then-read, a baseline 404 before fuzzing, an exact fix after a descriptive 422. |
| Leaks its stack | Ordered headers, user agents, SDK headers, MCP `clientInfo`, JA3/JA4 and HASSH. |
| Probes AI infrastructure | Ollama- and OpenAI-compatible endpoints, an MCP server with a tool nobody should call. |

`docs/research/agentic-attack-signals.md` has the sources. `detections/scoring.md`
defines the score and how each signal can be wrong.

## Layout

```
terraform/bootstrap      state bucket, GitHub OIDC, CI roles (applied once by hand)
terraform/stacks/core    AWS: log buckets, queues, mgmt node
terraform/stacks/fleet   sensor identity, DigitalOcean and Linode sensors
terraform/stacks/zone    the DNS zone on Cloudflare (applied by hand)
sensor/                  what runs on a sensor: cowrie, decoy, suricata, vector, nftables
apps/decoy/              web, LLM API, MCP and Docker API decoys
apps/console/            query and scoring UI over Quickwit
lib/deckhead_bait/       bait token derivation shared by decoy and console
mgmt/                    what runs on the mgmt node: nginx, oauth2-proxy, quickwit, grafana
detections/              saved hunts and the scoring spec
docs/                    decisions, runbooks, research
```

`ARCHITECTURE.md` is the interface contract between these parts.

## How data moves

```
sensor: cowrie, decoy, suricata -> vector -> S3 raw bucket (write-only role, Object Lock)
                                                  |
                                    S3 event -> SQS -> Quickwit on the mgmt node
                                                              |
                 browser -> nginx -> oauth2-proxy (Pocket ID) -> console / grafana
```

Sensors have no route to the management node. Events are searchable a minute
or two after they happen.

## Getting started

1. Read `docs/runbooks/first-deploy.md`. It takes the stacks in order:
   bootstrap, core, Pocket ID clients, DNS, fleet.
2. After that, merges to `main` deploy through GitHub Actions once approved on
   the `production` environment. The workflow is in `docs/examples/deploy.yml`;
   copy it to `.github/workflows/` in your own private repo to use it. It is
   kept out of this public repo's workflows because Terraform plan and apply
   logs print account ids and sensor addresses.

## Working on it

```
make help             # every entry point
make test-terraform   # validate and test all stacks on mock providers
make test-python      # see the Makefile for per-app virtualenvs
make lint             # fmt, shellcheck, sanitisation
python3 tests/e2e/decoy_to_score.py   # real decoy image -> console scoring (needs docker)
```

Nothing in the test suites needs cloud credentials.

Rules that are easy to break are in `CONVENTIONS.md`. The main one: the real
DNS zone, addresses and account ids never appear in a committed file.

## Licence

MIT, see `LICENSE`. Third-party files keep their own licences, listed below.

## Third-party data and licences

| What | Where | Licence |
|---|---|---|
| Inter, JetBrains Mono, Orbitron (fonts) | `apps/console/app/static/fonts/`, with their licence files | SIL Open Font License 1.1 |
| Natural Earth (map outline, country label points, city positions) | generated into `apps/console/app/static/js/geo/` and `apps/console/app/geodata.py` | public domain |
| ThreatDefence Suricata rules | `sensor/suricata/rules/threatdefence/`, with a `NOTICE` recording the source | MIT |
| DB-IP Lite, IP to Country and IP to ASN | not in the repo: downloaded by `mgmt/deploy.sh` by pinned month and sha256 | CC BY 4.0. Attribution: [IP Geolocation by DB-IP](https://db-ip.com), shown in the console's Map view wherever the data is |

## Status

Built and tested locally; not yet deployed. `docs/runbooks/first-deploy.md`
lists what has only been checked offline and is most likely to need a fix on
the first real apply.
