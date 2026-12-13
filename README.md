# Deckhead

Deckhead is a honeypot fleet for finding out what AI-agent-driven attacks
look like from the receiving end.

Small cloud servers ("sensors") on DigitalOcean, Linode or AWS expose decoy
services that autonomous attack tooling is known to go for. They record how
each visitor behaves in fine detail and ship the records to S3. A management
node on AWS indexes them with Quickwit and serves a console, behind sign-in,
that ranks sources by how agent-like they behave and shows the evidence for
every point.

Deckhead only observes. Decoys emulate and never run attacker input. Bait
identifies a reader and does nothing else (`docs/decisions.md`, entry 7).

```mermaid
flowchart LR
    A[Attackers] --> S["Sensors: cowrie, decoy, suricata, vector"]
    S -->|write-only, no way back| R[("S3 raw bucket (Object Lock)")]
    R -->|S3 event to SQS| Q[Quickwit on the mgmt node]
    Q --> C[Console and Grafana]
    U[Analysts] -->|nginx, oauth2-proxy, your OIDC provider| C
```

Sensors have no network route to the management node. Events are searchable
a minute or two after they happen.

## Who it is for

- **Security researchers and detection engineers** who want first-hand data
  on agentic attack tooling.
- **Security teams** who can run a small, isolated deployment: one AWS
  account, a domain, and a sensor provider account.

It is not a defensive product and protects nothing. Read
[docs/overview.md](docs/overview.md) before deciding to run it: operating
honeypots has legal, abuse and data-handling consequences.

## Start here

| You are | Read |
|---|---|
| A manager deciding whether to run it | [docs/overview.md](docs/overview.md): purpose, cost, risks, decisions |
| Deploying it | [docs/getting-started.md](docs/getting-started.md): the "Deploy now" guide, from nothing to a working console |
| Operating it | [docs/runbooks/operations.md](docs/runbooks/operations.md), [docs/runbooks/investigate-a-source.md](docs/runbooks/investigate-a-source.md), [docs/faq.md](docs/faq.md) |
| Reviewing its security | [docs/security.md](docs/security.md), [SECURITY.md](SECURITY.md) |
| Changing it | [CONTRIBUTING.md](CONTRIBUTING.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CONVENTIONS.md](CONVENTIONS.md) |
| Using a coding agent to do any of this | [docs/agent-skills.md](docs/agent-skills.md) |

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

## Documentation

| Document | Contents |
|---|---|
| [docs/overview.md](docs/overview.md) | For management: purpose, how it works, cost, risk, decisions |
| [docs/getting-started.md](docs/getting-started.md) | Zero to a working stack, every step, with teardown |
| [docs/glossary.md](docs/glossary.md) | Terms |
| [docs/faq.md](docs/faq.md) | Common questions and troubleshooting |
| [docs/runbooks/](docs/runbooks/) | `first-deploy.md` (terse checklist), `operations.md`, `investigate-a-source.md`, `dns-migration.md` |
| [docs/components/README.md](docs/components/README.md) | One page per component |
| [docs/providers/README.md](docs/providers/README.md) | DigitalOcean, Linode and AWS sensors: setup, tokens, limits, feature matrix |
| [docs/configuration.md](docs/configuration.md) | Every setting: GitHub secrets and variables, Terraform inputs, defaults |
| [docs/security.md](docs/security.md) | Threat model, controls, hardening checklist |
| [docs/agent-skills.md](docs/agent-skills.md) | Agent skills and `AGENTS.md` |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The interface contract between the parts |
| [docs/decisions.md](docs/decisions.md) | Why it is built this way |

## Layout

```
terraform/bootstrap      state bucket, GitHub OIDC, CI roles (applied once by hand)
terraform/stacks/core    AWS: log buckets, queues, mgmt node
terraform/stacks/fleet   sensor identity; DigitalOcean, Linode and AWS sensors
terraform/stacks/zone    optional: a DNS zone on Cloudflare (applied by hand)
terraform/modules/       the building blocks the stacks use
sensor/                  what runs on a sensor: cowrie, decoy, suricata, vector, nftables
apps/decoy/              web, LLM API, MCP and Docker API decoys
apps/console/            query and scoring UI over Quickwit
lib/deckhead_bait/       bait token derivation shared by decoy and console
mgmt/                    what runs on the mgmt node: nginx, oauth2-proxy, quickwit, grafana
detections/              saved hunts and the scoring spec
scripts/                 bootstrap, deploy helpers, preflight, audit, sanitisation
docs/                    guides, runbooks, decisions, research
```

## Working on it

```
make help             # every entry point
make check            # everything CI checks; a tool that is not installed is reported and skipped
make test-terraform   # validate and test all stacks on mock providers
make test-python      # see CONTRIBUTING.md for the per-app virtualenvs
make lint             # fmt, shellcheck, sanitisation
make e2e              # real decoy image -> console scoring (needs docker)
```

Nothing in the test suites needs cloud credentials.
[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the checklist for adding a
sensor provider, and the rule that is easiest to break: no real domain,
address, account id, name or secret ever appears in a committed file.
`make sanitized` checks it.

## Status

Deckhead is run by its maintainers and is under active development. It has
not had an independent security audit.

| Part | State |
|---|---|
| Bootstrap, core stack, mgmt node, console, deploy workflow | Deployed for real, in `us-east-1` |
| DigitalOcean sensors | Deployed for real |
| Linode sensors | Tested on mock providers only; not yet applied to a real account |
| AWS sensors | Tested on mock providers only; not yet applied to a real account |
| An AWS region other than `us-east-1` for the management side | Wired through but never run |
| Identity providers other than Pocket ID | Untested |

`docs/runbooks/first-deploy.md` lists what is most likely to need a fix on a
first real apply.

## Security

To report a vulnerability in Deckhead, use GitHub's private vulnerability
reporting as described in [SECURITY.md](SECURITY.md). Do not open a public
issue.

## Licence

MIT. See [LICENSE](LICENSE).

Third-party rules, data and fonts:

| What | Where | Licence |
|---|---|---|
| Inter, JetBrains Mono, Orbitron (fonts) | `apps/console/app/static/fonts/`, with their licence files | SIL Open Font License 1.1 |
| ThreatDefence agentic attack detections (Suricata rules), vendored unmodified | `sensor/suricata/rules/threatdefence/`, with its `NOTICE` file | MIT |
| Natural Earth (map outline, country label points, city positions) | generated into `apps/console/app/static/js/geo/` and `apps/console/app/geodata.py` | public domain |
| DB-IP Lite, IP to Country and IP to ASN | not in the repo: downloaded by `mgmt/deploy.sh` by pinned month and sha256 | CC BY 4.0. Attribution: [IP Geolocation by DB-IP](https://db-ip.com), shown in the console's Map view wherever the data is |
