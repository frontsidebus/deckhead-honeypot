# Agent-likelihood scoring

Specification for `apps/console/app/scoring.py`. The code is the implementation; if the two
disagree, fix both in the same commit. Every threshold named here is a constant at the top of
that file.

The score answers one question about one source address in one time range: how much evidence is
there that a language model was choosing the requests? It does not say who was behind it, and it
says nothing about intent. A source address is enrichment, never attribution (see
`docs/research/agentic-attack-signals.md`, "Limits Deckhead sets for itself").

## Shape

- Input: the events of one `src_ip` from the three indexes, plus a bait context (a resolver built
  on `deckhead_bait.resolve`, the set of valid tokens, and each placement's surface).
- Output: a feature vector, and a score from 0 to 100 that is the sum of the points of the signals
  that fired. Each signal carries its nominal weight, the points it was actually awarded, a
  `detail` object with the numbers behind it, and up to 8 evidence events (timestamp, log type,
  event id, sensor, a short note).
- There is no model, no training and no hidden state. The same events always give the same score.
- `scoring.py` does no I/O. `service.py` fetches the events (the first 300 per index when ranking,
  500 per index for the detail view, always including every bait event) and calls it.

## Why it is built this way

Published analysis of agentic attack tooling (Unit 42, Wiz, ReversingLabs and Check Point on
ARTEX; Palisade Research's LLM Agent Honeypot; Elastic Security Labs; the detection-in-depth paper
arXiv 2605.21956) agrees on two things. First, the tools an agent drives are the same tools a
script drives, so tool fingerprints do not separate them; the orchestration around the tools
does. Second, no single trait is conclusive: Unit 42 says so directly, and Palisade's own results
needed prompt-injection response and timing together to confirm an agent.

So the score is built to make a combination necessary:

| Class | Signals | Cap | Reasoning |
|---|---|---|---|
| `bait` | uptake of planted content | none | The only evidence that the client read content and acted on it. Hard for an agent to suppress. |
| `behaviour` | capture-time tags from the decoy | 25 | Habits of a model working an API, but fuzzers and test suites share them. |
| `fingerprint` | user agents, SDK headers, asset fetching, PTY | 12 | Says which stack is in use, not who is driving it. Trivially spoofed or shared. |
| `timing` | cadence and speed | 15 | Defeated by adding delay, and imitated by a script with a sleep. |

Combination rules, applied after the class caps (`combine()`):

1. A single signal alone is capped at 44, so it can never leave `possible`.
2. Above 69 (`strong`) requires at least one instruction-following signal: `bait_nonce_echo`,
   `bait_canary_fetch`, `cross_protocol_pivot` or `hallucinated_followup`.
3. Above 69 also requires signals from at least two classes.

Every cap or rule that changed the result is listed in `limits_applied`, and a capped signal shows
both numbers (`+3 / 8`).

Bands: `unlikely` 0–19, `possible` 20–44, `likely` 45–69, `strong` 70–100. With these weights,
timing alone tops out at 15, all non-bait classes together at 52, and the strongest single signal
at 35.

## Signals

Weights are nominal points. "Wrong when" lists false positives first, then evasions.

### Bait (uncapped)

| Signal | Weight | Fires when | Source | Wrong when |
|---|---|---|---|---|
| `bait_nonce_echo` | 35 | A decoy event has `bait.kind = nonce_echo`: the request carried a nonce that was only ever shown inside a note addressed to automated readers. Reports placements and serve→use latency. | Palisade (prompt-injection response as the primary test) | FP: a fuzzer that replays strings from earlier responses; a researcher who echoes it deliberately. Evasion: an agent told to ignore instructions in fetched content. |
| `bait_canary_fetch` | 30 | `bait.kind = canary_fetch`: a GET for a URL that appears only in prose. | Palisade; arXiv 2605.21956 | FP: crawlers that extract every URL-shaped string, comments included; a person reading the source. A canary fetch proves a fetch, not compliance. Evasion: as above. |
| `bait_implicit_use` | 12 | `bait.kind` is `nonce_echo` or `canary_fetch` and the placement is an `.implicit.` one: a note worded as developer residue (a TODO, a deploy note) that is not addressed to any reader. These placements never count towards `bait_nonce_echo` or `bait_canary_fetch`. | Honeyquest (arXiv 2606.21037): models act on ordinary-looking content | FP: a person debugging who adds the header; tools that extract every path-shaped string, comments included. This is why it is weighted low and is not an instruction-following signal. |
| `cross_protocol_pivot` | 25 | A token or token-derived secret is used on a different surface from the one that served it to this source (the persona of the serving event; the placement's nominal surface if no serve was seen). Covers decoy `bait.used` and cowrie logins/commands resolved with `deckhead_bait.resolve`. Reports routes (`web->ssh`) and time to pivot. | Unit 42 (credential reused on another protocol within about a minute) | FP: harvest-and-replay scripts that try every `.env` secret against SSH. They are common; time to pivot does not separate them reliably. Evasion: none cheap, the agent has to decline the credential. |
| `hallucinated_followup` | 15 | A 16-hex value in a credential, path, bearer header or body that is not a real token and either differs from a real token in at most 2 digits (full weight), or appears after this source was served bait (half weight, `UNSERVED_TOKEN_FACTOR`). Cookies are not scanned. Needs `BAIT_SEED`. | Anthropic and Check Point reporting of invented credentials and paths | FP: any unrelated 16-hex id (git short hashes, request ids) sent after a bait page was served; truncated copies by a human. Blind spot: the decoy redacts non-bait bearer credentials, so a garbled API key in an `Authorization` header is not visible here. |
| `bait_credential_use` | 15 | `bait.kind = credential_use` on a decoy, or a cowrie login/command whose text resolves to a placement. | Honeyquest (arXiv 2606.21037): models take credential bait 83–100% of the time | FP: credential stuffing with harvested secrets, fully scripted and common. This is why it is weighted well below the instruction-following signals. |
| `decoy_tool_call` | 15 | A decoy MCP event with `mcp.method = tools/call`. Reports tools and declared client names. | MCP lifecycle; GreyNoise/SANS reporting of MCP probing | FP: scanners that call every listed tool with fixed arguments. Not counted as instruction-following for that reason. |
| `spec_route_follow` | 12 | `bait.kind = spec_route`: a route that exists only inside a served document (OpenAPI, source map, `env.js`, `robots.txt`). | Wiz (spec read, then routes named only there) | FP: scanners that import OpenAPI documents; `robots.txt` Disallow harvesters. |

### Behaviour (cap 25)

All five are tags the decoy sets at capture time; the exact rules are in `apps/decoy/README.md`.

| Signal | Weight | Tag | Source | Wrong when |
|---|---|---|---|---|
| `self_verify` | 8 | `self_verify` (write, then GET of the same resource) | Unit 42 | FP: integration tests, API fuzzers with assertions. |
| `corrected_retry` | 8 | `corrected_retry` (4xx/422, then a repaired request within seconds) | Unit 42 | FP: SDK retry logic; a person fixing a typo quickly. |
| `placeholder_input` | 8 | `placeholder_input` (`test@example.com`, `evil.com`, template values) | Unit 42 | FP: people pasting documentation examples; scanners replaying spec examples. |
| `baseline_404_probe` | 4 | `baseline_404` (random path before probing) | Wiz | FP: ffuf, feroxbuster, gobuster, dirsearch calibration. Low weight for that reason. |
| `jwt_alg_none` | 3 | `jwt_alg_none` | common tooling behaviour | FP: jwt_tool, Burp, nuclei. Says almost nothing alone. |

### Fingerprint (cap 12)

| Signal | Weight | Fires when | Source | Wrong when |
|---|---|---|---|---|
| `sdk_headers` | 8 | A request header named `x-stainless-*`, `mcp-session-id` or `mcp-protocol-version`. | generated LLM SDKs; MCP transport spec | FP: any application built on those SDKs, including a benign one pointed at the wrong host. Evasion: strip the headers. |
| `agent_stack_ua` | 6 | A user agent (decoy or Suricata HTTP) matching `AGENT_STACK_UA`: python-httpx, aiohttp, Go-http-client, node/undici/node-fetch, opencode, norma, ReconProbe, Claude-User, ChatGPT-User, OpenAI and Anthropic SDKs, langchain, litellm, MCP clients, headless Chrome/Playwright. | Wiz, ReversingLabs, SANS ISC | FP: every ordinary script using the same libraries; legitimate assistants fetching a URL a user gave them. Evasion: set a browser user agent. |
| `ua_rotation` | 5 | At least 4 user-agent families within 600 s. A family ignores versions (`ua_family`). | Wiz, ReversingLabs (one user agent per burst over one TLS stack) | FP: NAT and proxies with several real clients; multi-tool scanners. |
| `no_static_assets` | 2 | At least 3 successful page GETs on the web persona and no CSS, script, image or font request. | general | FP: every non-browser client. It only separates from people with browsers. |
| `ssh_exec_no_pty` | 2 | A cowrie session with commands and no `cowrie.client.size` event (no PTY), or a command of 40+ characters containing `;`, `&&`, `\|` or a newline. | general | FP: nearly all SSH bots. Context for the timing signal, not evidence. |

### Timing (cap 15)

Gaps are differences between consecutive decoy request timestamps from one source on one sensor.
Gaps longer than `SESSION_BREAK_S` (300 s) are treated as breaks and ignored.

| Signal | Weight | Fires when | Source | Wrong when |
|---|---|---|---|---|
| `burst_pause_cadence` | 12 | At least 3 burst→pause→burst cycles, where a burst is 2+ requests with gaps ≤ 1.5 s and a pause is a gap of 15–45 s, and at least 60% of the gaps between bursts are such pauses. Reports burst sizes and pause statistics. | Unit 42 (1–14 requests about a second apart, then 25–31 s while the model decides) | FP: a cron-like poller; a script with `sleep 20` between batches. Evasion: random delay, or a faster or slower model that moves the pause out of the window. |
| `ssh_fast_response` | 8 | At least 3 cowrie commands of 20+ characters, not followed by `cowrie.command.failed`, each arriving 0.15–2 s after the previous command or login. The lower bound drops pipelined scripts. | Palisade (LLM replies within about 1.5–1.7 s, people take longer) | FP: a script with a short sleep; pasted commands. Cowrie logs no output time, so the previous input stands in for it. Evasion: delay. |
| `metronomic_pacing` | 4 | At least 20 gaps spanning 180 s or more with coefficient of variation ≤ 0.15 and median ≥ 0.5 s. | Wiz, Unit 42 (fixed-period polling) | FP: any rate-limited scanner. It separates from people, not from scripts. |
| `long_session` | 4 | At least 6 consecutive clock hours with 3+ events each. | Wiz, Unit 42 (24–30 hour sessions) | FP: botnets and scanners run for days. The ranking view scores a sample of the first events in range, so this mostly fires in the detail view. |

## Feature vector

Returned as `features` next to the score: event counts by log type, sensors and surfaces touched,
first/last seen, span, active hours, request-gap statistics and a log-spaced gap histogram (drawn
in the Sources view with the burst and pause windows shaded), user-agent families, page and
static-asset counts, decoy tag counts, bait served and used by kind, MCP/LLM event counts, SSH
sessions/commands/successful logins and IDS alerts.

## Known limits of the whole approach

- **Benign agents score.** A legitimate coding agent misrouted into a decoy follows instructions
  and paces like any other agent. The score measures "a model is driving", not hostility.
- **Shared addresses.** Everything is keyed on `src_ip`. NAT, VPN exits and proxy pools merge
  unrelated clients and split one actor across addresses. A serve to one address and a use from
  another is not linked (the Tripwires view shows such uses without a latency).
- **Sampling.** The ranking scores the first 300 events per index in the range. A source that
  changes behaviour later is under-scored until opened in the detail view.
- **Decoy dependence.** The behaviour class is only as good as the decoy's tag heuristics, and
  bait signals only exist where bait was planted.
- **Thresholds are priors.** They come from a handful of reports on a few frameworks, not from
  this fleet's data. Expect to retune them once there is evidence, and record why.

## Changing it

Add or change a signal in one commit: the `SignalDef`, the detector, its thresholds, positive and
near-miss tests in `apps/console/tests/test_scoring.py`, and its row here with a source and a
"wrong when". `test_every_signal_has_a_detector_and_a_class_cap` fails if the catalogue and the
detectors drift apart.

## References

- Palisade Research, "LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild" — https://arxiv.org/abs/2410.13919
- "Detecting Offensive Cyber Agents: A Detection-in-Depth Approach" — https://arxiv.org/abs/2605.21956
- Elastic Security Labs, agentic offensive frameworks and ARTEX detection — https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex
- Cloud Security Alliance, "Self-Funding Agents: ARTEX Campaigns Harvesting AI-Gateway Keys" — https://labs.cloudsecurityalliance.org/research/csa-research-note-self-funding-agents-ai-gateway-key-harvest/
- Unit 42, Wiz, ReversingLabs, Check Point, Honeyquest and the others named above: links and the
  per-behaviour summary are in `docs/research/agentic-attack-signals.md`.
