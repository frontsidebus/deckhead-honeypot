# Detections

## In plain language

"Detections" is where Deckhead's judgement is written down. It contains two
things, both read by the console:

- **Hunts**: saved searches, each a question worth asking of the data again
  and again ("who echoed a planted code?", "which clients announced
  themselves as an AI framework?"). Each hunt records where the idea came
  from and how it can give a wrong answer.
- **The scoring specification**: the rules by which every visitor is given a
  number from 0 to 100 for how strongly its behaviour suggests that an AI
  model was choosing its actions.

Why it exists: so that the reasoning is in a file anyone can read, review
and change, and not buried in code or in someone's head.

What a manager must understand about the score:

- It measures **behaviour**, not identity or intent. A high score means "the
  requests looked as if a language model was deciding them". It does not say
  who operated it or what they wanted.
- **No single observation is enough.** The rules are built so that a high
  score needs several independent kinds of evidence, one of which must be
  that the visitor followed a planted instruction.
- **The rules are informed guesses.** They are taken from published research
  on AI-driven attack tools. They have not yet been validated against
  traffic this project's fleet captured, and nothing here should be
  presented as a proven detection.
- A source IP address is supporting detail, never proof of who someone is.

## The score

Specification: `detections/scoring.md`. Implementation:
`apps/console/app/scoring.py`. If the two disagree, both are fixed in the
same change.

The score is the sum of the points of the *signals* that fired for one
source address in one time range. Every signal carries its evidence: the
events that triggered it.

Signals belong to four classes, and three of the classes are capped:

| Class | What it is | Cap | Why it is capped |
|---|---|---|---|
| `bait` | The visitor used something that was planted: echoed a nonce, fetched a canary URL, used a fake credential, requested a route that exists only in one document. | none | It is the only evidence that the client read content and acted on it. |
| `behaviour` | Habits recorded by the decoy: checking its own work, correcting a request after a descriptive error, probing with a deliberately wrong path first. | 25 | Fuzzers and test suites share these habits. |
| `fingerprint` | Which software stack connected: user agents, SDK headers. | 12 | It says which tool, not who or what is driving it, and is trivial to fake. |
| `timing` | Rhythm and speed of requests. | 15 | Easily imitated by adding a delay. |

Then three combination rules:

1. One signal alone can never score more than 44.
2. A score above 69 needs at least one *instruction-following* signal:
   `bait_nonce_echo`, `bait_canary_fetch`, `cross_protocol_pivot` or
   `hallucinated_followup`.
3. A score above 69 also needs signals from at least two classes.

Bands:

| Band | Score |
|---|---|
| `unlikely` | 0 to 19 |
| `possible` | 20 to 44 |
| `likely` | 45 to 69 |
| `strong` | 70 to 100 |

Whenever a cap or rule reduced a score, the console says which one
(`limits_applied`). For every signal, `scoring.md` lists how it produces
false positives and how an attacker can evade it.

## Hunts

One YAML file per hunt in `detections/hunts/`. The console reads them from
disk on every request, so a new bundle is picked up without a restart.

```yaml
id: nonce-echo                     # must equal the file name
title: Nonce echoes
description: >-
  ...
index: deckhead-decoy              # deckhead-cowrie | deckhead-decoy | deckhead-suricata
query: >-                          # Quickwit query language
  bait.kind:nonce_echo
window: 7d                         # default time range, at most 31d
columns:
  - timestamp
  - src_ip
signal: bait_nonce_echo            # optional: the scoring signal it corresponds to
references:                        # https URLs: where the idea came from
  - https://arxiv.org/abs/2410.13919
false_positives:                   # how it can be wrong
  - A scanner that replays whole response bodies.
```

Optional keys: `group_by` (one or two fields, adds a grouped summary) and
`annotate: bait` (resolves each hit against the bait manifest).

A file with an unknown key, an index outside the three, a signal that does
not exist or a reference that is not `https` is invalid. An invalid hunt is
reported in the console's Hunts view and skipped; it never stops the others
from loading.

21 hunts ship, covering bait use (`nonce-echo`, `canary-fetch`,
`honey-credential-use`, `spec-only-route`), AI infrastructure probes
(`llm-api-probes-by-model`, `mcp-tool-calls`, `docker-api-probes`), client
fingerprints (`ja4-shared-across-sources`, `hassh-by-ssh-client`,
`agent-stack-user-agents`, `sdk-headers`) and behaviour
(`self-verify-and-retry`, `baseline-404-probe`, `placeholder-input`,
`cowrie-rapid-commands`).

### Adding a hunt

1. Copy a file in `detections/hunts/`; give it a new `id` and the same file
   name.
2. Use only fields from the event contract (`ARCHITECTURE.md` section 5).
3. Write down where the idea came from and at least one way it produces a
   false positive. A test requires both.
4. Use no real host name, customer data or internal address.
5. Run `python3 -m pytest apps/console/tests -q -p no:cacheprovider`.
6. Deploy. A hunt is part of the mgmt bundle, so it reaches the console at
   the next `make mgmt-sync` and replaces no sensor.

## Inputs, outputs and interfaces

| Direction | What |
|---|---|
| In | The three Quickwit indexes |
| Read by | The console: `HUNTS_DIR=/opt/deckhead/detections/hunts`, mounted read-only |
| API | `GET /api/v1/hunts`, `POST /api/v1/hunts/run`, `GET /api/v1/signals` |

Things a hunt cannot do: Quickwit has no joins, so a question that needs two
kinds of event for one visitor is answered in the console's Sources view, not
by a hunt. `detections/README.md` lists these cases.

## Configuration

None. Hunts and thresholds change by editing the repository. Every scoring
threshold is a named constant at the top of `apps/console/app/scoring.py`.

## How it fails and how you notice

| Failure | How you notice | What to do |
|---|---|---|
| A hunt file is invalid | The Hunts view lists it under errors; CI fails first, because a test validates every shipped hunt. | Fix the file. |
| A hunt's field no longer exists in events | The same test checks hunt fields against the event contract. | Update the hunt with the contract. |
| The score and its specification drift apart | Review; `apps/console/tests/test_scoring.py` pins the behaviour. | Change both together. |
| A hunt grouped by source shows a sensor as the busiest "source" | Suricata records the sensor's own traffic, and a fixed query cannot leave it out. | Expected. The Sources view excludes sensors' own addresses. |

## Sharing detections

The current decision (`docs/decisions.md`, entry 8) is to observe and not to
publish detections upstream until one is backed by traffic this fleet
captured, with its false-positive rate measured. Sensors do use a public rule
collection for Suricata ([cowrie-suricata.md](cowrie-suricata.md)).

## Code and tests

| What | Where |
|---|---|
| Hunts | `detections/hunts/` |
| Scoring specification | `detections/scoring.md` |
| Scoring implementation | `apps/console/app/scoring.py` |
| Hunt schema and loader | `apps/console/app/hunts.py` |
| Tests | `apps/console/tests/test_hunts.py`, `test_scoring.py` |
| Research the signals come from | `docs/research/agentic-attack-signals.md` |
| Reference | `detections/README.md` |
