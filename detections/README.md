# Detections

Two things live here: saved hunts, and the specification of the agent-likelihood score. Both are
read by the console (`apps/console`); nothing here runs on a sensor.

```
hunts/*.yaml   saved Quickwit queries, one per file, validated on load
scoring.md     the scoring spec: every signal, its weight, its source and how it can be wrong
```

The mgmt node bind-mounts this directory read-only into the console container at
`/opt/deckhead/detections` (`HUNTS_DIR=/opt/deckhead/detections/hunts`). Hunts are read from disk
on every request, so a new bundle is picked up without a restart.

## Hunts

A hunt is a named query over one index with enough context to judge its results.

```yaml
id: nonce-echo                     # must equal the file name; [a-z0-9][a-z0-9_-]{1,63}
title: Nonce echoes                # at most 120 characters
description: >-                    # what it finds and why it matters
  ...
index: deckhead-decoy              # deckhead-cowrie | deckhead-decoy | deckhead-suricata
query: >-                          # Quickwit query language, at most 2000 characters
  bait.kind:nonce_echo
window: 7d                         # default time range: <n>m | <n>h | <n>d, at most 31d
columns:                           # result columns, 1 to 12 field names
  - timestamp
  - src_ip
signal: bait_nonce_echo            # optional: the scoring signal this hunt corresponds to
references:                        # https URLs: where the idea came from
  - https://arxiv.org/abs/2410.13919
false_positives:                   # how it can be wrong
  - A scanner that replays whole response bodies.
```

Two optional keys extend the schema:

- `group_by: [field, field]` (one or two fast fields) adds a terms aggregation to the result: the
  top 25 values of the first field, each with the top 10 values of the second.
- `annotate: bait` together with the pseudo-column `_bait` makes the console resolve each hit
  against the bait manifest and fill `_bait` with `placement@sensor`. Bait tokens derive from a
  secret seed, so "logins that used a fleet-advertised credential" cannot be a static query.

Unknown keys, an index outside the three above, a signal that does not exist, or a non-https
reference make the file invalid. An invalid file is reported in the Hunts view and skipped; it
never stops the others loading. `apps/console/tests/test_hunts.py` validates every shipped hunt,
checks its fields against the event contract and requires at least one reference and one false
positive.

Things a query cannot do, and where to look instead:

- Quickwit has no joins. "A JA4 seen with many user agents" needs the TLS event and the HTTP
  event: use `ja4-shared-across-sources`, then open a source; its Fingerprints panel shows both.
- Cowrie has no per-command gap field. `cowrie-rapid-commands` lists sessions; the
  `ssh_fast_response` signal in the Sources view computes the gaps.
- `terms` aggregations need fast fields. The list the console depends on is in
  `apps/console/README.md` ("Quickwit mappings").
- A hunt is a fixed query, so it cannot leave out what a sensor sent itself. Suricata logs the
  sensor's own DNS, log shipping and NTP with the sensor's address as `src_ip`: in a Suricata hunt
  grouped by `src_ip` or a fingerprint (`ja4-shared-across-sources`), the busiest row can be the
  sensor. The Sources view, the map and the source counts exclude those addresses; the Overview's
  fleet table lists them with their outbound ports (`apps/console/README.md`, "A sensor's own
  traffic").

### Adding a hunt

1. Copy a file in `hunts/`, give it a new `id` and the same file name.
2. Use only fields from the event contract (`ARCHITECTURE.md` section 5). Check the field's
   tokenizer in `mgmt/quickwit/indexes/`: raw fields match whole values, tokenized ones
   (`user_agent.original`, `input`, `alert.signature`, `url.original`) match terms and phrases.
3. Write down where the idea came from and how it produces false positives. If you cannot name a
   false positive, you have not looked at enough results yet.
4. No real hostnames, customer data or internal addresses. Use `example.test` and the
   documentation ranges.
5. `python3 -m pytest apps/console/tests -q -p no:cacheprovider`.

## Scoring

See [scoring.md](scoring.md). In short: an additive score from 0 to 100 per source address, where
every point belongs to a named signal with its evidence. Timing, fingerprint and behaviour signals
are capped as classes because scripts and crawlers produce them too; the top band needs
instruction-following evidence (a nonce echo, a canary fetch, a cross-protocol pivot or a
hallucinated token) plus corroboration from another class.

## Contributing upstream — parked

There is a public rule collection at https://github.com/ThreatDefence/agentic-attack-detections.
It accepts signatures sourced from framework code at a named commit or from a published report,
and asks that submissions contain no customer data, real hostnames or internal addresses.

The decision for now is to observe, not to publish. The hunts and thresholds here are priors taken
from other people's reports; none of them has yet been confirmed against traffic this fleet
captured. Contributing will be revisited only when there is something interesting backed by hard
evidence: a signature or behaviour seen here, reproducible from retained raw events, with its
false-positive rate measured on this fleet's own background traffic. Until then nothing in this
directory should be presented as a validated detection.
