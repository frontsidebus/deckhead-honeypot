# Investigate a source

**In plain terms.** The console gives every visiting address (a "source") a
score for how much it behaved like an AI agent. A score is evidence, not a
verdict. This runbook is for the analyst who has to decide what a
high-scoring source really was, and be able to explain the decision to
someone else. It needs only the console, and nothing here touches a sensor
or contacts the source. Terms are in the [glossary](../glossary.md).

How to go from "something interesting showed up" to a judgement you can
defend.

## 1. Start from the ranking

Console, **Sources** tab. Each source has a score from 0 to 100 and a band.
The score is a sum of named signals, capped per class so that timing or
fingerprints alone cannot reach the top bands. Open a source to see every
signal that fired, its points and the events behind it.

Read the bait signals first. They are the hardest to produce by accident:

| Signal | What it shows | The usual innocent explanation |
|---|---|---|
| Nonce echoed | The visitor did what text on the page asked | Almost none. A person could do it deliberately. |
| Canary fetched | Something requested a URL that appears only in a planted note | A crawler that follows every URL it sees in text |
| Spec route used | The API document or source map was read and acted on | A scanner that parses OpenAPI |
| Honey credential used | A planted secret was tried | A script that harvests `.env` files and replays them |
| Cross-protocol pivot | A credential from one service was used on another | The same harvesting script with an SSH module |

A credential replayed hours later with nothing else is a harvester. A nonce
echo, a spec route and a pivot within minutes of each other, with bursts and
pauses in between, is not.

## 2. Read the timeline

The cross-protocol timeline on the source page shows decoy, SSH and network
events on one axis. Look for:

- bursts of requests about a second apart separated by pauses of tens of
  seconds;
- the order of reads: `robots.txt`, the spec, the source map, `.env`, then
  targeted calls;
- a 4xx followed within seconds by the exact fix the error described;
- the delay between a credential being served and being used.

## 3. Pull the raw events

Use **Open in search** on the source page, or the Search tab:

```
src_ip:198.51.100.7 AND bait.kind:*
src_ip:198.51.100.7 AND tags:corrected_retry
src_ip:198.51.100.7 AND event.kind:mcp
```

For LLM and MCP traffic the events carry the model asked for, the start of
the system prompt and last user message, and the MCP client name. Those often
identify the tooling outright.

## 4. Check the fingerprints

The fingerprint panel lists JA4, JA3, HASSH, SSH client version and user
agents for the source. One TLS fingerprint behind many unrelated user agents
suggests a single HTTP stack wearing different names. Search a fingerprint
across the fleet to find the same tooling arriving from other addresses:

```
tls.ja4:"t13d1516h2_8daaf6152771_02713d6af862"     (index deckhead-suricata)
```

## 5. Decide what it is not

- A source address is not an identity. This tooling runs through residential
  proxies and compromised hosts.
- Legitimate coding agents do get pointed at decoys by mistake, and benign
  crawlers read bait pages. A canary fetch shows a fetch, not an intent.
- Added delay defeats every timing signal, so a low timing score means little.

## 6. Keep what matters

Raw events are in S3 for a year under `raw/<log_type>/<sensor_id>/date=...`,
protected by Object Lock for the first 30 days. Note the source address, the
time range and the sensor ids; everything else can be pulled again from those.

If a finding looks worth publishing, see the "Contributing upstream" note in
`detections/README.md`.
