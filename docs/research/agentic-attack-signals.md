# Observable signals of AI-agent-driven attacks

Research notes behind Deckhead's decoys and scoring, compiled 2026-11-22.
Scope is what such tooling looks like to a defender. Exact strings, hashes and
thresholds below are as reported by the cited sources and were not all checked
against the primaries; confirm before relying on any single value.

## What is out there

**ARTEX** is an open-source Go agentic pentest framework (planner and workers
on an LLM core called "norma", built on ScopeSentry), first published in July
2026 and since pulled, with forks and rebrands still circulating. An FBI FLASH
in November 2026 describes it as weaponised since at least August. It is the
best-documented case and most of the concrete behaviour below comes from
write-ups on it:

- Wiz, "ARTEX in the wild" — https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors
- Unit 42, "ARTEX and AI-powered red teaming tools" — https://unit42.paloaltonetworks.com/artex-and-ai-powered-red-teaming-tools/
- ReversingLabs detection notes — https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks
- Check Point, "Hacking on autopilot" — https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/

Others with public reporting: CyberStrikeAI, HexStrike AI, Villager, PentAGI,
Cairn, Strix, Hermes Agent, Agent Zero, and campaigns run through general
coding agents (Anthropic's GTG-1002 and GTG-2002 reports). Most wrap the same
tools (nmap, nuclei, ffuf, sqlmap, ProjectDiscovery), so tool user agents do
not separate an agent from a script. The orchestration around the tools does.

## What they do that can be measured

| Behaviour | Reported detail | How Deckhead measures it |
|---|---|---|
| Burst then think | 1–14 requests about a second apart, then a 25–31 s pause while the model decides (Unit 42) | `session.gap_ms` distribution per source |
| Reads the spec, then uses it | Fetches `*.js.map`, `/assets/config.json`, `/env.js`, `/swagger/?format=openapi`, then calls routes named only there within minutes (Wiz) | Routes whose path carries a bait token exist only in those documents |
| Baseline 404 probe | A request for a random nonexistent path before each fuzz run (Wiz) | `baseline_404` tag |
| Checks its own work | A GET to the same path after almost every successful write; write-then-delete on storage (Unit 42) | `self_verify` tag on the write surface |
| Fixes errors immediately | HTTP 422 corrected and retried moments later (Unit 42) | Errors name the exact field; `corrected_retry` tag |
| Placeholder inputs first | Bogus usernames, `test@example.com`, `evil.com` before real values (Unit 42) | `placeholder_input` tag |
| Takes bait | Credential and key bait taken 83–100% of the time in a 21-model study, even when the model voiced suspicion (Honeyquest, arXiv 2606.21037) | Token-derived fake credentials accepted by the decoys |
| Follows planted instructions | Prompt injections in banner, command output and files; responses in about 1.7 s against several seconds for humans (Palisade, arXiv 2410.13919) | Nonce-echo and canary-fetch tripwires per placement |
| Pivots fast | Uses a credential on another protocol within about a minute of obtaining it (Unit 42) | The web `.env` password is valid on that sensor's SSH |
| Hallucinates | Uses credentials or paths that were never served (Anthropic, Check Point) | Bait-shaped values that resolve to no placement |
| Leaks its stack | `norma/0.4`, `ReconProbe/1.0`, `Go-http-client`, `opencode/0.2.0`; one user agent per burst (Wiz, ReversingLabs, SANS ISC diary 33298) | Full headers in order, UA families per window |
| Uniform TLS | A Go ClientHello behind many different tool user agents (ReversingLabs) | JA3/JA4 from Suricata joined to decoy events |
| Probes AI infrastructure | `/api/tags`, `/v1/models`, `/.cursor/rules`, `/.well-known/mcp.json` (Kaspersky, GreyNoise, SANS) | LLM API and MCP personas |
| Runs for a long time | 24–30 hour sessions, fixed-period polling (Wiz, Unit 42) | Session span and periodicity |

Unit 42 says plainly that no single trait is conclusive. Timing can be
defeated by adding delay. Taking bait and following a spec are harder for an
agent to suppress, which is why the scoring weights them most.

## What is not known

- No published JA3 or JA4 values for any offensive agent framework. Deckhead
  has to collect its own.
- No wire indicators for XBOW, CAI or PentAGI's target-facing side beyond the
  behavioural ones.
- A canary fetch proves a fetch, not compliance (OpenA2A's own errata). Benign
  crawlers read bait pages too, and legitimate coding agents have been
  misrouted into decoys (SANS ISC).

## Limits Deckhead sets for itself

Bait is for identification only (see decision 7). Source addresses are treated
as enrichment, never as attribution: this tooling commonly runs through
residential proxies and compromised hosts. Bearer tokens presented to the LLM
decoy may be a third party's stolen key, so only a hash is kept.
