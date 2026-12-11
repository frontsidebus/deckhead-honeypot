# Deckhead overview

For a manager deciding whether to run Deckhead, and for anyone who wants the
whole picture on one page before the detail. No command appears here; the
steps are in [getting-started.md](getting-started.md). Unfamiliar terms are
in the [glossary](glossary.md).

## What it is

Deckhead is a *honeypot* fleet. A honeypot is a server that looks like a
vulnerable system but exists only to be attacked, so that the attacks can be
recorded and studied. Deckhead runs several of them ("sensors") on inexpensive
cloud servers and collects what they record in one place.

It was built to answer one question: **what do attacks carried out by AI
agents look like to the system being attacked, and how can they be told apart
from attacks by people and by ordinary scripts?**

Deckhead only observes. It never strikes back, never runs anything an
attacker sends it, and never plants anything on an attacker's machine.

## What you learn from it

- **Which visitors behave like AI agents.** Each source address gets a score
  from 0 to 100 built from named signals, with the evidence for each. Examples
  of signals: the visitor did what a note hidden in a page asked an "AI
  assistant" to do; it read an API description and then used routes that
  appear only there; it used a fake password found on one service to log in to
  another; its requests come in bursts with thinking pauses between them.
- **What tooling they use.** Network fingerprints, client names and the AI
  models they ask for.
- **What they are after.** Which fake credentials, files and AI-related
  services attract them.
- **A daily report** of agent-like sources, written so that it can be shared
  with other teams without revealing your sensors.

What it does not give you: the identity of an attacker (addresses usually
belong to proxies or to other victims), protection for your real systems, or
certainty. The score is evidence to weigh, and
[runbooks/investigate-a-source.md](runbooks/investigate-a-source.md) explains
how each signal can be wrong.

## How it works

```mermaid
flowchart LR
    A[Attackers on the internet] -->|connect to decoys| S

    subgraph S["Sensors (DigitalOcean, Linode or AWS)"]
        D[Decoy services and recorders]
    end

    S -->|recordings, write-only| R[(Storage in your AWS account)]
    R -->|new-file notices| M

    subgraph M["Management node in your AWS account"]
        Q[Search index] --> C[Console and dashboards]
    end

    U[Your analysts] -->|sign in through your identity provider| C
    G[GitHub Actions] -.->|reviewed deployments| S
    G -.-> M
```

1. **Sensors** face the internet. Each runs fake services (a web application,
   SSH, AI model interfaces and others) and a network recorder. Everything a
   visitor does is written to a log.
2. Each sensor **sends its logs to storage** (Amazon S3) in your AWS account.
   The sensor's permission is write-only: it cannot read, list or delete what
   is stored, not even its own earlier logs.
3. A **management node**, one server in your AWS account, is told when new
   logs arrive, indexes them for searching, and serves the **console**.
4. **Analysts sign in** to the console through your organisation's sign-in
   service. Only members of a group you choose are admitted.
5. **Changes are deployed through GitHub Actions**: every change is planned
   automatically, and a named reviewer approves it before it is applied.

There is no network connection between a sensor and the management node. The
storage bucket is the only hand-off, and the flow is one-way.

Sensors are disposable. By default every sensor is destroyed and replaced by
a fresh one each week, so nothing an attacker leaves behind lasts.

[../ARCHITECTURE.md](../ARCHITECTURE.md) is the engineering description, and
[components/README.md](components/README.md) describes each part.

## Who is responsible for what

| Role | Responsibilities |
|---|---|
| Owner (manager) | Approves running honeypots at all; obtains legal and security sign-off; owns the budget; decides who may see the data and how long it is kept; names the people below |
| Cloud administrator | Provides the AWS account and sensor provider accounts, used for nothing else; runs the one-time account setup |
| DevOps engineer | Deploys and updates the system; adds and removes sensors; keeps dependencies current |
| Deployment approver | Reads each deployment plan and approves or rejects it, including the automatic weekly one |
| Security engineer or analyst | Uses the console; responds to alarms; investigates interesting sources |
| Identity administrator | Maintains the sign-in service and the membership of the two access groups |

One person can hold several roles. The approver should not be the only
person who also writes the changes.

## What it costs

Rough estimates only, from list prices as the authors remember them. Confirm
with each provider's current pricing.

| Cost driver | What moves it | Rough monthly cost (USD) |
|---|---|---|
| Management node | A fixed cost: one `t3.medium` server, its disks and public address, all month | 40 to 70 including the items below at small scale |
| Storage and indexing | Grows with attack traffic and with the retention period (365 days by default) | Cents at first; watch it over time |
| Each sensor | The provider and size: about 2 GB of memory by default. With no size set, a DigitalOcean sensor takes the cheapest 2 GB size the region has, up to a ceiling of 30 USD a month | 10 to 20 on DigitalOcean; 10 to 15 on Linode; 20 to 25 on AWS |
| Reserved addresses | Optional fixed address per sensor | A few dollars each where charged |
| People | Half a day to set up; afterwards a weekly approval, alarm response and occasional updates | Time, not money |

There is no licence fee. Deckhead is MIT-licensed, and the components it
installs are open source. Guard-rails on cost: sensor CPU on AWS is capped so
that a busy sensor slows down instead of costing more; an alarm fires when
stored logs exceed 50 GB; a daily audit fails when a sensor server is being
paid for but not used.

## Risks, and how the design limits them

Running honeypots carries real risk. The design reduces it; it does not
remove your responsibility.

### A sensor is used to attack someone else

This is the main operational risk of any honeypot: an attacker who gets
control of your server uses it to send spam or attack third parties, and the
abuse report arrives at your door.

How it is limited:

- The decoys **emulate**. They pretend to run commands and never execute what
  a visitor sends.
- Outbound connections from a sensor are **denied by default**, both at the
  cloud provider's firewall and on the server itself. Only encrypted web
  traffic (to deliver logs), name lookups and time synchronisation are
  allowed. Mail and outbound SSH, Telnet, Windows file sharing and remote
  desktop are always blocked.
- Attacker-facing software runs in locked-down containers with no
  administrative rights.
- Sensors are **rebuilt weekly** and whenever anything looks wrong.

What remains: outbound encrypted web traffic on port 443 is allowed, because
the sensor needs it to deliver logs. A sensor that was fully taken over could
make web requests until its next rebuild. A fingerprint check reports within
minutes when a sensor's software or configuration changes.

### An attacker reaches your data or your other systems

How it is limited:

- A sensor holds one credential, and it can only **add** log files under its
  own name and fetch its own software. It cannot read or delete anything.
- Two alarms watch from outside the sensors for that credential being used
  for anything else, or from any address that is not a sensor.
- There is no network path from a sensor to the management node.
- Deckhead is meant to run in **accounts that hold nothing else**, so there
  is nothing next to it to reach.
- The console is reachable only after sign-in, and the management node has no
  remote login open to the internet.

What remains: an AWS sensor runs in the same AWS account as the management
side, separated by its own network and by having no role attached. Sensors on
DigitalOcean or Linode are separated by being at a different company
altogether.

### Legal and policy

Deckhead is software, not legal advice. Before deploying:

- **Provider terms.** Check that each cloud provider's acceptable-use policy
  permits honeypots and security research.
- **Your organisation.** Tell your security and legal teams. A honeypot that
  your own security team does not know about will be treated as an incident.
- **Entrapment and "hacking back".** Deckhead's bait only identifies a
  reader: it asks an automated visitor to repeat a harmless code or fetch an
  address on your own sensor, and plants fake credentials that work only on
  your own decoys. It never instructs a visitor's software to do anything on
  the visitor's own machine or to a third party. The law on planting
  instructions for an attacker's AI agent is unsettled, which is why the
  project draws the line there. Do not move that line without legal advice.

### Data handling

- **What is recorded.** The address of everyone who connects, the requests
  and commands they send, and network metadata. IP addresses are personal
  data in many jurisdictions.
- **Passwords are recorded as typed.** Passwords and user names tried against
  the SSH and Telnet honeypot are stored and shown in the console exactly as
  they were typed. Some will be real passwords of third parties, for example
  from leaked lists. Credentials sent to the web decoys (for example bearer
  tokens) are treated differently: they are stored only as a type, a length
  and a fingerprint, unless they are the sensor's own bait.
- **Who can see it.** Members of the console group, and administrators of the
  AWS account.
- **How long it is kept.** Raw logs expire after 365 days by default and
  cannot be deleted by anyone but an account administrator for their first 30
  days; the searchable index keeps 180 days. Both are settings.
- **Where it is.** In the AWS region you choose, encrypted at rest.
- **Captured content is hostile.** Logs contain attacker-written commands and
  links. Read them in the console; do not run them or open captured links on
  a machine that matters.
- **Sharing.** The daily report is written to be shared and names no sensor.
  Raw data should not leave the team without review.

### Project maturity

Deckhead is a young project maintained by a small group. It has automated
tests and conservative defaults, but it has **not been independently
audited**. The management side and DigitalOcean sensors have been run for
real in one AWS region; Linode and AWS sensors have so far only passed tests
against simulated providers. Budget time for fixes when you are the first to
use a path.

[security.md](security.md) has the full threat model and the checklist an
operator should work through, and [../SECURITY.md](../SECURITY.md) says how to
report a weakness.

## Decisions you must make

| Decision | Default | Why it matters |
|---|---|---|
| Run honeypots at all | - | Legal, policy and reputational exposure sits with you |
| Which AWS account and region | A dedicated account, `us-east-1` | Isolation from everything else you run; where the data is stored |
| Which sensor providers and how many sensors | None until you add one | Cost, and how much of the internet's background attack traffic you see. Different providers and regions attract different visitors |
| Domain name for the console | `deckhead.<your zone>` | Must be a name you control |
| Sign-in service and who is in the access groups | Your existing OIDC provider | This is the only gate in front of the data |
| Who approves deployments | At least one named reviewer, who is not the only author of changes | The approval is the control on every change, including the weekly rebuild. A deploy must be approved at least every 30 days, or sensor certificates can expire and sensors stop delivering logs |
| Deploy from GitHub Actions or only from a workstation | GitHub Actions, if your GitHub plan gives a private repository the approval step (next row) | Actions gives review, a log of every change and no long-lived AWS keys. From a workstation, someone must apply the fleet by hand every week |
| Which repository deployments run from, and on which GitHub plan | A private repository | Deployment logs contain the sensors' addresses, the management node's address, storage names and the AWS account id. In a public repository anyone can read them, which lets attackers recognise and avoid your honeypots. The approval step (required reviewers) is offered for a private repository only on GitHub Enterprise, by GitHub's documentation; on the Free, Pro and Team plans it exists for public repositories only. Without Enterprise, deploy from a workstation instead of GitHub Actions. [getting-started.md](getting-started.md), stage 1, sets out the choices |
| Retention | 365 days raw, 180 days searchable, 30 days undeletable | Data-protection obligations against research value |
| Who receives alarms | Nobody until an address is set | An alarm nobody receives protects nothing |
| Administrative access to sensors | None | Leave it off. Sensors are replaced, not repaired |

## Next step

Give [getting-started.md](getting-started.md) to the engineers. Its opening
checklist lets you follow their progress stage by stage.
