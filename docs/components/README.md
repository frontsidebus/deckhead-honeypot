# Components

## In plain language

Deckhead is made of a small number of parts with one job each. This page is
the index; each part has its own page that says what it is, why it exists,
how it works, how it is configured, how it fails and where its code and tests
are. Every page opens with a plain-language paragraph, so you can read just
the openings to understand the whole system.

The system in four sentences:

1. **Sensors** are small rented servers that pretend to be carelessly exposed
   company systems, and record everything that visitors do to them.
2. The records travel one way, into **storage** that sensors can add to but
   can never read, change or delete.
3. A **management node** indexes the records and serves a **console** where
   your analysts, after signing in, see which visitors behaved like an AI
   agent and why.
4. **Terraform** and **GitHub Actions** build and rebuild all of it, so that
   no part is set up by hand and a sensor is thrown away every week.

```
                 attackers
                     |
        +------------v-------------+
        |  SENSOR (one per entry)  |   docs: sensors, decoy, cowrie-suricata
        |  decoy  cowrie  suricata |
        |        vector            |
        +------------+-------------+
                     | write-only, signed with a certificate   docs: identity-and-tripwires
        +------------v-------------+
        |  S3 raw bucket -> queues |   docs: log-pipeline
        +------------+-------------+
                     |
        +------------v-------------+
        |  MGMT NODE               |   docs: mgmt-node
        |  Quickwit  nginx  sign-in|
        |  CONSOLE   Grafana       |   docs: console, detections
        +--------------------------+

   built by Terraform (docs: terraform-stacks), deployed by GitHub Actions (docs: ci-cd)
```

## The pages

| Component | What it is, in one line | Runs on | Page |
|---|---|---|---|
| Sensors | The attacker-facing hosts: what is on one, how it boots, how it is locked down and replaced. | DigitalOcean, Linode, AWS | [sensors.md](sensors.md) |
| Decoy | The custom honeypot service that imitates a web app, an LLM API, an MCP server and a Docker API. | each sensor | [decoy.md](decoy.md) |
| Cowrie and Suricata | The SSH and Telnet honeypot, and the passive network recorder. | each sensor | [cowrie-suricata.md](cowrie-suricata.md) |
| Log pipeline | How an event gets from a sensor's disk to a searchable index: Vector, S3, SQS, Quickwit. | sensor, AWS, mgmt node | [log-pipeline.md](log-pipeline.md) |
| Management node | The one server that indexes the logs and serves the web apps behind sign-in. | AWS | [mgmt-node.md](mgmt-node.md) |
| Console | The web application analysts use: search, scoring, bait tracking, reports, map. | mgmt node | [console.md](console.md) |
| Detections | Saved searches ("hunts") and the specification of the agent-likelihood score. | read by the console | [detections.md](detections.md) |
| Identity and tripwires | How a sensor proves who it is, what bait is, and the alarms that watch for a stolen sensor identity. | AWS, each sensor | [identity-and-tripwires.md](identity-and-tripwires.md) |
| Terraform stacks | The infrastructure definitions: what each stack creates and the order they are applied in. | operator machine, CI | [terraform-stacks.md](terraform-stacks.md) |
| CI/CD | The GitHub Actions workflows that test every change, deploy approved ones and audit the fleet daily. | GitHub | [ci-cd.md](ci-cd.md) |

## Related reading

| If you want | Read |
|---|---|
| The purpose, cost and risk in one page | [../overview.md](../overview.md) |
| To deploy it | [../getting-started.md](../getting-started.md) |
| Every setting | [../configuration.md](../configuration.md) |
| The security model and the hardening checklist | [../security.md](../security.md) |
| Per-provider setup and the feature matrix | [../providers/README.md](../providers/README.md) |
| The exact contract between the parts (paths, field names, ports) | [`ARCHITECTURE.md`](../../ARCHITECTURE.md) |
| Why it was designed this way | `docs/decisions.md` |
| Day-to-day procedures | [../runbooks/operations.md](../runbooks/operations.md) |
| What a term means | [../glossary.md](../glossary.md) |

## Which code belongs to which component

| Path | Component |
|---|---|
| `sensor/` | sensors, cowrie-suricata, log-pipeline (Vector) |
| `apps/decoy/` | decoy |
| `lib/deckhead_bait/` | identity-and-tripwires (bait) |
| `terraform/modules/sensor-*` | sensors, identity-and-tripwires |
| `terraform/modules/logging` | log-pipeline |
| `terraform/modules/mgmt`, `mgmt/` | mgmt-node, log-pipeline (Quickwit) |
| `apps/console/` | console |
| `detections/` | detections |
| `terraform/bootstrap`, `terraform/stacks/` | terraform-stacks |
| `.github/`, `scripts/`, `Makefile` | ci-cd |

Two of these directory sets are shipped as *bundles*, zip files that hosts
download and verify:

- the **sensor bundle** is `sensor/`, `apps/decoy/` and `lib/`. Any change to
  a file in it, including a README, replaces every running sensor at the next
  deploy.
- the **mgmt bundle** is `mgmt/`, `apps/console/`, `lib/` and `detections/`.
  A change to it is picked up by the management node at the next sync; the
  node is not replaced.
