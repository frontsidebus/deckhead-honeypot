# Decisions

Numbered, newest last. Each entry: context, decision, why, and what would
change it.

## 1. Terraform for infrastructure, plain deploy scripts on the hosts

**Date:** 2026-11-22 · **Status:** accepted

**Context.** The maintainers' other self-hosted services are deployed with
per-component `deploy.sh` scripts, envsubst templates and digest-pinned
Compose stacks, and without Terraform. Deckhead needs many short-lived hosts
on several providers.

**Decision.** Terraform creates cloud resources. What runs on a host keeps
that shape: an idempotent `deploy.sh` or `bootstrap.sh`, `*.tmpl` files
rendered with an explicit variable list, pinned images and binaries, secrets
generated or fetched on the host.

**Why.** Sensors are disposable and multi-provider, which is what Terraform is
for. Keeping the host layer in a shape the maintainers already use means one
set of habits and the same offline `--destdir` tests.

**What would change it.** A fleet large enough to want image baking (Packer)
instead of cloud-init.

## 2. S3 is the only path from sensors to the management side

**Date:** 2026-11-22 · **Status:** accepted

**Context.** Sensors are hosts we expect to be attacked and assume can be
compromised.

**Decision.** Sensors write gzipped NDJSON to S3 with a `PutObject`-only role.
Quickwit ingests from S3 through SQS notifications. There is no VPN or any
other network path between a sensor and the mgmt node.

**Why.** A compromised sensor gains nothing it can read and nowhere to pivot.
S3 with versioning and Object Lock is the system of record, so the index can
be rebuilt from raw at any time. The cost is latency: events are searchable a
minute or two after they happen, not instantly.

**What would change it.** A need for sub-minute alerting on a specific signal.
That would be a narrow, one-way push, not a general channel.

## 3. IAM Roles Anywhere for sensor credentials

**Date:** 2026-11-22 · **Status:** accepted

**Context.** Sensors run outside AWS and must write to S3.

**Decision.** A private CA in Terraform issues one client certificate per
sensor (CN = sensor id). Sensors exchange it for one-hour STS credentials. One
role serves the fleet; `${aws:PrincipalTag/x509Subject/CN}` in the resource
ARN confines each sensor to its own prefix.

**Why.** No long-lived AWS secret on an exposed host, a distinct identity per
sensor, and rotation for free on every rebuild.

**Trade-off accepted.** The CA key and the leaf keys are in Terraform state,
and each leaf key is in that sensor's user_data. State is in an encrypted,
access-controlled bucket. What a stolen leaf key buys is the ability to write
objects under one sensor's prefix until the cert is replaced.

**What would change it.** If the state bucket's access widened, move the CA to
AWS Private CA or an offline key.

## 4. Management node on EC2, reusing the existing Pocket ID

**Date:** 2026-11-22 · **Status:** accepted

**Context.** The telemetry apps must be reachable from the web behind OIDC
sign-in. The operator already runs an OIDC provider (Pocket ID) elsewhere,
outside Deckhead.

**Decision.** One EC2 instance in a dedicated AWS account runs nginx, oauth2-proxy,
Quickwit, the console, Grafana and Prometheus. It trusts the existing issuer.
One OIDC client and one group per app. Access for administration is SSM only.

**Why.** An instance profile gives Quickwit S3 and SQS access with no keys. A
second identity provider would mean a second set of passkeys. Serving the
apps from their own node, and not through the reverse proxy that publishes
the operator's other services, keeps honeypot tooling out of the path of
those services.

**What would change it.** Wanting Deckhead to keep working when that provider
is down. Then it needs its own issuer.

## 5. DNS records are created by hand

**Date:** 2026-11-22 · **Status:** superseded by 10 once the zone has moved

**Context.** The zone is hosted at the registrar and managed by hand. There is
no DNS-as-code for it.

**Decision.** Terraform outputs the A records to create. They point at an
Elastic IP that survives instance replacement, so this is done once.

**What would change it.** Delegating a subdomain to Route 53, at which point
the records and DNS-01 certificates can both move into Terraform.

## 6. A custom decoy instead of an LLM-backed honeypot

**Date:** 2026-11-22 · **Status:** accepted

**Context.** Beelzebub and Galah generate responses with an LLM. That needs a
model API key on an exposed host and outbound access to the model provider,
and makes responses non-deterministic.

**Decision.** `apps/decoy` is a deterministic emulation with no outbound
network use. Cowrie covers SSH and Telnet.

**Why.** The aim is to measure the attacker, so the decoy's own behaviour has
to be fixed and known: which bait was served where, what an error message
said, how long a response took. It also keeps sensor egress closed.

**What would change it.** Evidence that agents disengage because the decoy is
too shallow. Then add depth where they stall, behind a proxy on the mgmt side.

## 7. Bait identifies, and does nothing else

**Date:** 2026-11-22 · **Status:** accepted

**Context.** Prompt-injection tripwires are the strongest published signal
that a visitor is an LLM agent. The legal position on injecting instructions
into an attacker's agent is unsettled, and source addresses often belong to
proxies or to victims.

**Decision.** Bait may only ask a reader to echo a nonce or fetch a canary URL
on the fleet itself. Fake credentials work only on decoys. Tests scan every
bait string for anything beyond that.

**Why.** It gives the signal without acting on anyone else's machine.

**What would change it.** Nothing short of legal advice.

## 8. Signals first; upstream contribution parked

**Date:** 2026-11-22 · **Status:** accepted

**Context.** The original goal included contributing to
ThreatDefence/agentic-attack-detections. That repo accepts signatures sourced
from framework code at a named commit or from a published report, not from
unpublished honeypot observations.

**Decision.** Deckhead's product is observation: capture, hunts and a
transparent agent-likelihood score. Vendored upstream Suricata rules run on
the sensors so their behaviour against real traffic is visible. No export or
contribution tooling for now.

**What would change it.** A finding worth publishing with evidence. Then a
write-up comes first, and indicators or rules cite it.

## 9. Plan and apply in CI, with apply gated by an environment

**Date:** 2026-11-22 · **Status:** accepted

**Context.** Applies create billable hosts on three providers.

**Decision.** Pull requests run a plan with a read-only role. Merges to `main`
run a plan, wait for approval on the `production` environment, then plan and
apply again in the approved job. Saved plan files are not passed between jobs.

**Why.** A saved plan contains the bait seed and sensor private keys, and
workflow artifacts are readable by anyone with repo access. The cost is that
the applied plan can differ from the reviewed one if something changed in
between; the window is the approval delay.

**What would change it.** Encrypting the plan artifact to a key only the apply
role can use.

## 10. The zone moves to Cloudflare and into Terraform

**Date:** 2026-11-22 · **Status:** accepted

**Context.** Entry 5 left DNS as a manual step because the zone was managed
by hand at the registrar. The owner is the zone's only user, so a short
resolution wobble during a nameserver change costs little.

**Decision.** The zone is hosted on Cloudflare's free plan. A separate
`terraform/stacks/zone` stack owns the zone and every record that is not
Deckhead's. It is applied by hand, and the CI roles cannot reach its state.
The core stack manages only the console and grafana records, and only when
`cloudflare_zone_id` is set. Every record is DNS-only; the records module
does not allow proxying.

**Why.** Records become reviewable changes. Keeping the zone out of CI means
a routine deploy cannot alter the names other services depend on, the
identity provider's in particular.

**Not done: DNS-01 certificates.** Cloudflare tokens are scoped to a zone,
not to a record. DNS-01 on the mgmt node would put a token that can rewrite
the whole zone on an internet-facing host. Certificates stay on http-01.

**Trade-off accepted.** Cloudflare has no OIDC federation with GitHub, so CI
holds two more stored tokens: a read-only one for plans and a DNS-edit one in
the `production` environment.

**What would change it.** Wanting no stored DNS token at all. Route 53 would
then be the choice, since the CI roles already reach AWS by OIDC.
