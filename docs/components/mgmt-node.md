# Management node

## In plain language

The management node (written "mgmt node" in the code) is the one server
where collected data becomes readable. It is a single virtual server in your
AWS account that does three things:

1. runs the search engine that indexes what sensors recorded;
2. serves two web applications to your analysts: the **console**, where
   attacker behaviour is searched and scored, and **Grafana**, which shows
   the health of the system itself;
3. makes sure that nobody reaches either without first signing in through
   your own sign-in service and being a member of the right group.

It is kept deliberately closed. It accepts web traffic only, has no remote
login service at all, and is administered through an AWS facility (Systems
Manager) that leaves an audit trail. Sensors cannot reach it: there is no
network route from a sensor to this server.

What it costs: one mid-sized virtual server running all the time (the
default is `t3.medium`), its disks and one fixed public address. As a rough
estimate this has been on the order of 35 to 45 USD a month in a United
States region; **check current AWS pricing**. It is usually the largest fixed
cost of a small deployment.

What it depends on that Deckhead does not provide: a sign-in service that
speaks OpenID Connect (OIDC). Deckhead is written for **Pocket ID**, a small
open-source one, and expects you to already run it somewhere. Two DNS names
in a domain you control are also needed, one for each web application.

Decisions for a manager: who is in the two access groups, and whether the
sign-in page may be reachable from the whole internet (the default) or only
from your office addresses.

## What runs on it

One EC2 instance, Ubuntu 24.04 x86-64, in a VPC of its own with one public
subnet.

```
Internet --443--> nginx
  console host   console    127.0.0.1:3300   behind oauth2-proxy@console (127.0.0.1:4180)
  Grafana host   Grafana    127.0.0.1:3000   behind oauth2-proxy@grafana (127.0.0.1:4181)
  any other name refused

loopback only, never proxied:
  Quickwit     127.0.0.1:7280 (gRPC 7281)
  Prometheus   127.0.0.1:9090
  node-exporter 127.0.0.1:9100
```

| Piece | Role |
|---|---|
| nginx | The only public listener (80 and 443). Terminates TLS and asks oauth2-proxy whether each request is signed in (`auth_request`). |
| oauth2-proxy, one instance per app | Handles sign-in against Pocket ID and checks group membership. |
| certbot | Gets and renews one Let's Encrypt certificate per host name, by the http-01 method. |
| Quickwit | Search engine. [log-pipeline.md](log-pipeline.md). |
| Console | [console.md](console.md). |
| Grafana, Prometheus, node-exporter | Dashboards and alert rules about the node and the pipeline. |
| `deckhead-sync` | Fetches and deploys the current software bundle. Below. |
| `deckhead-health.timer` | Every two minutes, reads the state of the Deckhead alarms and each sensor's fingerprint report and writes them to a file the console shows. |
| `deckhead-imds-guard` | A firewall rule that lets only root and Quickwit reach the instance metadata address, so that the web applications hold no AWS credentials. |

All containers use host networking bound to `127.0.0.1`.

## How it is deployed

The node is never rebuilt to deliver new software. Instead:

1. Applying the core stack builds a zip of `mgmt/`, `apps/console/`, `lib/`
   and `detections/` (the *mgmt bundle*), uploads it to the artifacts bucket
   as `mgmt/bundle-<sha256>.zip`, and records its key and sha256 in the
   Parameter Store entry `/deckhead/mgmt/bundle`.
2. `make mgmt-sync` (`scripts/mgmt-sync.sh`) finds the instance by its tags
   and, through Systems Manager, starts `deckhead-sync.service` on it. CI
   does the same after every apply.
3. `deckhead-sync` refreshes `/etc/deckhead/mgmt.env` from
   `/deckhead/mgmt/env`, downloads the bundle, checks its sha256, swaps
   `/opt/deckhead` (keeping the previous tree at `/opt/deckhead.prev`) and
   runs `mgmt/deploy.sh`.
4. `mgmt/deploy.sh` is idempotent. In order: render templates; fetch secrets
   from Parameter Store into root-only files; the metadata guard;
   oauth2-proxy (a verified, pinned binary); nginx and certificates; the
   compose stack (pinned images, a verified Grafana plugin, the geolocation
   databases); Quickwit indexes and sources; a verification pass.

`make mgmt-sync` prints the tail of the deploy's output and exits non-zero if
the deploy reported problems.

Exit codes of `deploy.sh`: 0 converged; 3 converged with problems listed at
the end (for example the sign-in clients have not been created yet, or a
certificate could not be issued); 1 stopped.

## Sign-in

Each application has its own OIDC client and its own group:

| Site | Client id | Group (default) |
|---|---|---|
| `<console_label>.<zone>` (default label `deckhead`) | `deckhead-console` | `deckhead-console` |
| `<grafana_label>.<zone>` (default label `deckhead-grafana`) | `deckhead-grafana` | `deckhead-grafana` |

Both clients are confidential and use PKCE. The callback is
`https://<site>/oauth2/callback`. oauth2-proxy checks the group again. Each
application has its own host-only cookie, so a session for one does not open
the other. If a client is not configured, the site answers HTTP 500 on every
page: closed, not open.

`mgmt/pocketid/bootstrap.py` creates the groups and clients in Pocket ID and
stores the client ids and secrets in Parameter Store. It runs on an operator
machine, with a temporary Pocket ID API key read from the environment
variable `POCKETID_API_KEY`. `--print-only` shows what it would do. After it,
add people to the groups in Pocket ID.

Another OIDC provider would need changes to `bootstrap.py` (which speaks
Pocket ID's API) and possibly to the oauth2-proxy template. The four
Parameter Store values can be written by hand with `scripts/put-secret.sh`
if you create the clients yourself; that path is not covered by tests.

## Hardening

| Control | Detail |
|---|---|
| No SSH | No key pair, no port 22 in the security group. Access is `aws ssm start-session`. |
| Security group | In: 80 and 443 from `web_ingress_cidrs`. Out: 80, 443, DNS to the VPC resolver, NTP. No outbound SSH or mail. |
| Instance metadata | IMDSv2 only, hop limit 1, and a host rule limiting it to root and Quickwit. |
| Disks | Root and data volumes encrypted. The data volume (40 GiB, `/var/lib/deckhead`) outlives the instance and is snapshotted if destroyed. |
| Instance role | Reads raw events, the ingest queues, its bundle, `deckhead-*` alarm states and `/deckhead/*` parameters. Writes only the index bucket. |
| Network record | VPC flow logs to CloudWatch, on by default. |
| Downloads | Every binary, image, plugin and database is pinned by version and sha256 or by digest. |
| Unknown host names | Port 80 answers 444 (connection closed); port 443 rejects the TLS handshake. |

## Inputs, outputs and interfaces

| Direction | What | Contract |
|---|---|---|
| In | `/deckhead/mgmt/bundle`, `/deckhead/mgmt/env` | `ARCHITECTURE.md` sections 4 and 7 |
| In | Secrets under `/deckhead/` | [../configuration.md](../configuration.md#parameter-store) |
| In | Queue messages and raw objects | [log-pipeline.md](log-pipeline.md) |
| Out | Two HTTPS sites | above |
| Out | The index, in the S3 index bucket | [log-pipeline.md](log-pipeline.md) |
| DNS | Two A records pointing at the node's Elastic IP: core stack output `dns_records` (`make dns`) | |

## Configuration

| Setting | Where | Default |
|---|---|---|
| `zone`, `id_host`, `letsencrypt_email` | core stack (required) | none |
| `console_label`, `grafana_label` | core stack | `deckhead`, `deckhead-grafana` |
| `console_group`, `grafana_group` | core stack | `deckhead-console`, `deckhead-grafana` |
| `instance_type`, `data_volume_gb` | core stack | `t3.medium`, 40 |
| `web_ingress_cidrs` | core stack | `["0.0.0.0/0"]` |
| `enable_flow_logs` | core stack | `true` |
| `cloudflare_zone_id` | core stack | none: create the DNS records by hand |
| Optional analysis endpoint | Parameter Store `/deckhead/analyst/*` | off |

Full list: [../configuration.md](../configuration.md).

A change to the instance's user data is deliberately ignored by Terraform, so
that a new image from Canonical or a template edit does not replace the
node. To replace it on purpose (the data volume is kept):

```
scripts/tf.sh core apply -replace='module.mgmt.aws_instance.mgmt'
```

## How it fails and how you notice

| Symptom | Cause | What to do |
|---|---|---|
| A site answers 500 on every page | Its oauth2-proxy instance is not running: the client id and secret are not in Parameter Store yet, or the unit failed. | Run `mgmt/pocketid/bootstrap.py`, then `make mgmt-sync`. |
| Sign-in loops, or 403 after signing in | The user is not in the app's group. | Add the user to the group in Pocket ID. |
| A site answers only on port 80, or TLS fails | The certificate could not be issued: DNS does not point at the node yet, or port 80 is not reachable from the internet. | Fix DNS; `make mgmt-sync`. |
| `make mgmt-sync` exits non-zero | The deploy ended with problems; they are listed at the end of the output. | Read the list. The first sync of a new node is expected to fail until DNS and the sign-in clients exist. |
| `make mgmt-sync` finds no instance | The node is stopped or was replaced, or `AWS_REGION` is not the core region. | `scripts/mgmt-sync.sh --region <region>`. |
| The console's map says the country database is not installed | The pinned month of the geolocation database is no longer downloadable. | `scripts/geo-db-pin.sh`, commit, deploy. |
| Dashboards empty in Grafana | The Quickwit data source plugin did not load after a Grafana update. | `mgmt/README.md`, "Troubleshooting". |
| The node itself is down | The queue-age alarms fire after an hour; the sites do not answer. | Start or replace the instance. Nothing is lost: sensors keep writing to S3. |

There is no Alertmanager. Prometheus alert rules are visible in Grafana
(Alerting, Alert rules). The alarms that send email are the CloudWatch ones
([log-pipeline.md](log-pipeline.md),
[identity-and-tripwires.md](identity-and-tripwires.md)).

To look at the node:

```
aws ssm start-session --target "$(scripts/tf.sh core output -raw mgmt_instance_id)"
sudo journalctl -u deckhead-sync -n 100
sudo docker compose -f /srv/deckhead/compose.yaml ps
```

Use `sudo aws ...` on the node: the metadata guard keeps the instance role
from ordinary users.

## Rollback

`deckhead-sync` keeps the previous tree at `/opt/deckhead.prev`. The normal
way back is to revert the commit, apply the core stack (the bundle pointer
moves back) and run `make mgmt-sync`. `mgmt/README.md`, "Rollback", covers
nginx, a single site, index configuration and image versions.

## Code and tests

| What | Where |
|---|---|
| Instance, network, role, sync script | `terraform/modules/mgmt/` |
| Everything that runs on the node | `mgmt/` (`deploy.sh` is the entry point) |
| Sync from an operator machine | `scripts/mgmt-sync.sh` |
| Sign-in clients | `mgmt/pocketid/bootstrap.py` |
| Tests | `mgmt/tests/` (offline); `terraform/modules/mgmt/tests/security.tftest.hcl`; `terraform/stacks/core/tests/core.tftest.hcl` |
| Detailed reference | [`mgmt/README.md`](../../mgmt/README.md), [`terraform/stacks/core/README.md`](../../terraform/stacks/core/README.md) |
