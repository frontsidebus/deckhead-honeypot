# First deploy

**In plain terms.** This is the short checklist for bringing Deckhead up in
an empty AWS account: a one-time account setup, the management side, DNS,
sign-in, the first sensors, and finally handing routine deployments to GitHub
Actions. It assumes you know Terraform, AWS and GitHub. If you are doing this
for the first time, or need the prerequisites, costs, per-provider detail,
verification and teardown, use [../getting-started.md](../getting-started.md)
instead: it covers the same steps with explanations. Terms are in the
[glossary](../glossary.md).

Allow two to four hours, plus DNS waiting time. Steps 1 to 6 are done once
from an operator machine with admin credentials for the AWS account; after
step 7 CI does the work. Every command below is run from the repository
root.

Deploy from a private repository: the deploy logs contain sensor addresses,
the mgmt address, bucket names and the AWS account id. Step 7 needs required
reviewers on an environment, which GitHub documents for a private repository
on GitHub Enterprise only; without it, stop after step 6 and keep deploying
by hand ([../getting-started.md](../getting-started.md), stage 1).

The step numbers here are quoted by `scripts/bootstrap.sh`,
`scripts/ci-preflight.sh` and the deploy workflow. Do not renumber them.

You need: `terraform` >= 1.9, `aws` v2, `gh` (signed in), `jq`, `python3`;
your own GitHub repository holding this code; a DNS zone; an OIDC identity
provider (Pocket ID is the tested one) and admin access to it; and for each
sensor provider in use, a DigitalOcean token or a Linode token. AWS sensors
need no token.

Not `us-east-1`? Pass `--region` in step 1, set `region` in core's tfvars and
`region` plus `core_state_region` in the fleet's, and `export AWS_REGION=...`
before `make mgmt-sync`, `scripts/put-secret.sh` and
`mgmt/pocketid/bootstrap.py`. No other region has been deployed for real.

## 1. Bootstrap (state bucket and CI roles)

```
gh repo set-default your-org/deckhead      # once, if the checkout has more than one GitHub remote
scripts/bootstrap.sh up --repo your-org/deckhead
```

Read the `GitHub repository` line it prints before answering: the CI roles
will trust that repository and no other. It checks your tools and AWS
identity, writes `terraform.tfvars` (looking up
the repo's OIDC subject prefix and whether the account already has a GitHub
OIDC provider), shows the plan, and asks before applying. It then moves the
stack's own state into the new bucket and writes `backend.hcl` for the core,
fleet and zone stacks. It is safe to re-run. Commit
`terraform/bootstrap/backend.tf` afterwards if `git status` shows it as new
(`git add terraform/bootstrap/backend.tf`). The public copy does not ship
that file (`.gitattributes` marks it `export-ignore`). A direct clone of a
repository that is already deployed does, and there `up` stops with
`terraform/bootstrap/backend.tf exists but backend.hcl does not, so the state
bucket is not known` and `nothing was changed`: on an account that has never
been bootstrapped, delete the file and run `up` again; on a second checkout
of a bootstrapped repository, copy `terraform/bootstrap/backend.hcl.example`
to `backend.hcl` and fill it in.

For AWS sensors in a region other than the bootstrap region, add
`sensor_regions = ["<region>"]` to `terraform/bootstrap/terraform.tfvars` and
run `scripts/bootstrap.sh apply`. An installation bootstrapped before AWS
sensors existed must run `scripts/bootstrap.sh apply` once before its first
AWS sensor, to get the `deckhead-gha-apply-sensors` policy.

`scripts/bootstrap.sh help` lists the individual steps; the manual
equivalent is in `terraform/bootstrap/README.md`.

## 2. Core (buckets, queues, mgmt node)

```
cp terraform/stacks/core/terraform.tfvars.example terraform/stacks/core/terraform.tfvars
# edit it: zone, id_host, letsencrypt_email
make apply-core
make dns
```

`sensor_ids` can stay empty for now. The `deckhead-raw-<type>-silent` alarms
go to ALARM a few hours after this apply and stay there until sensors ship;
that is expected before step 6.

## 3. DNS

If the zone is on Cloudflare ([dns-migration.md](dns-migration.md)), set
`cloudflare_zone_id` in core's tfvars, export `CLOUDFLARE_API_TOKEN` and run
`make apply-core` again: the records are created for you.
`make cf-token-check` tests the token first.

Otherwise create the A records printed by `make dns` by hand. They point at an
Elastic IP, so this is done once.

Either way, wait until they resolve before step 5.

## 4. Sign-in clients (Pocket ID)

Run from the operator machine (the mgmt node cannot write parameters). The
script needs a Pocket ID API key. Without a standing one, add
`STATIC_API_KEY=<long random value>` to Pocket ID's environment, restart it,
and remove it again afterwards.

```
read -rs POCKETID_API_KEY && export POCKETID_API_KEY
python3 mgmt/pocketid/bootstrap.py --print-only \
  --id-host id.<zone> --console-host deckhead.<zone> --grafana-host deckhead-grafana.<zone>
# then the same without --print-only
unset POCKETID_API_KEY
```

It creates groups `deckhead-console` and `deckhead-grafana`, one client per
app restricted to its group, and stores client ids and secrets in SSM. Add
yourself to both groups in Pocket ID.

With another OIDC provider (untested): create the two groups and two
confidential clients by hand, with redirect `https://<site host>/oauth2/callback`,
and store the four values with `scripts/put-secret.sh oauth2/<app>/client-id`
and `scripts/put-secret.sh oauth2/<app>/client-secret` for `console` and
`grafana`. The issuer must be exactly `https://<id_host>` and must send a
`groups` claim for the scope `groups`.

## 5. Bring up the mgmt node

```
make mgmt-sync
```

The first sync at boot exits non-zero because the secrets and DNS were not
there yet; that is expected. This run should end with every check passing.
Open `https://deckhead.<zone>`: you should be sent to the identity provider
and land on an empty console.

## 6. Fleet

```
cp terraform/stacks/fleet/terraform.tfvars.example terraform/stacks/fleet/terraform.tfvars
# edit it: core_state_bucket, choose sensors
read -rs DIGITALOCEAN_TOKEN && export DIGITALOCEAN_TOKEN   # only with a DigitalOcean sensor
read -rs LINODE_TOKEN && export LINODE_TOKEN               # only with a Linode sensor
make apply-fleet
scripts/tf.sh fleet output -raw core_sensor_ids_tfvars
```

Paste that last value into core's `terraform.tfvars`, then
`make apply-core && make mgmt-sync` so the console knows the sensor ids.

Sensor entries, per provider:

| Provider | Id | Region | `size` when left out | Notes |
|---|---|---|---|---|
| `digitalocean` | `do-<region>-<nn>` | a slug such as `nyc3` | the cheapest size with about 2 GB the region offers at creation | |
| `linode` | `li-<region>-<nn>`, at most 23 characters | such as `us-east` | `g6-standard-1` | mock-tested only |
| `aws` | `aws-<region>-<nn>`, such as `aws-us-east-1-01` | an AWS region name, not a zone | `t3.small`; x86-64 types only | mock-tested only; no token; uses your AWS credentials |

`reserved_ip = true` keeps a sensor's address across rebuilds on any
provider. On Linode and AWS the sensor is then dark for a few minutes at each
rebuild.

A sensor takes about five minutes to boot, build the decoy and start shipping.
Check from outside: `curl -s http://<sensor-ip>/robots.txt` (`make sensors`
lists the addresses), then look for the request in the console a couple of
minutes later.

## 7. Hand over to CI

The deploy workflow applies with `-auto-approve` once a merge to `main` is
approved, so do all of this before switching it on.

In the GitHub repo create environment `production` with required reviewers
("Prevent self-review" ticked when there is more than one maintainer) and
`main` as the only deployment branch. Protect `main`: require a pull request
with an approving review and block force pushes. Then set the values below. `scripts/bootstrap.sh github` sets four variables and one
secret (the first and fourth rows); the rest are set by hand
(`gh variable set`, `gh secret set`, or the repository settings).

| Kind | Name | Value |
|---|---|---|
| variable | `AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, `TF_STATE_BUCKET`, `DECKHEAD_AWS_REGION` | set by `scripts/bootstrap.sh github`. `DECKHEAD_AWS_REGION` is the bootstrap region; the workflows use `us-east-1` when it is unset |
| variable | `DECKHEAD_SENSORS` | the `sensors` map as JSON, the same sensors as the fleet's `terraform.tfvars` |
| variable | `DECKHEAD_AWS_REGIONS` | optional, audit only: more AWS regions for `fleet-audit` to look in, comma-separated (for example one whose last AWS sensor was removed) |
| secret | `TF_STATE_KMS_KEY_ARN` | set by `scripts/bootstrap.sh github` |
| secret | `DECKHEAD_ZONE`, `DECKHEAD_ID_HOST`, `DECKHEAD_LETSENCRYPT_EMAIL` | site values |
| secret | `DECKHEAD_ALARM_EMAIL` | optional. Unset means no email subscription, the same as leaving `alarm_email` out locally |
| secret | `DECKHEAD_FORBIDDEN_REGEX` | optional. The lines of `.sanitize-patterns` joined with `\|`; with it, `ci.yml` runs the full sanitisation check |
| secret | `DIGITALOCEAN_TOKEN_READ` | read-only token, used by plans and by the daily audit. Only needed when `DECKHEAD_SENSORS` has a DigitalOcean sensor |
| environment secret | `DIGITALOCEAN_TOKEN` | read-write token, on `production` only |
| secret, environment secret | `LINODE_TOKEN_READ`, `LINODE_TOKEN` | the same pair for Linode. Only needed when `DECKHEAD_SENSORS` has a Linode sensor. The read token needs Read Only on Linodes, Firewalls and IPs; the write token Read/Write on the same three plus Read Only on Events |
| - | (AWS sensors) | no secret: they are planned and applied with the two roles above |
| secret | `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_API_TOKEN_READ` | zone id and a DNS:Read token for that zone (only if the zone is on Cloudflare) |
| environment secret | `CLOUDFLARE_API_TOKEN` | DNS:Edit token for that zone, on `production` only |

Five things to get right:

- **`DECKHEAD_SENSORS` is the fleet in CI.** CI does not read your
  `terraform.tfvars`. A sensor missing from the variable is destroyed by the
  next apply, and one only in the variable is created. Set it to the map you
  applied in step 6 and change both together from then on, or stop applying
  the fleet locally. The workflow refuses to plan or apply when the variable
  is unset, is not valid JSON, is an empty map or names a provider other than
  `digitalocean`, `linode` and `aws`; it cannot tell that a sensor is missing
  from it, so read the plan summary before approving.
- **CI passes only some inputs.** `deploy.yml` sets `zone`, `id_host`,
  `letsencrypt_email`, `alarm_email`, `cloudflare_zone_id`, `sensors`,
  `sensor_ids`, `region`, `core_state_region` and `core_state_bucket`. Every
  other variable takes its default in CI. Anything else set in a local
  `terraform.tfvars` (`admin_cidrs`, `digitalocean_ssh_key_ids`,
  `instance_type`, `console_group` and so on) is planned back to its default
  by the first CI run, unless you add a `TF_VAR_<name>` line to the workflow
  in your copy.
- **AWS sensors outside the bootstrap region** need that region in
  bootstrap's `sensor_regions` (step 1). Preflight prints a note when it sees
  such a sensor but cannot check that bootstrap was applied.
- **Cloudflare tokens for CI must not have a client IP allow list.** GitHub's
  runners come from addresses that change; a token restricted to your own
  address works from your machine and is refused in CI. Create separate
  tokens for CI, limited to the one zone instead.
- **Order.** Set everything else, then run `scripts/bootstrap.sh github`: the
  plan role variable is what switches the deploy and fleet-audit workflows on.
  Do not run it unless `scripts/bootstrap.sh status` prints
  `'production' environment requires a reviewer`: the command itself only
  warns, and without a reviewer every merge and every Monday run applies
  unapproved.

Check before and after:

```
make ci-preflight
scripts/bootstrap.sh status
```

`make ci-preflight` asks GitHub which names exist and lists what is missing.
It reads no secret (GitHub does not give them back) and prints no value.
Before `scripts/bootstrap.sh github` it should report as missing only the
four required names that command sets (`DECKHEAD_AWS_REGION` is optional and
shows as "not set"); afterwards, nothing. The workflow runs the same check as
the first step of the plan and apply jobs, so a half-finished hand-over fails
there with the missing names instead of part-way through a plan.

Repository settings worth making at the same time:

- Require approval for workflow runs from outside contributors.
- In a public repository, turn on private vulnerability reporting
  (`SECURITY.md` relies on it).
- Optionally copy `.github/CODEOWNERS.example` to `.github/CODEOWNERS` and
  put your own reviewers in it.
- Know that GitHub documents switching off scheduled workflows in a public
  repository after 60 days without activity. That would stop the weekly
  rebuild and certificate renewal run.
- Certificates last 90 days and are renewed by any deploy that runs in their
  last 30 days. Never let more than 30 days pass without an approved deploy;
  after that a sensor's certificate can expire and it stops delivering logs.

## What has run for real

The maintainers' deployment has exercised bootstrap, the zone stack, core,
the mgmt node's first boot and deploy, certificate issuance, the Pocket ID
script against v2.16.0, sign-in to both sites, DigitalOcean sensors and the
deploy workflow, all in `us-east-1`. Fixes from those runs are in the
history.

## Checked offline only

These have passed tests on mock providers or in containers but have never run
against a real account. Expect the first fixes here.

- **Linode sensors.** The whole module: create-before-destroy rebuilds with
  generation-suffixed labels, the firewall attached at creation, reserved
  addresses.
- **AWS sensors.** The whole path: the sensor VPC, the Ubuntu image lookup,
  the first-boot wrapper that gives the instance its public address before
  `bootstrap.sh` runs, Elastic IPs, and the audit's AWS calls.
- **CI role permissions for AWS sensors** (`deckhead-gha-apply-sensors`).
  Written from documentation. A missing action shows up as an access-denied
  on the first CI apply; the apply role can decode the message. Fix in
  `terraform/bootstrap/ci_policies.tf` and re-apply bootstrap by hand.
- **Any AWS region other than `us-east-1`** for bootstrap and core.
  `DECKHEAD_AWS_REGION` is wired through the workflows and scripts but no
  such deployment has been run.
- **Identity providers other than Pocket ID.**
- **Creating the first sensors from GitHub Actions** instead of from an
  operator machine. Core always has to be applied from an operator machine
  first: the workflow plans the fleet in the same job, and the fleet stack
  cannot be planned before core's state exists
  ([../getting-started.md](../getting-started.md), "Creating the first
  sensors from GitHub Actions").
