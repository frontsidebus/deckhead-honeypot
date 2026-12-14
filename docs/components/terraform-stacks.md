# Terraform stacks

## In plain language

Nothing in Deckhead is set up by clicking in a cloud console. Every server,
storage bucket, firewall rule and permission is described in text files, and
a tool called **Terraform** reads the description and makes the cloud
accounts match it. This has three benefits: the whole installation can be
reviewed before it exists, it can be rebuilt identically, and a change is a
reviewed edit to a file with a record of who approved it.

The description is split into four parts, called *stacks*, applied in a
fixed order. Each is separate so that the dangerous, rarely-changed parts
are not touched by everyday changes.

| Stack | What it creates | Who applies it | How often |
|---|---|---|---|
| **bootstrap** | The locked storage where Terraform keeps its own records, and the two roles GitHub uses to deploy. | A person with administrator access, by hand | Once, and again only when deploy permissions change |
| **core** | Log storage, the queues, alarms and the management node. | By hand the first time, then GitHub Actions | On change |
| **fleet** | The sensors, their certificates and firewalls, and the tripwires. | By hand the first time, then GitHub Actions | Weekly and on change |
| **zone** | Optional: your whole DNS zone on Cloudflare. | A person, by hand | Rarely |

Why a manager should care: **bootstrap is the root of trust.** It decides
what the automated deployment is allowed to do, and the automation cannot
change its own limits. Any change to it needs a person with administrator
access. Everything else flows from reviewed changes through GitHub.

Terraform keeps a record of what it created, called *state*. Deckhead's
state contains secrets (the bait seed and the sensors' private keys), so it
is stored encrypted with its own key and only the deploy roles and
administrators can read it.

## Layout

```
terraform/
  bootstrap/            state bucket, KMS key, GitHub OIDC provider, CI roles and policies
  stacks/
    core/               modules: logging, mgmt, dns-cloudflare; the mgmt bundle; the bait seed
    fleet/              modules: sensor-identity, sensor-cloudinit, sensor-digitalocean,
                        sensor-linode, sensor-aws-network, sensor-aws, sensor-tripwire;
                        the sensor bundle
    zone/               the Cloudflare zone; module: dns-cloudflare
  modules/              the ten modules named above
```

Terraform `>= 1.9` is required; CI uses 1.16.3. Provider versions are
constrained in each `versions.tf` and locked in committed lock files: AWS
`~> 6.0` (the AWS sensor modules rely on version 6's per-resource `region`),
DigitalOcean `~> 2.109`, Linode `~> 4.10`, Cloudflare `~> 5.29`.

## Running Terraform

Always through the wrapper, which picks the directory and the backend
settings:

```
scripts/tf.sh <bootstrap|core|fleet|zone> <terraform arguments>
```

`init` takes its backend settings from the environment variables
`TF_STATE_BUCKET` and `TF_STATE_KMS_KEY_ARN` when they are set (this is how
CI runs), and otherwise from the stack's untracked `backend.hcl`.

The Makefile wraps the common cases: `make bootstrap`, `make plan-core`,
`make apply-core`, `make plan-fleet`, `make apply-fleet`, `make dns`,
`make sensors`.

Each stack has two untracked files: `terraform.tfvars` (your settings, from
`terraform.tfvars.example`) and `backend.hcl` (where state is, written by
`scripts/bootstrap.sh backends`).

## bootstrap

`terraform/bootstrap/`. Applied with administrator credentials, never by CI.
`scripts/bootstrap.sh up` does all of it and can be re-run after a failure.

| Creates | Name | Notes |
|---|---|---|
| State bucket | `deckhead-tfstate-<account id>` | Versioned, encrypted with the key below, public access blocked, TLS only, refuses writes not encrypted with that key, `prevent_destroy`. |
| KMS key | `alias/deckhead-tfstate` | Dedicated to state, rotation on. |
| GitHub OIDC provider | `token.actions.githubusercontent.com` | Created unless `create_oidc_provider = false`. |
| Plan role | `deckhead-gha-plan` | Read-only. Assumable from this repository's pull requests and from `main`. |
| Apply role | `deckhead-gha-apply` | Manages core and fleet and may run `deckhead-sync` on the management node. Assumable only from the `production` GitHub environment. |
| Policies | `deckhead-gha-read`, `deckhead-gha-apply-{state,ec2,iam,services,sensors}` | `sensors` is what AWS sensors need beyond `ec2`. |

How the roles are limited:

- Trust is an exact match on GitHub's immutable subject,
  `repo:OWNER@OWNER_ID/REPO@REPO_ID:<context>`. No wildcards.
- State access covers the `core/` and `fleet/` keys only. Neither role can
  read this stack's own state or the zone stack's.
- Neither role can read objects in the raw or index buckets.
- EC2 and Roles Anywhere permissions apply to resources tagged
  `Project = deckhead`; IAM, SQS, SNS, alarms, log groups and parameters to
  names starting `deckhead`.
- AWS sensor statements that name resources by ARN are limited to `region`
  plus `sensor_regions`.
- The apply role is denied any change to the two CI roles and their
  policies.
- Known limit: the apply role can create other `deckhead*` roles and pass
  them to EC2. It is as safe as the `production` environment that guards it.

`scripts/bootstrap.sh` commands: `up` (check, apply, migrate, backends),
`check`, `plan`, `apply`, `migrate`, `backends`, `github`, `status`, `help`.
Options: `--yes`, `--repo OWNER/REPO`, `--region R`, `--profile P`,
`--force`, `--no-banner`. `github` sets the repository variables
`AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, `TF_STATE_BUCKET`,
`DECKHEAD_AWS_REGION` and the secret `TF_STATE_KMS_KEY_ARN`. Setting
`AWS_PLAN_ROLE_ARN` switches the deploy workflows on, so run it last.

**A change to this stack must be applied by hand before it is merged.**
Detail and the manual procedure: [`terraform/bootstrap/README.md`](../../terraform/bootstrap/README.md).

## core

`terraform/stacks/core/`. State key `core/terraform.tfstate`.

| Module | Creates |
|---|---|
| `logging` | The raw, index, artifacts and access-log buckets; three ingest queues with dead-letter queues; the `deckhead-alerts` topic and the pipeline alarms. [log-pipeline.md](log-pipeline.md). |
| `mgmt` | A VPC, the management instance with its role and security group, a persistent data volume, an Elastic IP, and the `/deckhead/mgmt/env` parameter. [mgmt-node.md](mgmt-node.md). |
| `dns-cloudflare` | Only when `cloudflare_zone_id` is set: the console and Grafana A records. |
| (the stack itself) | The mgmt bundle and its pointer `/deckhead/mgmt/bundle`; the random bait seed in `/deckhead/bait-seed`. |

Required inputs: `zone`, `id_host`, `letsencrypt_email`. The fleet stack
reads this stack's outputs (bucket names, the alerts topic, the bait seed,
the region) through `terraform_remote_state`.

Things that cannot be undone lightly: the raw bucket has Object Lock, which
can never be turned off, so `terraform destroy` fails while it holds
anything; the data volume holds the Let's Encrypt account; rotating the bait
seed breaks attribution of bait already served.
[`terraform/stacks/core/README.md`](../../terraform/stacks/core/README.md)
has the destroy cautions.

## fleet

`terraform/stacks/fleet/`. State key `fleet/terraform.tfstate`.

| Module (address) | Creates |
|---|---|
| `module.identity` (`sensor-identity`) | The private CA, one certificate per sensor, the Roles Anywhere trust anchor and profile, the sensor role. |
| `module.cloudinit["<id>"]` (`sensor-cloudinit`) | No resources: renders each sensor's user data. |
| `module.sensor_digitalocean["<id>"]` | One DigitalOcean sensor. |
| `module.sensor_linode["<id>"]` | One Linode sensor. |
| `module.aws_sensor_network["<region>"]` (`sensor-aws-network`) | The sensor VPC of one AWS region. |
| `module.sensor_aws["<id>"]` | One AWS sensor. |
| `module.tripwire` (`sensor-tripwire`) | The two tripwire rules and alarms. |
| (the stack itself) | The sensor bundle in the artifacts bucket; `time_rotating.rebuild`, the rebuild schedule. |

Required inputs: `core_state_bucket` and `sensors`.

How the pieces connect:

- **The bundle.** `terraform/stacks/fleet/scripts/build_bundle.py` zips `sensor/`, `apps/decoy/`
  and `lib/` reproducibly (sorted entries, fixed timestamps, no
  compression), so one commit gives one sha256 on any machine. The sha256
  fixes the object key and goes into every sensor's user data. Terraform
  therefore needs `python3` wherever it runs. At apply the zip is rebuilt
  and must match the planned sha256 before it is uploaded.
- **The rebuild schedule.** `time_rotating.rebuild` is recreated by the
  first plan after `rebuild_every_days` (less half a day) has passed. Its new
  id is the rebuild token; each sensor module replaces its instance when the
  token changes.
- **Module naming.** Modules that create sensor hosts are named
  `sensor_<provider>`. `scripts/sensor-targets.sh` lists them, followed by
  the `tripwire` module, and the deploy workflow uses that list to finish a
  half-done replacement. The AWS network module is deliberately named
  differently.
- **Providers.** DigitalOcean and Linode tokens come from the environment
  (`DIGITALOCEAN_TOKEN`, `LINODE_TOKEN`). A provider with no sensors makes
  no API call, so its token may be unset.

A change to the sensor bundle or to rendered user data replaces every
sensor at the next apply. A plan summary in CI shows this before anyone
approves.

Per-provider detail: [../providers/README.md](../providers/README.md).

## zone

`terraform/stacks/zone/`. Optional, and independent of the others. It
manages a whole Cloudflare zone: the zone itself (`prevent_destroy`) and
every record that is not Deckhead's, from the `records` variable. Deckhead's
own two records stay in the core stack. It is applied by hand, and the CI
roles cannot read its state.

Use it only if you want Deckhead's domain managed by Terraform on
Cloudflare. Otherwise create the two A records wherever your DNS is hosted
(`make dns` prints them). Helpers: `scripts/dns-snapshot.sh`,
`scripts/dns-adopt.sh` (`make dns-adopt ZONE=<name>`),
`scripts/dns-compare.sh` (`make dns-compare`), `scripts/cf-token-check.sh`
(`make cf-token-check`). Procedure:
[../runbooks/dns-migration.md](../runbooks/dns-migration.md).

## Order of a first deployment

1. `scripts/bootstrap.sh up --repo your-org/deckhead`; commit
   `terraform/bootstrap/backend.tf` if `git status` shows it as new
   (`git add terraform/bootstrap/backend.tf`). The public copy does not ship
   that file (`.gitattributes` marks it `export-ignore`). A direct clone of a
   deployed repository does, and there `up` stops with `backend.tf exists
   but backend.hcl does not, so the state bucket is not known`; the
   [getting-started guide](../getting-started.md) gives the two ways out.
2. Only for AWS sensors outside the core region: set `sensor_regions`, then
   `scripts/bootstrap.sh apply`.
3. core: fill in `terraform.tfvars`; `make apply-core`; create DNS.
4. Sign-in clients (`mgmt/pocketid/bootstrap.py`); `make mgmt-sync`.
5. fleet: fill in `terraform.tfvars`; `make apply-fleet`.
6. Give core the sensor ids; `make apply-core && make mgmt-sync`.
7. Hand over to CI.

[../getting-started.md](../getting-started.md) is the full walk-through.

## Inputs and outputs

Every variable of every stack, with defaults:
[../configuration.md](../configuration.md). Outputs are in each stack's
`outputs.tf`; `scripts/tf.sh <stack> output` prints them.

## Tests

Every stack and three of the modules have `terraform test` suites that run
on mock providers and need no cloud credentials. They assert the security
properties: for example that the sensor role has exactly two statements,
that no admin range wider than /8 is accepted, that an AWS sensor has no
instance profile.

```
make test-terraform
```

or for one directory (a fresh `init` is needed, because several suites load
modules):

```
terraform -chdir=terraform/stacks/fleet init -backend=false
terraform -chdir=terraform/stacks/fleet test
```

`terraform test` must run in the stack's directory, or with `-chdir`: some
assertions read module source by relative path.

| Directory | Suites |
|---|---|
| `terraform/bootstrap` | `security` |
| `terraform/stacks/core` | `core` |
| `terraform/stacks/fleet` | `fleet`, `identity`, `cloudinit`, `firewalls`, `sizes`, `rebuild`, `linode`, `aws`, `aws_network`, `aws_fleet`, `parity`, `tripwire` |
| `terraform/stacks/zone` | `zone` |
| `terraform/modules/logging`, `mgmt`, `dns-cloudflare` | `security`, `security`, `dns` |

Mock providers prove what the configuration asks for. They do not enforce a
provider's own rules, ordering or permissions. The DigitalOcean path is the
one the project's own fleet uses; the Linode and AWS sensor paths have not
been applied to real accounts.

A new directory with test suites must be added to `TF_DIRS` in the
`Makefile` and to the matrix in `.github/workflows/ci.yml`; a test fails
otherwise.

## How it fails and how you notice

| Failure | How you notice | What to do |
|---|---|---|
| A CI apply is denied by AWS | The apply job fails with an access-denied message. | Decode it (`aws sts decode-authorization-message`), add the action to `terraform/bootstrap/ci_policies.tf`, apply bootstrap by hand. |
| An apply fails between creating new sensors and destroying old ones | The deploy job's cleanup step runs a targeted apply; the daily audit reports `LEFTOVER` if that also failed. | `scripts/tf.sh fleet apply` with the `-target` arguments the audit prints. |
| "no backend settings" | `scripts/tf.sh` found neither the environment variables nor `backend.hcl`. | `scripts/bootstrap.sh backends`. |
| The bundle sha256 at apply differs from the plan | The working tree changed between plan and apply. | Plan again. |
| State is locked | Another apply is running, or one was killed. | Wait; CI applies use `-lock-timeout=5m`. |
| `terraform destroy` of core fails on the raw bucket | Object Lock. | Intended. See the core README. |

## Code

`terraform/`, `scripts/tf.sh`, `scripts/bootstrap.sh`,
`scripts/sensor-targets.sh`, `scripts/plan-summary.sh`. Conventions:
[`CONVENTIONS.md`](../../CONVENTIONS.md), "Terraform".
