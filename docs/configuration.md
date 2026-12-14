# Configuration reference

## In plain language

Deckhead has no single configuration file. Its settings live in three places,
on purpose, so that nothing private is ever committed to the repository:

1. **Files on the operator's machine** that git ignores (`terraform.tfvars`
   and `backend.hcl` in each Terraform directory). They are used when a
   person deploys by hand.
2. **GitHub repository variables and secrets.** They are used when GitHub
   Actions deploys. Variables are readable by anyone with access to the
   repository settings; secrets cannot be read back once set.
3. **AWS Systems Manager Parameter Store**, under `/deckhead/`. It holds the
   few secrets the management node needs at run time.

What a manager needs to know: a small number of values must be decided before
the first deployment (the domain name, who receives alarm email, which cloud
providers host sensors and in which regions). Everything else has a default
that is safe to keep. The settings that change cost or risk are marked in the
tables below.

What an engineer needs to know: this page lists every setting, where it is
read and what happens when it is left out. It was built from the
`variables.tf` files, the workflows in `.github/workflows/` and
`scripts/ci-preflight.sh`. If this page and the code disagree, the code is
right and this page has a bug.

Terms used here are defined in [glossary.md](glossary.md). The step-by-step
order in which to set these values is in
[getting-started.md](getting-started.md).

Contents:

- [The sensor map](#the-sensor-map)
- [GitHub repository variables](#github-repository-variables)
- [GitHub secrets](#github-secrets)
- [Terraform: bootstrap](#terraform-bootstrap)
- [Terraform: core stack](#terraform-core-stack)
- [Terraform: fleet stack](#terraform-fleet-stack)
- [Terraform: zone stack](#terraform-zone-stack)
- [Module defaults that no stack exposes](#module-defaults-that-no-stack-exposes)
- [Environment variables on an operator machine](#environment-variables-on-an-operator-machine)
- [Parameter Store](#parameter-store)
- [Settings on the hosts](#settings-on-the-hosts)
- [Makefile variables](#makefile-variables)
- [Fixed values](#fixed-values)

## The sensor map

The fleet is described by one map, keyed by sensor id. It is the `sensors`
variable of the fleet stack. By hand it is written in
`terraform/stacks/fleet/terraform.tfvars`; in CI it is the JSON in the
repository variable `DECKHEAD_SENSORS`.

**The two are separate copies.** CI does not read `terraform.tfvars`. A sensor
that is missing from `DECKHEAD_SENSORS` is destroyed by the next CI apply, and
one that is only there is created. Change both together, or stop applying the
fleet by hand once CI is switched on.

One entry:

| Field | Required | Default | Meaning |
|---|---|---|---|
| (key) | yes | | The sensor id, `<provider>-<region>-<nn>`. Lowercase letters, digits and hyphens, ending in two digits, at most 32 characters (23 for Linode). It must start with `do-`, `li-` or `aws-` to match `provider`. |
| `provider` | yes | | `digitalocean`, `linode` or `aws`. |
| `region` | yes | | The provider's own name for the region: a DigitalOcean slug such as `nyc3`, a Linode region id such as `us-east`, or an AWS region name such as `us-east-1`. An AWS availability zone (`us-east-1a`) is refused. |
| `size` | no | per provider | The droplet size slug, Linode plan or EC2 instance type. Left out: on DigitalOcean the cheapest size with at least 2 GB of memory that the region offers when the droplet is created (and that costs at most 30 USD a month by DigitalOcean's own price list); on Linode `g6-standard-1`; on AWS `t3.small`. An EC2 type must be x86-64: Arm types such as `t4g.small` are refused. A running sensor is never resized; a new size takes effect when the sensor is next replaced. |
| `persona` | no | `default` | The content skin the decoy wears. Unknown names fall back to `default` on the sensor. |
| `reserved_ip` | no | `false` | Keep the public address across rebuilds (a DigitalOcean reserved IP, a Linode reserved IP or an AWS Elastic IP). Costs: the provider bills the address, and on Linode and AWS the sensor is unreachable for a few minutes at each rebuild because the old instance must release the address first. On Linode the account needs IP reservation enabled. |

As HCL in `terraform.tfvars`:

```hcl
sensors = {
  "do-nyc3-01"       = { provider = "digitalocean", region = "nyc3" }
  "li-us-east-01"    = { provider = "linode", region = "us-east" }
  "aws-us-east-1-01" = { provider = "aws", region = "us-east-1" }
}
```

The same fleet as JSON for `DECKHEAD_SENSORS`:

```json
{
  "do-nyc3-01": {"provider": "digitalocean", "region": "nyc3"},
  "li-us-east-01": {"provider": "linode", "region": "us-east"},
  "aws-us-east-1-01": {"provider": "aws", "region": "us-east-1"}
}
```

Provider-specific limits are in [providers/README.md](providers/README.md).

## GitHub repository variables

Set under Settings, Secrets and variables, Actions, Variables. Read by
`.github/workflows/deploy.yml` and `.github/workflows/fleet-audit.yml`.

| Name | Required | Set by | Meaning |
|---|---|---|---|
| `AWS_PLAN_ROLE_ARN` | yes | `scripts/bootstrap.sh github` | ARN of the read-only role that plans and the daily audit assume through OIDC. **This variable is the on switch.** While it is unset, every job in the deploy and fleet-audit workflows is skipped, which is what happens in a fork or a fresh clone. Set it last. |
| `AWS_APPLY_ROLE_ARN` | yes | `scripts/bootstrap.sh github` | ARN of the role the apply job assumes. Only a job running in the `production` environment can assume it. |
| `TF_STATE_BUCKET` | yes | `scripts/bootstrap.sh github` | Name of the S3 bucket that holds Terraform state. Also passed to the fleet stack as `core_state_bucket`. |
| `DECKHEAD_AWS_REGION` | no | `scripts/bootstrap.sh github` | The one AWS region of the bootstrap stack, the state bucket and the core stack. Unset means `us-east-1`. The workflows pass it as `AWS_REGION`, `TF_VAR_region` and `TF_VAR_core_state_region`. Must be an AWS region name or preflight fails. It does not limit where AWS sensors run. |
| `DECKHEAD_SENSORS` | yes | by hand | [The sensor map](#the-sensor-map) as JSON. Must be a non-empty object whose sensors all have provider `digitalocean`, `linode` or `aws`. An unset, malformed or empty value stops the workflow in preflight, because an empty map is a plan to destroy the fleet. The fleet-audit workflow is also skipped while it is unset. |
| `DECKHEAD_AWS_REGIONS` | no | by hand | Comma-separated extra AWS regions for the daily audit to look in, for example a region whose last AWS sensor was removed. Used only by `fleet-audit.yml`. |

`scripts/bootstrap.sh github` sets the four variables marked above and one
secret (`TF_STATE_KMS_KEY_ARN`).

## GitHub secrets

"Repository" secrets are visible to every workflow job in the repository,
including the plan job that runs for pull requests from branches of the same
repository. "`production`" secrets are set on the `production` environment and
are visible only to the apply job, which waits for a reviewer's approval.
Write-capable tokens belong on the environment.

| Name | Where | Required | Meaning |
|---|---|---|---|
| `TF_STATE_KMS_KEY_ARN` | repository | yes | ARN of the KMS key the state bucket is encrypted with. Set by `scripts/bootstrap.sh github`. |
| `DECKHEAD_ZONE` | repository | yes | The DNS zone the console and Grafana host names live in. Becomes `TF_VAR_zone`. A secret so that it is masked in logs. |
| `DECKHEAD_ID_HOST` | repository | yes | Host name of the OIDC issuer (Pocket ID). Becomes `TF_VAR_id_host`. |
| `DECKHEAD_LETSENCRYPT_EMAIL` | repository | yes | Contact address for the Let's Encrypt account on the management node. Becomes `TF_VAR_letsencrypt_email`. |
| `DECKHEAD_ALARM_EMAIL` | repository | no | Address that receives alarm email. Becomes `TF_VAR_alarm_email`. Unset: alarms are still raised and shown in the console, but nobody is emailed. |
| `DIGITALOCEAN_TOKEN_READ` | repository | with a DigitalOcean sensor | Read-only DigitalOcean token. Used by plans and by the daily audit. |
| `DIGITALOCEAN_TOKEN` | `production` | with a DigitalOcean sensor | Read-write DigitalOcean token. Used only by the apply job. |
| `LINODE_TOKEN_READ` | repository | with a Linode sensor | Read-only Linode token. Used by plans and by the daily audit, which needs read access to Linodes and IPs. |
| `LINODE_TOKEN` | `production` | with a Linode sensor | Read-write Linode token. Used only by the apply job. |
| `CLOUDFLARE_ZONE_ID` | repository | no | Cloudflare zone id. Becomes `TF_VAR_cloudflare_zone_id`. Set it only if the zone is on Cloudflare and the core stack should manage the two DNS records. Unset: the workflow leaves DNS alone. |
| `CLOUDFLARE_API_TOKEN_READ` | repository | with `CLOUDFLARE_ZONE_ID` | Cloudflare token with DNS read access to that zone, for plans. |
| `CLOUDFLARE_API_TOKEN` | `production` | with `CLOUDFLARE_ZONE_ID` | Cloudflare token with DNS edit access to that zone, for applies. It must not have a client IP allow list: GitHub's runners come from changing addresses. |
| `DECKHEAD_FORBIDDEN_REGEX` | repository | no | The site patterns for the sanitisation check, joined with `\|`. Used only by `ci.yml`. Unset: CI runs the generic checks alone and skips the export check. |

AWS sensors need no secret and no token: they are planned and applied with
the two roles above.

`scripts/ci-preflight.sh` checks these names. `make ci-preflight` runs it from
an operator machine against GitHub and prints what is missing, by name only.
The deploy workflow runs the same check as the first step of each job. It
requires a provider's token pair only when `DECKHEAD_SENSORS` has a sensor of
that provider.

Settings on the repository that are not variables or secrets, but that the
security of the deployment depends on:

| Setting | Value | Why |
|---|---|---|
| Environment `production` | Required reviewers; deployment branches limited to `main` | It is the only gate in front of the apply role. |
| Private vulnerability reporting | On | `SECURITY.md` sends reporters there. |
| Actions, fork pull request workflows | Require approval for outside contributors | The `ci` workflow needs no secret, but a first-time contributor's code should be looked at before it runs. |

## Terraform: bootstrap

`terraform/bootstrap/variables.tf`. Applied by hand with administrator
credentials (`scripts/bootstrap.sh up` writes `terraform.tfvars` for you).
Any change here must be applied by hand before the change is merged, because
CI cannot change its own permissions.

| Variable | Default | Meaning |
|---|---|---|
| `github_sub_claim_prefix` | required | Which GitHub repository may assume the CI roles, in the immutable form `repo:OWNER@OWNER_ID/REPO@REPO_ID`. Read it with `gh api repos/OWNER/REPO/actions/oidc/customization/sub --jq .sub_claim_prefix`. No wildcards are accepted. |
| `region` | `us-east-1` | Region of the state bucket and the region the CI roles are scoped to. The core stack must be in it. |
| `sensor_regions` | `[]` | AWS regions, besides `region`, in which the apply role may create AWS sensors. Empty means AWS sensors can only be created in `region`. Add a region here and apply this stack before adding a sensor there, or the deploy is denied. |
| `github_environment` | `production` | GitHub environment whose jobs may assume the apply role. |
| `create_oidc_provider` | `true` | Create the account's GitHub Actions OIDC provider. Set `false` if the account already has one (an account can have only one); it is then looked up. |
| `mgmt_instance_name` | `deckhead-mgmt` | Name tag of the management instance. The apply role may send Systems Manager commands only to instances carrying it. |
| `state_noncurrent_version_days` | `90` | Days to keep superseded state versions. At least 7. |
| `state_kms_deletion_window_days` | `30` | Waiting period before a scheduled deletion of the state key takes effect. 7 to 30. |

Outputs: `state_bucket_name`, `state_kms_key_arn`, `oidc_provider_arn`,
`plan_role_arn`, `apply_role_arn`, `backend_config`, `sensor_regions`.

## Terraform: core stack

`terraform/stacks/core/variables.tf`. Copy `terraform.tfvars.example` to
`terraform.tfvars`.

| Variable | Default | Meaning | In CI |
|---|---|---|---|
| `zone` | required | DNS zone the public host names live in. Never commit the real value. | secret `DECKHEAD_ZONE` |
| `id_host` | required | Full host name of the existing Pocket ID issuer, for example `id.example.test`. This stack does not host it. | secret `DECKHEAD_ID_HOST` |
| `letsencrypt_email` | required | Contact address for the Let's Encrypt account. | secret `DECKHEAD_LETSENCRYPT_EMAIL` |
| `region` | `us-east-1` | AWS region to deploy into. Must equal bootstrap's `region`. | variable `DECKHEAD_AWS_REGION` |
| `console_label` | `deckhead` | Host label of the console: it is served at `<console_label>.<zone>`. | default |
| `grafana_label` | `deckhead-grafana` | Host label of Grafana. | default |
| `console_group` | `deckhead-console` | Pocket ID group allowed into the console. | default |
| `grafana_group` | `deckhead-grafana` | Pocket ID group allowed into Grafana. | default |
| `sensor_ids` | `[]` | The fleet's sensor ids. The console needs them to resolve bait tokens and to show "no data". Keep in step with the fleet stack. | derived from `DECKHEAD_SENSORS` |
| `raw_lock_days` | `30` | Object Lock retention on every raw log object, in days. Inside this window an object cannot be deleted by anyone without an explicit bypass permission that no Deckhead role has. **Storage cost and deletion requests:** it cannot be shortened for objects already written. | default |
| `raw_retention_days` | `365` | Days after which raw objects expire. Must be more than 30. **Storage cost and data retention policy.** | default |
| `raw_size_alarm_gb` | `50` | Alarm when the raw bucket's standard storage exceeds this many GiB. | default |
| `alarm_email` | `null` | Email address for alarms. Null or empty creates the alert topic with no subscriber. The address must confirm the subscription from its mailbox. | secret `DECKHEAD_ALARM_EMAIL` |
| `silence_alarm_hours` | `null` | Hours without any new object of a log type, from the whole fleet, before its alarm fires. Null keeps the module default (`cowrie = 3`, `decoy = 12`, `suricata = 3`); `{}` turns these alarms off. | default |
| `instance_type` | `t3.medium` | EC2 instance type of the management node. x86-64 only. **Cost.** | default |
| `data_volume_gb` | `40` | Size of the management node's persistent data volume. **Cost.** | default |
| `web_ingress_cidrs` | `["0.0.0.0/0"]` | IPv4 ranges allowed to reach the management node on ports 80 and 443. Narrowing it hides the sign-in page from the internet, but Let's Encrypt validation needs port 80 reachable from the internet, so certificates then stop renewing unless you handle that another way. | default |
| `enable_flow_logs` | `true` | Record VPC flow logs for the management VPC. | default |
| `cloudflare_zone_id` | `null` | Cloudflare zone id for `zone`. When set, this stack manages the console and Grafana A records and `CLOUDFLARE_API_TOKEN` must be in the environment. Null: create the records by hand from the `dns_records` output (`make dns`). | secret `CLOUDFLARE_ZONE_ID` |
| `bundle_source_root` | `null` | Directory holding `mgmt/`, `apps/console/`, `lib/` and `detections/`. Null means the repository root. Only tests set it. | default |

"default" in the last column means the workflow does not set the variable, so
a deployment run by CI always uses the default. To use another value from CI,
add a `TF_VAR_<name>` line to the `env` block of `deploy.yml` in your copy.

The main outputs are listed in `terraform/stacks/core/outputs.tf`. The ones
people use: `dns_records` (`make dns`), `mgmt_instance_id`, `mgmt_public_ip`,
`console_host`, `grafana_host`, `raw_bucket_name`, `alerts_topic_arn`.

## Terraform: fleet stack

`terraform/stacks/fleet/variables.tf`. Copy `terraform.tfvars.example` to
`terraform.tfvars`.

| Variable | Default | Meaning | In CI |
|---|---|---|---|
| `core_state_bucket` | required | S3 bucket holding the core stack's state, which this stack reads. | variable `TF_STATE_BUCKET` |
| `sensors` | `{}` | [The sensor map](#the-sensor-map). | variable `DECKHEAD_SENSORS` |
| `region` | `us-east-1` | AWS region for Roles Anywhere and the bundle upload. It does not decide where AWS sensors run. | variable `DECKHEAD_AWS_REGION` |
| `core_state_key` | `core/terraform.tfstate` | Object key of the core stack's state. | default |
| `core_state_region` | `us-east-1` | Region of the state bucket. | variable `DECKHEAD_AWS_REGION` |
| `admin_cidrs` | `[]` | IPv4 ranges allowed to reach the real SSH service on a sensor. Empty means sensors accept no administrative connection at all and the SSH service is masked. No range wider than a /8 is accepted, so `0.0.0.0/0` is refused. **Risk:** leave empty unless you are debugging. | default |
| `admin_ssh_public_keys` | `[]` | OpenSSH public keys (ed25519 or ECDSA) for the `deckadmin` user. Required when `admin_cidrs` is set. | default |
| `admin_ssh_port` | `22222` | Port of the real SSH service when `admin_cidrs` is set. Must be 1024 or higher and not a honeypot port. | default |
| `rebuild_every_days` | `7` | Replace every sensor with a fresh one when its last scheduled rebuild is about this many days old. An apply has to run for that to happen; the deploy workflow's weekly run does it. `0` turns the schedule off. | default |
| `cert_validity_hours` | `2160` (90 days) | Lifetime of sensor certificates. 48 to 9528. | default |
| `cert_early_renewal_hours` | `720` (30 days) | A certificate this close to expiry is reissued by the next apply, which also replaces its sensor. With the defaults a certificate is renewed only by an apply in its last 30 days, so the fleet has to be applied at least every 30 days or a sensor can lose the ability to write logs. | default |
| `sensor_cn_pattern` | `*-*-*` | Pattern a certificate's common name must match before the sensor role can be assumed. A bare wildcard is refused. | default |
| `digitalocean_ssh_key_ids` | `[]` | DigitalOcean SSH key ids to register on droplets. Their only purpose is to stop DigitalOcean emailing a root password to the account owner. They grant no access. | default |
| `aws_sensor_vpc_cidr` | `10.90.0.0/24` | IPv4 range of the VPC that AWS sensors are put in (one VPC per region that has a sensor). Must be inside `10.0.0.0/8`, from /16 to /28. **Changing it replaces the VPC and every AWS sensor.** | default |
| `sensor_first_sign_in_after_seconds` | `120` | How long a new sensor has been up before its first sign-in to AWS, so that the apply has added its address to the `origin` tripwire first. 0 to 900; 0 turns the wait off. Changing it changes user data and replaces every sensor. | default |
| `signing_helper_version` | `null` | Release of `aws_signing_helper` installed on sensors. Null keeps the pinned default (`1.8.6`). Changing it changes user data and replaces every sensor. | default |
| `signing_helper_sha256` | `null` | sha256 of that release's x86-64 Linux binary. Change together with the version. | default |
| `bundle_python` | `python3` | Python 3 interpreter used to build the sensor bundle. | default |

Outputs: `sensors` (`make sensors`), `sensor_ids`, `core_sensor_ids_tfvars`
(a line to paste into the core stack's `terraform.tfvars`), `sensor_bundle`,
`sensor_role_arn`, `trust_anchor_arn`, `profile_arn`, `tripwire_alarms`.

## Terraform: zone stack

`terraform/stacks/zone/variables.tf`. Optional: only for a deployment whose
whole DNS zone is on Cloudflare and should be managed by Terraform. Applied by
hand; the CI roles cannot read its state.

| Variable | Default | Meaning |
|---|---|---|
| `cloudflare_account_id` | required | The 32-character hex id of the Cloudflare account that owns the zone. |
| `zone` | required | The registered domain. Never commit the real value. |
| `records` | `{}` | Every record in the zone that Deckhead's own stacks do not manage. Each has `name` (fully qualified), `type`, `content`, optional `ttl` (300) and `priority`. Do not repeat the console and Grafana records here. |

## Module defaults that no stack exposes

These are inputs of the modules under `terraform/modules/` that the stacks do
not pass through, so they always have their default unless you edit the stack.
They are listed so that you know what the fixed values are.

| Module | Variable | Default | Meaning |
|---|---|---|---|
| every sensor module | `honeypot_tcp_ports` | `[22, 23, 80, 443, 2375, 3000, 8000, 8080, 8787, 8888, 11434]` | TCP ports open to the internet. Part of the contract (`ARCHITECTURE.md` section 7). |
| `sensor-digitalocean` | `image` | `ubuntu-24-04-x64` | Droplet image. |
| `sensor-digitalocean` | `min_memory_mb` | `2048` | Least memory an automatically chosen size may have. |
| `sensor-digitalocean` | `max_price_monthly` | `30` | Most an automatically chosen size may cost per month, in USD, by DigitalOcean's price list. |
| `sensor-digitalocean` | `fallback_size` | `s-1vcpu-2gb` | Size asked for when nothing in the region fits. |
| `sensor-digitalocean` | `ipv6` | `false` | The firewalls describe IPv4 only; leave off. |
| `sensor-digitalocean`, `sensor-linode` | `allow_metadata_egress` | `true` | Allow tcp/80 to the metadata address so cloud-init can read user data. |
| `sensor-linode` | `image` | `linode/ubuntu24.04` | Linode image. |
| `sensor-linode` | `disk_encryption` | `true` | Local disk encryption. Not every Linode region supports it. |
| `sensor-aws` | `ami_id` | `null` | AMI to launch. Null takes Canonical's newest Ubuntu 24.04 x86-64 image in the region when an instance is created. |
| `sensor-aws` | `ami_owner` | `099720109477` | Account that must own the image found. This is Canonical's publishing account. |
| `sensor-aws` | `ami_name_pattern` | `ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*` | Name the image must match. |
| `sensor-aws` | `root_volume_gb` | `30` | Size of the encrypted gp3 root volume. 20 to 200. |
| `sensor-aws-network` | `name` | `deckhead-sensors` | Name tag of the sensor VPC and its parts. |
| `sensor-aws-network` | `availability_zone` | `null` | Zone for the subnet. Null picks the first zone, by name, that offers every instance type the region's sensors use. Fixed once the subnet exists. |
| `sensor-identity`, `sensor-tripwire`, `logging` | `name_prefix` | `deckhead` | Prefix of the names these modules create (roles, policies, rules, alarms, buckets, queues, topics). Fixed in practice: the CI role policies are scoped to names with this prefix. |
| `sensor-cloudinit` | `max_user_data_bytes` | `12000` | Upper bound on rendered user data. |
| `sensor-identity` | `ca_validity_hours` | `87600` (10 years) | Lifetime of the private certificate authority. |
| `sensor-identity` | `session_duration_seconds` | `3600` | Lifetime of the temporary credentials a sensor gets. |
| `sensor-tripwire` | `hold_hours` | `24` | How long a tripwire alarm stays in alarm after the last event. |
| `logging` | `access_log_retention_days` | `90` | Days to keep S3 server access logs. |
| `logging` | `index_versioning` | `false` | Version the index bucket. Off: the index can be rebuilt from the raw bucket. |
| `logging` | `artifacts_noncurrent_version_days` | `90` | Days to keep superseded bundle versions. |
| `logging` | `queue_visibility_timeout_seconds` | `300` | SQS visibility timeout of the ingest queues. |
| `logging` | `queue_max_receive_count` | `5` | Deliveries before a notification goes to the dead-letter queue. |
| `logging` | `queue_age_alarm_seconds` | `3600` | Alarm when the oldest notification in a queue is older than this. |
| `mgmt` | `vpc_cidr` | `10.87.0.0/24` | Range of the management VPC. |
| `mgmt` | `name` | `deckhead-mgmt` | Name of the management instance, its role, VPC and related resources. It must equal the bootstrap stack's `mgmt_instance_name`, because the apply role may send Systems Manager commands only to an instance with that name, and it must keep the `deckhead-` prefix. |
| `mgmt` | `availability_zone` | `null` | Zone for the subnet, instance and data volume. Null picks the first available zone. Changing it later replaces the data volume. |
| `dns-cloudflare` | `comment` | `managed by terraform (deckhead)` | Comment stored on every record the core stack creates, so that hand-made records are easy to tell apart. The zone stack passes its own. |
| `mgmt` | `root_volume_gb` | `30` | Root volume of the management node. |
| `mgmt` | `flow_log_retention_days` | `30` | Retention of the VPC flow log group. |
| `mgmt` | `awscli_version`, `awscli_sha256` | `2.42.1` and its sha256 | AWS CLI installed on the management node, pinned. |

## Environment variables on an operator machine

| Variable | Read by | Meaning |
|---|---|---|
| AWS credentials (`AWS_PROFILE` and so on) | Terraform, `scripts/*.sh` | Administrator credentials for bootstrap; credentials that can manage the stacks for a local apply. AWS sensors are created with these too. |
| `AWS_REGION` | `scripts/tf.sh`, `scripts/mgmt-sync.sh`, `scripts/fleet-audit.sh`, `scripts/put-secret.sh` | Region for the state backend (only when `TF_STATE_BUCKET` is set), for finding the management node, one of the regions the audit looks in, and the region `put-secret.sh` writes a parameter to. Default `us-east-1`. Set it, or pass `--region` to `put-secret.sh`, when the core stack is not in `us-east-1`: a secret written to the wrong region is never seen by the management node. |
| `DIGITALOCEAN_TOKEN` | Terraform (fleet), `scripts/fleet-audit.sh` | DigitalOcean API token. Needed only with a DigitalOcean sensor. |
| `LINODE_TOKEN` | Terraform (fleet), `scripts/fleet-audit.sh` | Linode API token. Needed only with a Linode sensor. |
| `CLOUDFLARE_API_TOKEN` | Terraform (core, zone), `scripts/cf-token-check.sh`, `scripts/dns-adopt.sh` | Cloudflare API token. Needed for core only when `cloudflare_zone_id` is set. |
| `TF_STATE_BUCKET`, `TF_STATE_KMS_KEY_ARN` | `scripts/tf.sh` | When set, `init` takes its backend settings from them instead of the stack's `backend.hcl`. This is how CI runs. |
| `DECKHEAD_SENSORS` | `scripts/fleet-audit.sh`, `scripts/ci-preflight.sh plan\|apply` | The sensor map as JSON. |
| `DECKHEAD_AWS_REGIONS` | `scripts/fleet-audit.sh` | Extra AWS regions to audit, comma-separated. |
| `DECKHEAD_TAG` | `scripts/fleet-audit.sh` | Tag that marks Deckhead instances. Default `deckhead`. Letters, digits, `-` and `_` only. |
| `DIGITALOCEAN_API`, `LINODE_API` | `scripts/fleet-audit.sh` | API base URLs. Only tests change them. |
| `GITHUB_TOKEN`, `GITHUB_REPOSITORY` | `scripts/wait-for-deploy.sh` | Required by that script. In the `fleet-audit` job the token is `${{ github.token }}`; the job has `contents: read`, `id-token: write` and `actions: read`, and the token needs only the last. |
| `DEPLOY_WORKFLOW`, `DEPLOY_WAIT_SECONDS`, `DEPLOY_POLL_SECONDS`, `GITHUB_API_URL` | `scripts/wait-for-deploy.sh` | Optional. The workflow file whose runs are waited for (default `deploy.yml`), how long to wait in seconds (`1200`), how often to ask (`30`), and the API base URL (`https://api.github.com`). |
| `POCKETID_API_KEY` | `mgmt/pocketid/bootstrap.py` | Temporary Pocket ID API key. Read from the environment, never from an argument. |
| `DECKHEAD_SANITIZE_PATTERNS` | `scripts/check-sanitized.sh` | Path of a site patterns file to use instead of `.sanitize-patterns` in the repository. |
| `DECKHEAD_FORBIDDEN_REGEX` | `scripts/check-sanitized.sh`, `make sanitized`, `scripts/export-public.sh` | Site patterns as one regular expression. |
| `GITLEAKS`, `GITLEAKS_IMAGE` | `scripts/secrets-scan.sh` | Another gitleaks binary, or another container image. |
| `GEO_DB_PIN_FILE` | `scripts/geo-db-pin.sh` | File whose geolocation pin is rewritten, instead of `mgmt/deploy.sh`. Only tests change it. |
| `DECKHEAD_ROOT` | `scripts/bootstrap.sh`, `scripts/ci-preflight.sh`, `scripts/cf-token-check.sh`, `scripts/dns-adopt.sh` | Repository root to work in, instead of the one the script is in. Only tests change it. |
| `MGMT_SYNC_POLL_SECONDS` | `scripts/mgmt-sync.sh` | Seconds between status polls. Default 5. |

Files git ignores, per Terraform directory:

| File | Holds | Written by |
|---|---|---|
| `terraform.tfvars` | The variables above. | You, from `terraform.tfvars.example` (`scripts/bootstrap.sh` writes the bootstrap one). |
| `backend.hcl` | State bucket, key, region, KMS key. | `scripts/bootstrap.sh backends`, or you from `backend.hcl.example`. |
| `.sanitize-patterns` (repository root) | Your real zone, names and account id as regular expressions, one per line. | You, from `scripts/sanitize-patterns.example`. Never commit it; the check refuses to run if git tracks it. |

## Parameter Store

AWS Systems Manager parameters under `/deckhead/`. The management node reads
them with its instance role on every `deckhead-sync`.

| Parameter | Type | Written by | Meaning |
|---|---|---|---|
| `/deckhead/bait-seed` | SecureString | Terraform (core) | The fleet-wide bait seed. Changing it changes every bait token, and tokens already handed out can no longer be attributed. |
| `/deckhead/mgmt/bundle` | String | Terraform (core) | `{"key": "...", "sha256": "..."}`: which management bundle the node should run. |
| `/deckhead/mgmt/env` | String | Terraform (core) | The text of `/etc/deckhead/mgmt.env`. |
| `/deckhead/oauth2/console/client-id`, `/deckhead/oauth2/console/client-secret` | SecureString | `mgmt/pocketid/bootstrap.py` or `scripts/put-secret.sh` | OIDC client of the console. |
| `/deckhead/oauth2/grafana/client-id`, `/deckhead/oauth2/grafana/client-secret` | SecureString | same | OIDC client of Grafana. |
| `/deckhead/analyst/url`, `/deckhead/analyst/model`, `/deckhead/analyst/api-key` | SecureString | `scripts/put-secret.sh` | Optional, all three or none. An OpenAI-compatible endpoint the console may ask to explain its findings. When set, the console sends event data to that endpoint: decide whether that is acceptable before turning it on. |

Write one with `scripts/put-secret.sh <name>` (the value is read from stdin),
then run `make mgmt-sync`.

## Settings on the hosts

Nobody edits these by hand; they are listed so that you can recognise them.

`/etc/deckhead/sensor.env` on a sensor, written by cloud-init from the fleet
stack: `SENSOR_ID`, `SENSOR_PROVIDER`, `AWS_REGION`, `RAW_BUCKET`,
`ARTIFACTS_BUCKET`, `BUNDLE_KEY`, `BUNDLE_SHA256`, `TRUST_ANCHOR_ARN`,
`PROFILE_ARN`, `ROLE_ARN`, `BAIT_SEED`, `PERSONA`, `ADMIN_SSH_PORT`.

`/etc/deckhead/mgmt.env` on the management node, written from
`/deckhead/mgmt/env`: `AWS_REGION`, `RAW_BUCKET`, `INDEX_BUCKET`,
`ARTIFACTS_BUCKET`, `SQS_URL_COWRIE`, `SQS_URL_DECOY`, `SQS_URL_SURICATA`,
`CONSOLE_HOST`, `GRAFANA_HOST`, `ID_HOST`, `LETSENCRYPT_EMAIL`,
`CONSOLE_GROUP`, `GRAFANA_GROUP`, `SENSOR_IDS`.

`mgmt/deploy.sh` also understands these tuning keys in `mgmt.env`:

| Key | Default | Meaning |
|---|---|---|
| `RETENTION_DAYS` | `180` | How long Quickwit keeps indexed events searchable. The raw objects in S3 are kept for `raw_retention_days` regardless. |
| `NO_INGEST_MINUTES` | `60` | Minutes without ingest before the Prometheus `NoIngest` alert. |
| `GRAFANA_DEFAULT_ROLE` | `Viewer` | Role a new Grafana user gets (`Viewer` or `Editor`). |
| `QUICKWIT_MEM_LIMIT` | `2g` | Memory limit of the Quickwit container. |
| `QUICKWIT_SPLIT_STORE_MAX` | `10G` | Quickwit split store size. |
| `QUICKWIT_SPLIT_CACHE_MAX` | `5G` | Quickwit split cache size. |

Known limit: `deckhead-sync` rewrites `mgmt.env` from `/deckhead/mgmt/env`,
and Terraform writes that parameter with the contract keys only. A tuning key
added to the file by hand is therefore lost at the next sync. To change one
for good, add it to the `mgmt_env` list in
`terraform/modules/mgmt/instance.tf` in your copy.

The console's own environment variables (`QUICKWIT_URL`, `CONSOLE_BIND`,
`HUNTS_DIR`, the `GEO_*` and `ANALYST_*` settings) are set by the compose
file on the management node and documented in
[`apps/console/README.md`](../apps/console/README.md). The decoy's
(`DECOY_*`) are set by `sensor/render.py` and documented in
[`apps/decoy/README.md`](../apps/decoy/README.md).

## Makefile variables

| Variable | Default | Used by |
|---|---|---|
| `PY` | `python3` | `make test-python` (host and script tests), `make e2e`, `make sensor-rotation`. |
| `PY_DECOY`, `PY_CONSOLE` | `$(PY)` | `make test-python`: interpreters of the per-app virtual environments. The two apps pin different versions of shared libraries. |
| `DEST`, `REPLACE` | | `make export-public DEST=<dir> [REPLACE=1]`. |
| `ZONE` | | `make dns-adopt ZONE=<name>`. |
| `REPO` | the repository `gh` picks for the checkout | `make ci-preflight REPO=your-org/deckhead`: passed to `scripts/ci-preflight.sh github` as `--repo`. |
| `UPSTREAM` | `../agentic-attack-detections` | `make sync-rules`: checkout of the upstream Suricata rule collection. |
| `SHELLCHECK`, `ACTIONLINT` | pinned container images | `make lint`, `make actionlint`. |

`make help` lists every target.

## Fixed values

These are not settings. Changing one means changing code in several places.

| What | Value | Where |
|---|---|---|
| Name prefix | `deckhead` | CI role permissions are scoped to it. |
| Bucket names | `deckhead-<purpose>-<account id>` | `terraform/modules/logging`, `terraform/bootstrap`. |
| Terraform version in CI | `1.16.3` (`required_version` is `>= 1.9`) | `.github/workflows/*.yml`. |
| Honeypot ports | 22, 23, 80, 443, 2375, 3000, 8000, 8080, 8787, 8888, 11434 | `ARCHITECTURE.md` section 7. |
| Deploy schedule | Mondays 14:17 UTC | `.github/workflows/deploy.yml`. |
| Audit schedule | Daily 06:23 UTC | `.github/workflows/fleet-audit.yml`. |
| GitHub environment name in preflight | `production` | `scripts/ci-preflight.sh` (bootstrap's `github_environment` can name another for the role trust, but preflight and `deploy.yml` say `production`). |
