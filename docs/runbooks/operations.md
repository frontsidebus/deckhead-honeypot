# Operations

**In plain terms.** This is the handbook for running Deckhead after it has
been deployed: how to change the set of sensors, what the weekly rebuild
does, what each alarm means and what to do about it, how to change secrets,
and how to shut everything down. Each section starts with what the task is
and then gives the exact commands. A manager needs the first paragraph of a
section; an engineer needs the rest. Terms are in the
[glossary](../glossary.md); first-time setup is in
[../getting-started.md](../getting-started.md).

Routine duties, for whoever owns the fleet:

| How often | Duty |
|---|---|
| Each deployment | Read the plan summary on the workflow run, then approve or reject it |
| Weekly (Monday) | Approve the scheduled run that rebuilds sensors and renews certificates |
| Daily | Nothing, unless the `fleet-audit` run fails or an alarm arrives |
| Monthly | Refresh the geolocation databases; merge dependency updates |

Commands below run from the repository root on an operator machine with AWS
credentials for the account. Outside `us-east-1`, `export AWS_REGION=<region>`
first.

## Add, remove or move a sensor

Sensors are listed in one map. Changing the map and deploying is how a sensor
is added or removed. A sensor's id never changes; to move one to another
region, remove it and add a new one with a new id.

Edit the `sensors` map (the `DECKHEAD_SENSORS` repository variable, or
`terraform.tfvars` locally) and deploy. Ids follow `<provider>-<region>-<nn>`.
Keep the two in step: whichever is applied last decides which sensors exist.
The deploy workflow refuses an unset, malformed or empty `DECKHEAD_SENSORS`;
to take the whole fleet down, apply an empty map from an operator machine.

- Core's `sensor_ids` is derived from the same map in CI. Locally, paste the
  fleet output `core_sensor_ids_tfvars` into core's tfvars and re-apply core.
- Removing a sensor revokes it immediately: the role's trust policy lists the
  current ids.
- A removed sensor's data stays in S3 and stays searchable.
- Ids start with `do-` (DigitalOcean), `li-` (Linode) or `aws-` (AWS), for
  example `do-nyc3-01`, `li-us-east-01`, `aws-us-east-1-01`. A Linode id can
  be at most 23 characters, any other at most 32.
- No sensor needs a `size`. A DigitalOcean sensor gets the cheapest size with
  about 2 GB that the region offers at the moment its droplet is created
  (regions run out of individual sizes); a Linode sensor gets
  `g6-standard-1`; an AWS sensor gets `t3.small`, and only x86-64 instance
  types are accepted. `make sensors` shows what each one got.
- The size is only used when a sensor is created. A running sensor is never
  resized on any provider, whatever the region offers later or `size` is
  changed to. To move one to another size, replace it (below).
- The first sensor on a provider needs that provider's credentials: the
  `DIGITALOCEAN_TOKEN_READ` and `DIGITALOCEAN_TOKEN` secrets, or the
  `LINODE_TOKEN_READ` and `LINODE_TOKEN` secrets
  ([first-deploy.md](first-deploy.md), step 7). AWS sensors need no secret.
- An AWS sensor outside the bootstrap region needs that region in
  `sensor_regions` in `terraform/bootstrap/terraform.tfvars`, applied with
  `scripts/bootstrap.sh apply`, before the deploy. An installation
  bootstrapped before AWS sensors existed must re-apply bootstrap once before
  its first AWS sensor.
- AWS sensors of one region share a VPC made for them. Changing
  `aws_sensor_vpc_cidr` replaces that VPC and every AWS sensor.
- Linode and AWS sensors have been tested on mock providers only.

## Rebuild a sensor

Sensors are replaced, not repaired. Any change to the sensor bundle replaces
all of them on the next apply, and so does the schedule: the deploy workflow
runs every Monday, and that run replaces every sensor whose last scheduled
rebuild is `rebuild_every_days` (7) old. Nothing an attacker left on a sensor
outlives that. The new sensor is created before the old one is destroyed,
with one exception: a Linode or AWS sensor with `reserved_ip = true` is
destroyed first, because the new instance can only be created with the
address once the old one has released it. Such a sensor is dark for a few
minutes at each rebuild.

Attack history is not on the sensors. Raw logs are in the raw bucket and the
index is on the mgmt node; a rebuild loses only what Vector had not shipped
yet, which is at most its 60-second batch.

Set `rebuild_every_days = 0` to turn the schedule off; applying that change
rebuilds the sensors one last time. To replace one by hand:

```
# DigitalOcean
scripts/tf.sh fleet apply -replace='module.sensor_digitalocean["do-nyc3-01"].digitalocean_droplet.this'

# Linode: replace the generation, not the instance. Replacing the instance
# directly asks for a label that is still in use, and fails.
scripts/tf.sh fleet apply -replace='module.sensor_linode["li-us-east-01"].random_id.generation'
# Linode with reserved_ip = true
scripts/tf.sh fleet apply -replace='module.sensor_linode["li-us-east-01"].linode_instance.fixed[0]'

# AWS
scripts/tf.sh fleet apply -replace='module.sensor_aws["aws-us-east-1-01"].aws_instance.this[0]'
# AWS with reserved_ip = true
scripts/tf.sh fleet apply -replace='module.sensor_aws["aws-us-east-1-01"].aws_instance.fixed[0]'
```

Run `scripts/tf.sh fleet init` first in a fresh checkout, and export the
provider token (`DIGITALOCEAN_TOKEN`, `LINODE_TOKEN`) for the sensor's
provider.

Use `terraform state list` in the fleet stack for exact addresses. Treat
anything odd on a sensor as a reason to rebuild it.

A rebuilt sensor comes back with a new address. The console learns a sensor's
own address from its Suricata flows (it is not configured anywhere) so that the
sensor's own DNS, log shipping and NTP are not counted as an attacker: the
Overview's fleet table shows `outbound 24h` per sensor, and `not learned yet`
there means the address is not known yet (normal for a new sensor, not a fault). A new address needs 25 different sources to
have reached it (background scanning normally provides that soon after a
sensor goes live) and is picked up at the next ten-minute refresh; until
then the sensor's new address can appear under Sources and on the Map. The address the console learned is in the cell's
tooltip and in `GET /api/v1/fleet` (`own_addresses`): it should match
`make sensors`. Ports other than 53, 443 and 123 in that column are
connections the sensor itself opened and are worth a look in Search.
Details: `apps/console/README.md`, "A sensor's own traffic".

## Leftover droplets

This section covers leftover sensor instances on every provider: droplets on
DigitalOcean, Linodes and EC2 instances. (The title is quoted by
`scripts/fleet-audit.sh`, so it stays.)

A sensor is replaced by creating the new instance first; the old one is
destroyed at the end of the same apply. If that apply fails in between, both
run: the old one keeps shipping logs under the same sensor id and keeps
costing money. Two things stand against that:

- The deploy workflow, when its fleet apply fails, applies the sensor modules
  alone, which finishes the replacement whatever else is wrong. The run still
  fails, for the original reason.
- The `fleet-audit` workflow lists the instances tagged `deckhead` on each
  provider every day and fails when a sensor has more than one (`LEFTOVER`),
  when an instance belongs to no configured sensor (`UNKNOWN`), or when a
  sensor has none (`MISSING`). A failed run is the alert. It is read-only.

The workflow run stays out of a deploy's way. It waits up to 20 minutes for a
deploy that is in progress, and it checks a finding a second time after a
minute, so a sensor that was being replaced while it looked is not reported.
If the deploy never finishes, the run fails with exit code 2 and
`a deploy is still running after ...; the audit did not look`: that is not a
finding, so look at the deploy run, and start the audit again when it is
done. `make fleet-audit` by hand is unchanged: it does not wait and looks
once, so do not run it during a deploy.

Run it by hand from the Actions tab, or locally:

```
export DECKHEAD_SENSORS="$(gh variable list --json name,value -q '.[] | select(.name=="DECKHEAD_SENSORS") | .value')"
export DIGITALOCEAN_TOKEN=...    # read-only token; only with DigitalOcean sensors
export LINODE_TOKEN=...          # read-only token; only with Linode sensors
export AWS_PROFILE=...           # a read-only profile; only with AWS sensors
make fleet-audit
```

What it looks at:

- A provider is audited when its credentials are set: `DIGITALOCEAN_TOKEN`,
  `LINODE_TOKEN`, and for AWS either `AWS_PROFILE` or `AWS_ACCESS_KEY_ID`. In
  the workflow the AWS credentials are a short-lived session of the read-only
  plan role; no AWS key is stored.
- A provider with no credentials and no configured sensor is skipped, and the
  output says so. A provider that has sensors but no credentials is an error
  (exit code 2), as is anything else that stops the script from looking.
- On AWS it looks in the region of every AWS sensor in `DECKHEAD_SENSORS`, in
  `AWS_REGION`, and in the regions named in `DECKHEAD_AWS_REGIONS`
  (comma-separated; a repository variable in the workflow). A leftover in a
  region that no longer has a sensor is only found if one of the last two
  names that region.
- It also notes reserved addresses that are assigned to nothing, which are
  billed while idle. DigitalOcean's carry no tag, so that note may include
  addresses that are not Deckhead's.
- Exit codes: 0 nothing wrong, 1 findings, 2 could not look.

To remove leftovers by hand, apply only the sensor modules of the provider
concerned (the failed audit prints the exact command):

```
scripts/tf.sh fleet apply -target=module.sensor_digitalocean
scripts/tf.sh fleet apply -target=module.sensor_linode
scripts/tf.sh fleet apply -target=module.sensor_aws
```

An instance the audit calls `UNKNOWN` is in no Terraform state (a sensor that
was removed from `sensors` while an apply was failing, or one made by hand).
Destroy it in the provider's own control panel: DigitalOcean's, the Linode
Cloud Manager, or the EC2 console.

The Linode and AWS parts of the audit have been tested against stand-ins for
those APIs only.

## Certificate renewal

Sensor certificates last 90 days and are renewed by any deploy that runs in
their last 30 days. Never let more than 30 days pass without an approved
deploy; after that a sensor's certificate can expire and it stops delivering
logs. (A deploy on day 59 renews nothing and leaves 31 days; the next one
has to come before day 90.) The weekly scheduled run of the deploy workflow
covers this, as long as someone approves it. Renewal replaces the sensors. There is no revocation list: a replaced sensor's old certificate
remains valid until it expires, and is limited to writing under that sensor's
prefix.

## Deploy a change

Merge to `main`, read the plan summary on the workflow run, approve the
`production` environment. The job applies core, applies fleet, then tells the
mgmt node to fetch the new bundle.

Changes to mgmt user_data are ignored on purpose. To roll one out:

```
scripts/tf.sh core apply -replace='module.mgmt.aws_instance.mgmt'
```

The data volume and the Elastic IP are kept.

## Look at the mgmt node

```
aws ssm start-session --target "$(scripts/tf.sh core output -raw mgmt_instance_id)"
sudo journalctl -u deckhead-sync.service -n 200
sudo docker compose -f /srv/deckhead/compose.yaml ps
```

On the node, `aws` needs `sudo`: only root and Quickwit may reach the
instance metadata service.

## Alarms

All publish to the `deckhead-alerts` SNS topic (`alarm_email` subscribes an
address; without it, look in the CloudWatch console).

| Alarm | Means |
|---|---|
| `deckhead-raw-bucket-size` | The raw bucket is growing faster than expected: junk flooding. |
| `deckhead-raw-<type>-queue-age` | Objects arrive but Quickwit is not ingesting them. |
| `deckhead-raw-<type>-dlq-depth` | Quickwit rejected objects of that type. |
| `deckhead-sensor-credentials-call` | The sensor role made an AWS management call. A sensor never does. See "A tripwire fired". |
| `deckhead-sensor-credentials-origin` | A sensor certificate signed in to AWS from an address that is not a sensor. See "A tripwire fired". |
| `deckhead-raw-<type>-silent` | No object of that type has arrived from any sensor for 3 hours (cowrie, suricata) or 12 hours (decoy). The source or Vector has stopped fleet-wide. `silence_alarm_hours` in core changes the windows. |

The silence alarm counts arrivals for the whole fleet, because the queues are
per log type. One sensor going quiet while the others keep shipping does not
fire it, and neither does a source that still writes but writes nothing
useful. For one sensor, the console's Overview tab marks each sensor and log
type `stale` after 30 minutes without events; nothing pages on that.

## A tripwire fired

The two `deckhead-sensor-credentials-*` alarms watch CloudTrail, from outside
the sensors, for the sensor role doing something a sensor never does. They
cannot be silenced from a sensor. Each stays in alarm for 24 hours after the
last event, and the alerts topic also gets one message per event with the
call, its time and the address it came from.

- **call**: somebody used a sensor's session for an AWS management call
  (`GetCallerIdentity`, `ListBuckets`, anything). Sensors only write their
  logs and fetch their bundle, and neither is a management call.
- **origin**: a sensor certificate and key were used to sign in from an
  address that no sensor has. They were copied off a sensor, or out of the
  fleet state or an instance's user data.

One case is not an attack. If `origin` fires within a minute or two of a
deploy that created sensors, compare the address in each message with the
addresses the rule accepts now, which after the apply are the new sensors':
`aws events describe-rule --name deckhead-sensor-credentials-origin --query EventPattern --output text`.
(Not the fleet's `sensors` output: for a droplet with a reserved IP that is
the reserved address, and sign-ins come from the droplet's own.) If every
event came from an address in that list, a new sensor signed in before the
apply had added its address: nothing was stolen and nothing needs replacing.
The alarm clears 24 hours after the last event. Then look at the deploy:

- **Its apply job failed.** A failed fleet apply does not reach the rule. The
  cleanup step that follows updates it, but if that step failed as well the
  rule still lists the old sensors' addresses, and the new sensors set the
  alarm off again every time they sign in. Run the deploy again on `main`
  (`gh workflow run deploy.yml --ref main`); when nothing else is wrong it
  changes only the rule. Run the comparison above again afterwards.
- **It succeeded.** The sensors signed in faster than the apply reached the
  rule. The first-boot wait (`sensor_first_sign_in_after_seconds`) exists to
  prevent this; raise it.

Otherwise, assume a sensor's key is in someone else's hands:

1. Look at the event: the message on the alerts topic, or CloudTrail's event
   history filtered by event name. Note the source address and time.
2. Replace the sensor PKI, which replaces every sensor and makes every old
   certificate useless at once:
   `scripts/tf.sh fleet apply -replace='module.identity.tls_private_key.ca'`
3. The role can only write under `raw/` and read sensor bundles. Check the raw
   bucket for objects written between the first event and step 2 that did not
   come from a sensor; the console's Search shows what was ingested.
4. If the address in the event is one of yours (a rebuild in progress when the
   alarm fired, for instance), nothing was stolen: the alarm clears by itself.

What these do not see: a call made to a regional AWS endpoint outside the
fleet's region is in CloudTrail but does not reach the **call** rule, and
both need a CloudTrail trail that logs management events, which this
repository does not create.

## A sensor's fingerprint changed

The Overview shows a sensor as `changed` when its fingerprint report differs
from the one it sent just after it was built (`sensor/README.md`, "The
fingerprint report"). Nobody logs in to a sensor, so nothing should change.

1. Read which items differ. `listening` with a new port, `access`, `accounts`
   or a running SSH server mean someone has a way in or is making one.
   `images` alone after a container restart should not happen (the images are
   pinned by digest) and deserves the same suspicion.
2. Rebuild that sensor ("Rebuild a sensor" above). The new one starts a new
   baseline.
3. If a tripwire alarm is also firing, follow "A tripwire fired" instead: the
   key has left the sensor and a rebuild alone does not help.

`config` or `units` changing on every sensor at the same time, right after a
deploy, would be a bug in the report, not an attack: tell whoever maintains it.

A new `kernel` on its own is not shown as `changed`. Sensors install security
updates themselves and reboot at 04:30 UTC when one needs it
(`sensor/bootstrap.sh`), so the kernel differs from the baseline until the
next rebuild. The row says so and stays `unchanged`. A kernel listed next to
another item is part of that change.

## No data from a sensor

Work down the path.

1. Console, Overview tab: which log types are missing for that sensor.
2. S3: `aws s3 ls s3://<raw>/raw/decoy/<sensor-id>/ --recursive | tail`.
   Objects arriving means the sensor is fine and the problem is ingestion.
3. Queues: a growing `deckhead-raw-<type>-dlq` means Quickwit is rejecting
   documents; read its logs on the mgmt node.
4. No objects: the sensor is not shipping. If admin SSH is off (the default)
   rebuild it. If it keeps happening, enable `admin_cidrs` and
   `admin_ssh_public_keys` for one sensor and read
   `journalctl -u deckhead-signer` and the vector container's logs.
5. One log type missing while the others arrive: a stalled container on the
   sensor. Its watchdog restarts a silent Suricata or a Vector that stopped
   reading within about half an hour (`sensor/README.md`, "Logs, rotation
   and the watchdog"). If the gap lasts longer than that, rebuild the sensor.

## Turn on the analysis of the Overview's signals

This is optional. The console lists its findings without any AI model. To
have each one explained in a sentence or two, give the console an
OpenAI-compatible API endpoint, such as a model gateway you run, and a key
made only for Deckhead. Summaries of what the console found (which include
source addresses and attacker-written text) are sent to that endpoint, so
choose one you are allowed to send that data to.

```
scripts/put-secret.sh analyst/url        # https://<api host>/v1
scripts/put-secret.sh analyst/model      # the model name
scripts/put-secret.sh analyst/api-key    # the key
make mgmt-sync
```

Reload the Overview: the Signals panel says `analysing…`, then shows a headline and a reading per
finding. If it says `analysis failed`, the line under it gives the reason (an HTTP status, a
timeout, a reply that was not JSON); the endpoint must be reachable from the mgmt node on 443.
To turn it off, delete the three parameters and run `make mgmt-sync`. Give the key a spending
limit at the endpoint. The console asks only while the Overview is open: normally one request of a
few thousand tokens every 30 minutes, and never more than one every five.

## Rotate secrets

| Secret | How |
|---|---|
| OIDC client secret | `mgmt/pocketid/bootstrap.py --rotate ...`, then `make mgmt-sync` |
| oauth2-proxy cookie secret | delete the file under `/etc/oauth2-proxy/<app>/` on the node, then `make mgmt-sync` (signs everyone out) |
| Bait seed | `terraform apply -replace=random_password.bait_seed` in core, then apply fleet. Every token changes, so earlier events no longer resolve to placements. Do this only if the seed has leaked. |
| Provider tokens (DigitalOcean, Linode, Cloudflare) | create new tokens at the provider, replace the GitHub secrets (read tokens on the repository, write tokens on the `production` environment), then revoke the old ones |
| AWS access for CI | nothing to rotate: GitHub Actions holds no AWS key, only short-lived OIDC sessions |
| Sensor PKI | `-replace` the CA in the fleet stack; replaces all sensors |

### A secret was committed or published

Do these in order. Cleaning the repository comes last, because it does not
make a leaked secret safe again.

1. **Revoke or rotate it where it is valid.** A provider token: revoke it at
   DigitalOcean, Linode or Cloudflare and create a new one. An OIDC client
   secret, the bait seed or the sensor PKI: the table above. A Pocket ID API
   key: delete it in Pocket ID.
2. **Replace the stored copy**: the GitHub secret (`gh secret set <NAME>`,
   with `--env production` for a write token) or the Parameter Store value
   (`scripts/put-secret.sh <name>`), then deploy or run `make mgmt-sync` so
   that the new value is used.
3. **Remove it from the tree** and commit. Run `make sanitized` and
   `make gitleaks`.
4. **Treat any history that was public as disclosed.** Rewriting history
   does not take back what was already fetched. If the value was a site
   value and not a credential (a domain, an address, an account id), it
   cannot be rotated: decide whether the sensors it identifies need new
   addresses (a rebuild without `reserved_ip` gives them) and add the value
   to `.sanitize-patterns` so the check catches it next time.
5. Look for use of the secret while it was exposed: the provider's audit
   log, CloudTrail, and the tripwire alarms.

## Refresh the geolocation databases

The console's Map uses two DB-IP Lite databases that `mgmt/deploy.sh` downloads
by pinned month and sha256. DB-IP publishes a new build each month and keeps
only the current and the previous one online, so bump the pin about monthly:

```
scripts/geo-db-pin.sh        # downloads this month's two files, rewrites the pin in mgmt/deploy.sh
git diff mgmt/deploy.sh      # GEO_DB_MONTH and two sha256 lines, nothing else
python3 -m pytest mgmt/tests -q -p no:cacheprovider
```

Commit and deploy (below). The node fetches the new files on that deploy and
restarts the console. A stale pin does not break anything: the installed
files stay, and the deploy log carries a warning that the download failed.
Details and the licence are in `mgmt/README.md`, "Geolocation databases".

## Refresh the vendored Suricata rules

```
git -C ../agentic-attack-detections pull
make sync-rules
python3 -m pytest sensor/tests -q -p no:cacheprovider
```

Review the diff before committing: these rules run on every sensor.

## Publish a public copy

**The working repository is never made public, and its branches are never
pushed to a public remote.** The checks in this repository look at file
contents. They do not look at git history, and every commit carries its
author's name and email address, which would identify the operator. The only
way to publish is an export of one commit, without history, into a separate
checkout. It needs your `.sanitize-patterns` file.

```
make export-check                                       # would HEAD pass? writes nothing
make export-public DEST=../deckhead-public              # a new or empty directory
make export-public DEST=../deckhead-public REPLACE=1    # refresh a checkout of the public repository
```

The export contains the committed files of one commit and no history.
`terraform/bootstrap/backend.tf` is left out (`.gitattributes` marks it
`export-ignore`), because it belongs to this deployment and would stop a new
user's first bootstrap. It runs
the sanitisation check and gitleaks on the copy and writes nothing if either
fails. It never commits or pushes: review the result and publish it yourself.
Commit in the public checkout with a neutral author identity, for example
GitHub's no-reply address for the publishing account, and check it before
the first commit:

```
git -C ../deckhead-public config user.name  "<public name>"
git -C ../deckhead-public config user.email "<id+name>@users.noreply.github.com"
```

Do not set `AWS_PLAN_ROLE_ARN` in the public repository: without it the
deploy and audit workflows skip every job, which is what a code-only copy
needs. If the working repository itself ever has to become public, rewrite
its history to a single commit with a neutral author first, and treat that
as a one-way step that needs the owner's decision.
[../../CONTRIBUTING.md](../../CONTRIBUTING.md) has the details.

## Tear down

Removing Deckhead completely. Order matters: switch off CI, then the fleet,
then core, then bootstrap. [../getting-started.md](../getting-started.md),
stage 12, has the full sequence including DNS, the identity provider and
GitHub; the essentials are:

```
gh variable delete AWS_PLAN_ROLE_ARN       # or the Monday run recreates things
scripts/tf.sh fleet init && scripts/tf.sh fleet destroy
DECKHEAD_SENSORS='{}' make fleet-audit     # with read credentials: nothing left billed?
scripts/tf.sh core init && scripts/tf.sh core destroy
```

Terraform does not delete a bucket that still holds objects, so the core
destroy stops at the buckets until they are emptied. The raw bucket has
Object Lock: its objects cannot be removed until the retention period (30
days by default) has passed for each, except by an account administrator
using an explicit governance bypass. Destroy everything else and leave the
bucket until it can be emptied, or remove it from state and delete it later.

The core destroy also leaves a final snapshot of the mgmt node's data volume
(`final_snapshot = true` on the volume). It is in no Terraform state and is
billed until it is deleted:

```
aws ec2 describe-snapshots --owner-ids self \
  --query 'Snapshots[].[SnapshotId,StartTime,VolumeSize,Description]' --output table
aws ec2 delete-snapshot --snapshot-id <id>
```

Bootstrap goes last (`terraform/bootstrap/README.md`, "Rollback and
destroy").

To take only the sensors down and keep the data and console, apply an empty
`sensors` map from an operator machine instead.
