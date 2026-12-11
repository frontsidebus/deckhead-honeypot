---
name: deckhead-add-sensor
description: Adds, removes, resizes or moves a Deckhead sensor on DigitalOcean, Linode or AWS, and warns about which changes replace running sensors. Use when the user wants to change which sensors exist, where they are, their size or whether they keep a fixed address.
---

# Change the sensors of a Deckhead fleet

The reference is `docs/runbooks/operations.md` ("Add, remove or move a
sensor", "Rebuild a sensor", "Leftover droplets") and `docs/providers/README.md`.
Read the section for the task first. `AGENTS.md`, "Safety rules", applies in
full: every change here creates or destroys billed machines, so show the plan
and wait for an explicit yes. AWS and Linode sensors have passed only
mock-provider tests: say so when the user adds one.

## 1. Find out where the fleet is managed

The fleet is the `sensors` map. It lives in two places and whichever is
applied last decides which sensors exist:

- in CI, the repository variable `DECKHEAD_SENSORS` (JSON);
- locally, `sensors` in `terraform/stacks/fleet/terraform.tfvars` (HCL).

Run `scripts/bootstrap.sh status --no-banner`. If it says the deploy workflow
is switched on, CI is the fleet: change `DECKHEAD_SENSORS`, and keep any local
tfvars in step. Otherwise change the tfvars and apply locally.

Read the current map before editing it:

```
gh variable list --json name,value -q '.[] | select(.name=="DECKHEAD_SENSORS") | .value' | jq .
make sensors        # what exists now: id, provider, address, size
```

## 2. The entry

```
"<id>" = { provider = "...", region = "...", size = "...", reserved_ip = false }
```

| | DigitalOcean | Linode | AWS |
|---|---|---|---|
| `provider` | `digitalocean` | `linode` | `aws` |
| id | `do-<region>-<nn>` | `li-<region>-<nn>`, at most 23 characters | `aws-<region>-<nn>` |
| `region` | such as `nyc3` | such as `us-east` | a region name such as `us-east-1`, not a zone |
| `size` left out | cheapest size with about 2 GB the region offers at creation | `g6-standard-1` | `t3.small` |
| `size` set | a droplet size slug | a Linode plan | an x86-64 instance type; Arm types are refused |
| `reserved_ip = true` | address kept, no gap | address kept, sensor dark a few minutes per rebuild | Elastic IP, sensor dark a few minutes per rebuild |
| Credentials | `DIGITALOCEAN_TOKEN` | `LINODE_TOKEN` | the AWS credentials or CI roles already in use; no token |

Ids are lowercase `[a-z0-9-]`, end in two digits and are at most 32
characters. `terraform/stacks/fleet/variables.tf` has the validations; a plan
fails with a clear message when one is broken.

## 3. Add a sensor

1. AWS only, and only for a region other than the core region: the CI apply
   role must be allowed that region. Add it to `sensor_regions` in
   `terraform/bootstrap/terraform.tfvars`; a person with admin credentials
   then runs `scripts/bootstrap.sh apply`. An installation set up before AWS
   sensors existed needs that apply once in any case, for the
   `deckhead-gha-apply-sensors` policy. `make ci-preflight` prints a note
   about this but cannot check it.
2. Add the entry to the map. Change nothing else in it.
3. Provider secrets: the first DigitalOcean or Linode sensor needs that
   provider's token pair in GitHub (`docs/configuration.md`). The user sets
   them. `make ci-preflight` must then report nothing missing.
4. Deploy (section 7) and read the plan: it must show the new sensor's
   resources and no change to any other sensor.
5. Locally only: put the output of
   `scripts/tf.sh fleet output -raw core_sensor_ids_tfvars` into core's
   tfvars, apply core and run `make mgmt-sync`. CI does this itself.

## 4. Remove a sensor

Delete its entry and deploy. Tell the user first:

- The machine is destroyed and its access is revoked at once.
- Its data stays in S3 and stays searchable.
- A reserved address is released; the same address cannot be got back.
- The deploy workflow refuses an empty map. Removing the last sensor is a
  teardown: use the `deckhead-teardown` skill.

Afterwards run the audit (section 8).

## 5. Resize a sensor

A running sensor is never resized, on any provider. Changing `size` only
affects the next machine built for that sensor. So: change `size`, deploy
(the plan should show no machine change), then replace that one sensor by
hand with operator credentials after a yes:

```
# DigitalOcean
scripts/tf.sh fleet apply -replace='module.sensor_digitalocean["<id>"].digitalocean_droplet.this'
# Linode (with reserved_ip = true use .linode_instance.fixed[0] instead)
scripts/tf.sh fleet apply -replace='module.sensor_linode["<id>"].random_id.generation'
# AWS (with reserved_ip = true use .aws_instance.fixed[0] instead)
scripts/tf.sh fleet apply -replace='module.sensor_aws["<id>"].aws_instance.this[0]'
```

Show the plan first: run `plan` with the same `-replace` and `-out=tfplan`,
then continue as in section 7. Or wait: the weekly scheduled deploy rebuilds
every sensor and the new size takes effect then.

## 6. Move a sensor, or change its address behaviour

- Another region: the id contains the region, so remove the sensor and add
  one with a new id. The old one's data stays under the old id.
- Turning `reserved_ip` on or off replaces that sensor once. Read the plan.
- Without `reserved_ip`, every rebuild gives a new address. That is normal.

## 7. Deploy the change

Through CI (the normal path):

```
gh variable set DECKHEAD_SENSORS --body "$(jq -c . <file with the new map>)"   # after a yes
gh workflow run deploy.yml --ref main
```

Validate the JSON with `jq -e 'type=="object" and length>0'` before setting
it. The run plans, then waits for a reviewer on the `production` environment.
The reviewer must read the plan summary on the run before approving: the
apply uses `-auto-approve`, and a sensor missing from the variable is
destroyed. Do not approve on the user's behalf.

Locally: edit the tfvars, then `scripts/tf.sh fleet init`,
`scripts/tf.sh fleet plan -out=tfplan`, summarise with
`terraform -chdir=terraform/stacks/fleet show -no-color tfplan | scripts/plan-summary.sh fleet`,
confirm, `scripts/tf.sh fleet apply tfplan`, delete `tfplan`.

## 8. Check afterwards

```
make sensors
DECKHEAD_SENSORS='<the new map as JSON>' make fleet-audit
```

The audit needs a read token for each provider in use (`DIGITALOCEAN_TOKEN`,
`LINODE_TOKEN`, `AWS_PROFILE`). It must end `fleet-audit: ok`. `LEFTOVER`,
`UNKNOWN` or `MISSING` lines mean a machine is billed and unused or a sensor
has none: follow "Leftover droplets" in the operations runbook and stop. To
find an AWS machine in a region that no longer has a sensor, name the region
in `DECKHEAD_AWS_REGIONS`.

A new sensor ships events about five minutes after it is created. The user
checks the console's Overview. Never connect to the sensor.

## Changes that replace every sensor

Warn before any of these, and get a yes that names the consequence:

- Any edit under `sensor/`, `apps/decoy/` or `lib/` (the sensor bundle), or to
  `terraform/modules/sensor-cloudinit`: all sensors, next deploy.
- Replacing the sensor CA (`module.identity.tls_private_key.ca`) or the bait
  seed: all sensors.
- Changing `aws_sensor_vpc_cidr`: the sensor VPC and every AWS sensor.
- Setting `rebuild_every_days = 0`: one last rebuild of all sensors.

Replacement is create-before-destroy except for Linode and AWS sensors with
`reserved_ip = true`, which are dark for a few minutes.
