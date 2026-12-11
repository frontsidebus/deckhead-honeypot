---
name: deckhead-operate
description: Runs day-to-day operation of a deployed Deckhead stack - health checks, reading alarms, rebuilding sensors, deploying changes and working through common failures. Use when the user asks whether Deckhead is healthy, why an alarm or workflow failed, why a sensor sends no data, or how to rebuild, rotate or redeploy something.
---

# Operate a Deckhead deployment

The reference is `docs/runbooks/operations.md`; `docs/faq.md` has common
questions. Find the runbook section for the problem and follow it. This skill
gives the order to look in and the points where you must stop and ask.

`AGENTS.md`, "Safety rules", applies in full. In particular: looking is free,
changing is not. Everything in section 1 is read-only. Everything in sections
3 to 5 needs the plan shown and an explicit yes. Never connect to a sensor.

## 1. Health check (read-only)

Run these in order and report each result in one line. Stop at the first
failure and go to section 2.

```
scripts/bootstrap.sh status --no-banner      # state in the bucket, workflow on, reviewer required
make ci-preflight                            # GitHub variables and secrets, by name only
gh run list --workflow deploy.yml --limit 5
gh run list --workflow fleet-audit.yml --limit 5
make sensors                                 # id, provider, address, size
aws cloudwatch describe-alarms --alarm-name-prefix deckhead --state-value ALARM \
  --query 'MetricAlarms[].AlarmName' --output text
scripts/mgmt-sync.sh --dry-run               # finds the mgmt node; sends nothing
```

Use the region of the core stack for `aws` (the repository variable
`DECKHEAD_AWS_REGION`, or `us-east-1`). For a by-hand audit of billed
machines, with a read token per provider in use:

```
DECKHEAD_SENSORS="$(gh variable list --json name,value -q '.[] | select(.name=="DECKHEAD_SENSORS") | .value')" make fleet-audit
```

Exit 0 and `fleet-audit: ok` is healthy. Exit 1 is a finding. Exit 2 means it
could not look (a missing token, an API error): that is not "healthy".
`make fleet-audit` by hand does not wait for a deploy and looks once, so do
not run it while a deploy run is in progress.

The scheduled `fleet-audit` run is different: it waits up to 20 minutes for a
deploy in progress and checks a finding a second time after a minute. A run
that failed with exit 2 and `a deploy is still running after ...; the audit
did not look` found nothing; look at the deploy run instead.

You cannot see the console: it is behind sign-in. Ask the user to open the
Overview tab and tell you whether any sensor or log type is marked `stale` or
`changed`. Do not ask for a cookie, session or password.

Two things only a person can keep true, worth reminding them of:

- The scheduled deploy (Mondays) must be approved. It rebuilds the sensors
  and renews their certificates. Certificates last 90 days and renew only
  in their last 30, so the fleet has to be applied at least every 30 days
  or a sensor can lose access.
- GitHub may switch off scheduled workflows in a public repository that has
  had no activity for 60 days. If the last scheduled run is old, say so. This
  behaviour is from GitHub's documentation and was not tested here.

## 2. Read an alarm or a failure

| Signal | Means | Runbook section |
|---|---|---|
| `deckhead-raw-<type>-silent` | Nothing of that log type arrived fleet-wide for hours. Expected before the first sensor ships. | "No data from a sensor" |
| `deckhead-raw-<type>-queue-age` | Objects arrive but Quickwit is not ingesting. | "No data from a sensor", "Look at the mgmt node" |
| `deckhead-raw-<type>-dlq-depth` | Quickwit rejected objects of that type. | same |
| `deckhead-raw-bucket-size` | The raw bucket is growing fast: junk flooding. | "Alarms" |
| `deckhead-sensor-credentials-call`, `-origin` | A sensor's credentials were used as a sensor never uses them. Treat as a stolen key. | "A tripwire fired" |
| Overview shows a sensor `changed` | Its fingerprint differs from first boot. | "A sensor's fingerprint changed" |
| `fleet-audit` run failed | A machine is billed and unused, or a sensor has none. | "Leftover droplets" |
| `deploy` run failed in preflight | A variable or secret is missing; the log names it. | `docs/runbooks/first-deploy.md`, step 7 |
| `deploy` run denied by AWS | The CI role lacks a permission. | `terraform/bootstrap/README.md`, "Verify" |

For a failed workflow run: `gh run view <id> --log-failed`. Read it, name the
cause, and stop. A fix to `terraform/bootstrap/` is applied by a person with
admin credentials, never by CI.

A tripwire alarm is a security incident. Tell the user immediately, in plain
words, before doing anything else, and follow the runbook section in order.

## 3. Rebuild a sensor

Sensors are replaced, not repaired. Anything odd on one is a reason to
rebuild it. Attack history is in S3, not on the sensor, so a rebuild loses at
most about a minute of unshipped events. Commands, one sensor at a time:

```
scripts/tf.sh fleet apply -replace='module.sensor_digitalocean["<id>"].digitalocean_droplet.this'
scripts/tf.sh fleet apply -replace='module.sensor_linode["<id>"].random_id.generation'
scripts/tf.sh fleet apply -replace='module.sensor_aws["<id>"].aws_instance.this[0]'
```

With `reserved_ip = true` the Linode address is `.linode_instance.fixed[0]`
and the AWS one `.aws_instance.fixed[0]`, and the sensor is dark for a few
minutes. `scripts/tf.sh fleet state list` gives exact addresses.

Do it as a saved plan so the user sees it first: `scripts/tf.sh fleet init`,
`scripts/tf.sh fleet plan -replace='...' -out=tfplan`, then
`terraform -chdir=terraform/stacks/fleet show -no-color tfplan | scripts/plan-summary.sh fleet`,
wait for yes, `scripts/tf.sh fleet apply tfplan`, delete
`terraform/stacks/fleet/tfplan`. The plan must replace that one sensor and
nothing else. A local apply uses the local `terraform.tfvars`: if its
`sensors` differ from `DECKHEAD_SENSORS`, the plan shows sensors being
created or destroyed. Stop and reconcile; do not apply.

A rebuilt sensor without a reserved address comes back with a new one, and
the console shows `not learned yet` for a while. That is normal.

## 4. Deploy a change

Merge to `main`; the deploy workflow plans, a reviewer reads the plan summary
on the run and approves `production`, and the job applies core, applies the
fleet and syncs the mgmt node. Do not approve for the user. Before merging,
tell them if the change replaces every sensor (anything under `sensor/`,
`apps/decoy/`, `lib/`) or needs a hand-applied bootstrap
(`terraform/bootstrap/`).

To push only the mgmt bundle or a changed secret to the node: `make mgmt-sync`
after a yes. It restarts services on the node and must end with status
`Success`; otherwise read the journal tail it prints and stop.

## 5. Other routine work

Each is a section of the operations runbook. Read it, show what will change,
get a yes.

| Task | Section | Note |
|---|---|---|
| Rotate a secret | "Rotate secrets" | Values go through `scripts/put-secret.sh`, typed by the user. Rotating the bait seed or the sensor CA replaces every sensor. |
| Refresh geolocation data | "Refresh the geolocation databases" | `scripts/geo-db-pin.sh`, then tests, then a normal deploy. |
| Refresh Suricata rules | "Refresh the vendored Suricata rules" | Changes the sensor bundle: replaces every sensor. |
| Turn on the Overview analysis | "Turn on the analysis of the Overview's signals" | Sends finding summaries to an endpoint the user names. Their decision. |
| Look at the mgmt node | "Look at the mgmt node" | Through AWS SSM only; give the user the commands. Open a session yourself only if they ask. |

## 6. What not to do

- Do not SSH to a sensor, and do not turn on `admin_cidrs` to make that
  possible. The runbook describes it as a last resort for a person; if the
  user decides on it, make only the configuration change they ask for.
- Do not clear an alarm, delete a queue message, empty a bucket or bypass
  Object Lock to make a symptom go away.
- Do not re-run a failed apply with `-lock=false`, `-auto-approve`,
  `-target` beyond what the runbook gives, or `-refresh=false`.
- Do not apply an empty `sensors` map. That is a teardown: use
  `deckhead-teardown`.
