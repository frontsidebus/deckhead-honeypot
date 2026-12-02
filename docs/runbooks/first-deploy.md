# First deploy

From an empty AWS account and empty provider projects to a working fleet.
Allow an hour. Steps 1 to 5 are done once from an operator machine with admin
credentials for the lab account; after that CI does the work.

You need: `terraform` >= 1.9, `aws` v2, `gh`, `jq`, `python3`, a DigitalOcean
token (and a Linode token if any sensor is on Linode), and admin access to the
existing Pocket ID.

## 1. Bootstrap (state bucket and CI roles)

```
scripts/bootstrap.sh up
```

It checks your tools and AWS identity, writes `terraform.tfvars` (looking up
the repo's OIDC subject prefix and whether the account already has a GitHub
OIDC provider), shows the plan, and asks before applying. It then moves the
stack's own state into the new bucket and writes `backend.hcl` for the core,
fleet and zone stacks. It is safe to re-run. Commit
`terraform/bootstrap/backend.tf` afterwards.

`scripts/bootstrap.sh help` lists the individual steps; the manual
equivalent is in `terraform/bootstrap/README.md`.

## 2. Core (buckets, queues, mgmt node)

```
cd terraform/stacks/core
cp terraform.tfvars.example terraform.tfvars   # zone, id_host, letsencrypt_email
make -C ../../.. apply-core
make -C ../../.. dns
```

`sensor_ids` can stay empty for now. The `deckhead-raw-<type>-silent` alarms
go to ALARM a few hours after this apply and stay there until sensors ship;
that is expected before step 6.

## 3. DNS

If the zone is on Cloudflare (`docs/runbooks/dns-migration.md`), set
`cloudflare_zone_id` in core's tfvars, export `CLOUDFLARE_API_TOKEN` and run
`make apply-core` again: the records are created for you.

Otherwise create the A records printed by `make dns` by hand. They point at an
Elastic IP, so this is done once.

Either way, wait until they resolve before step 5.

## 4. Pocket ID clients

Run from the operator machine (the mgmt node cannot write parameters). Get a
temporary API key the same way walter's bootstrap does: add `STATIC_API_KEY`
to Pocket ID's environment, restart it, and remove it again afterwards.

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

## 5. Bring up the mgmt node

```
make mgmt-sync
```

The first sync at boot exits non-zero because the secrets and DNS were not
there yet; that is expected. This run should end with every check passing.
Open `https://deckhead.<zone>`: you should be sent to Pocket ID and land on an
empty console.

## 6. Fleet

```
cd terraform/stacks/fleet
cp terraform.tfvars.example terraform.tfvars    # choose sensors
export DIGITALOCEAN_TOKEN=...     # and LINODE_TOKEN=... if any sensor is on Linode
make -C ../../.. apply-fleet
terraform output -raw core_sensor_ids_tfvars
```

Paste that last value into core's `terraform.tfvars`, then
`make apply-core && make mgmt-sync` so the console knows the sensor ids.

A sensor takes about five minutes to boot, build the decoy and start shipping.
Check from outside: `curl -s http://<sensor-ip>/robots.txt`, then look for the
request in the console a couple of minutes later.

## 7. Hand over to CI

The deploy workflow applies with `-auto-approve` once a merge to `main` is
approved, so do all of this before switching it on.

In the GitHub repo create environment `production` with yourself as a
required reviewer and `main` as the only deployment branch, then set the
values below. `scripts/bootstrap.sh github` sets only the first and third
rows; the rest are set by hand (`gh variable set`, `gh secret set`, or the
repository settings).

| Kind | Name | Value |
|---|---|---|
| variable | `AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, `TF_STATE_BUCKET` | set by `scripts/bootstrap.sh github` |
| variable | `DECKHEAD_SENSORS` | the `sensors` map as JSON, the same sensors as the fleet's `terraform.tfvars` |
| secret | `TF_STATE_KMS_KEY_ARN` | set by `scripts/bootstrap.sh github` |
| secret | `DECKHEAD_ZONE`, `DECKHEAD_ID_HOST`, `DECKHEAD_LETSENCRYPT_EMAIL` | site values |
| secret | `DECKHEAD_ALARM_EMAIL` | optional. Unset means no email subscription, the same as leaving `alarm_email` out locally |
| secret | `DECKHEAD_FORBIDDEN_REGEX` | the lines of `.sanitize-patterns` joined with `\|` |
| secret | `DIGITALOCEAN_TOKEN_READ` | read-only token, used by plans |
| environment secret | `DIGITALOCEAN_TOKEN` | read-write token, on `production` only |
| secret, environment secret | `LINODE_TOKEN_READ`, `LINODE_TOKEN` | the same pair for Linode. Only needed when `DECKHEAD_SENSORS` has a Linode sensor |
| secret | `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_API_TOKEN_READ` | zone id and a DNS:Read token for that zone (only if the zone is on Cloudflare) |
| environment secret | `CLOUDFLARE_API_TOKEN` | DNS:Edit token for that zone, on `production` only |

Three things to get right:

- **`DECKHEAD_SENSORS` is the fleet in CI.** CI does not read your
  `terraform.tfvars`. A sensor missing from the variable is destroyed by the
  next apply, and one only in the variable is created. Set it to the map you
  applied in step 6 and change both together from then on, or stop applying
  the fleet locally. The workflow refuses to plan or apply when the variable
  is unset, is not valid JSON or is an empty map; it cannot tell that a
  sensor is missing from it, so read the plan summary before approving.
- **Cloudflare tokens for CI must not have a client IP allow list.** GitHub's
  runners come from addresses that change; a token restricted to your own
  address works from your machine and is refused in CI. Create separate
  tokens for CI, limited to the one zone instead.
- **Order.** Set everything else, then run `scripts/bootstrap.sh github`: the
  plan role variable is what switches the deploy workflow on.

Check before and after:

```
make ci-preflight
scripts/bootstrap.sh status
```

`make ci-preflight` asks GitHub which names exist and lists what is missing.
It reads no secret (GitHub does not give them back) and prints no value.
Before `scripts/bootstrap.sh github` it should report only the four names
that command sets; afterwards, nothing. The workflow runs the same check as
the first step of the plan and apply jobs, so a half-finished hand-over fails
there with the missing names instead of part-way through a plan.

## What has run for real

The first deployment (2026-11-22) exercised bootstrap, the zone stack, core,
the mgmt node's first boot and deploy, certificate issuance, the Pocket ID
script against v2.16.0, and sign-in to both sites. Fixes from that run are in
the history.

## Checked offline only

These have passed tests on mocks or in containers but have never run for
real. Expect the first fixes here.

- **CI role permissions.** Written from knowledge of what the providers call.
  A missing action shows up as an access-denied on the first CI plan or
  apply; the apply role can decode the message. Fix in
  `terraform/bootstrap/ci_policies.tf` and re-apply bootstrap by hand.
- **Sensor first boot** on both providers: the Docker install, moving or
  disabling sshd on Ubuntu 24.04, and whether each provider's cloud firewall
  behaves as assumed for default-deny egress.
- **Quickwit reading from SQS.** The sources were created on the real node
  and Quickwit is healthy, but no event has arrived yet: that needs a sensor.
