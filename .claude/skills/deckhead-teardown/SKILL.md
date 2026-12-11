---
name: deckhead-teardown
description: Destroys a Deckhead deployment in the safe order (CI off, fleet, core, leftovers, bootstrap) and checks every provider for anything still being billed. Use when the user wants to shut down, decommission, delete or stop paying for a Deckhead installation, or to remove its last sensor.
---

# Tear down a Deckhead deployment

Reference: `docs/runbooks/operations.md` ("Tear down", "Leftover droplets"),
`terraform/stacks/core/README.md` ("Destroy cautions") and
`terraform/bootstrap/README.md` ("Rollback and destroy"). Read all three
before starting.

This is the most destructive thing an agent can do here. `AGENTS.md`, "Safety
rules", applies in full, and in addition:

- Get a separate, explicit yes for each numbered step below, after showing
  what that step destroys. A general "tear it all down" is not enough.
- Never bypass a guard to finish. `prevent_destroy`, S3 Object Lock and a
  bucket that refuses to be deleted are working as designed. Report them and
  stop; a person decides and runs any bypass.
- Use only saved plans (`plan -destroy -out=tfplan`, then `apply tfplan`).
  Never `destroy -auto-approve`.
- Be honest at the end: you can list what you checked, not prove that nothing
  is billed. The user confirms on each provider's billing page.

## 0. Before anything is destroyed

Confirm with the user, in plain words:

- Which AWS account and which GitHub repository. Run
  `scripts/bootstrap.sh check --no-banner` and have them confirm the account
  it prints.
- All sensors, the console and the index go. Attack data in the raw bucket
  cannot be deleted for `raw_lock_days` (30 by default) after each object was
  written, so that bucket outlives the teardown and is billed for storage
  until then, unless an account admin chooses to bypass the lock.
- Whether they want a copy of anything first (a daily report, raw objects).
- Whether to remove the bootstrap stack too (step 6). Keep it if Deckhead
  will be deployed again in this account.

Run `make sensors` and note every provider and every AWS region that has a
sensor, so the end can be checked against it.

## 1. Switch CI off

Otherwise the weekly scheduled deploy would plan to build everything again.
Both workflows skip every job when the repository variable
`AWS_PLAN_ROLE_ARN` is not set:

```
gh run list --workflow deploy.yml --limit 3     # nothing may be in progress or waiting
gh variable delete AWS_PLAN_ROLE_ARN            # after a yes
scripts/bootstrap.sh status --no-banner         # must say: deploy workflow is off
```

If a run is waiting for approval, the user rejects it first.

## 2. Destroy the fleet

Needs operator AWS credentials and the tokens of every provider that has a
sensor (`DIGITALOCEAN_TOKEN`, `LINODE_TOKEN`), exported by the user.

```
scripts/tf.sh fleet init
scripts/tf.sh fleet plan -destroy -out=tfplan
terraform -chdir=terraform/stacks/fleet show -no-color tfplan | scripts/plan-summary.sh fleet
# show the summary, wait for yes
scripts/tf.sh fleet apply tfplan
rm -f terraform/stacks/fleet/tfplan
scripts/tf.sh fleet state list        # must print nothing
```

If the apply fails part-way, fix the cause and plan again. Never remove
anything from state to make the list empty.

## 3. Check every provider for leftover machines

With an empty sensor map the audit reports every machine tagged `deckhead` as
`UNKNOWN`, which is exactly what is wanted here. Set a read token for every
provider that ever had a sensor, and name every AWS region that had one:

```
DECKHEAD_SENSORS='{}' DECKHEAD_AWS_REGIONS='<region>,<region>' make fleet-audit
```

- It must end `fleet-audit: ok`.
- A line `<Provider> skipped` means that provider was not looked at. For a
  provider that had sensors that is a failed check: set its token
  (`AWS_PROFILE` for AWS) and run it again.
- A note about reserved or Elastic IP addresses assigned to nothing means an
  address is still billed. DigitalOcean's carry no tag, so the user checks
  whose they are.
- `UNKNOWN` machines are in no Terraform state. The user destroys them in the
  provider's control panel. Do not delete them through an API yourself.

## 4. Destroy core

If core manages DNS on Cloudflare, the user exports `CLOUDFLARE_API_TOKEN`
first; the plan then removes Deckhead's records. Otherwise the user deletes
the two A records at their DNS host afterwards. The `zone` stack is not part
of this: it holds records that are not Deckhead's and has `prevent_destroy`.
Leave it alone.

Use the commands of step 2 with `core` in place of `fleet`. Here
`scripts/tf.sh core state list` shows what is left.

Expect this apply to stop at the S3 buckets. No bucket sets `force_destroy`,
S3 refuses to delete a bucket that holds any object version, and the raw
bucket's versions are locked. That is the intended behaviour. Report which
buckets remain and stop. The choices belong to the user and are described in
"Destroy cautions": wait out the retention and then empty and destroy, or
have an account admin delete the versions with an explicit governance
bypass. Either is run by a person, and so is emptying the other buckets.

## 5. Things Terraform does not know about

List each, then remove it only after a yes.

- **A final snapshot of the mgmt data volume.** Destroying the volume takes
  one, and snapshots are billed.
  `aws ec2 describe-snapshots --owner-ids self --query 'Snapshots[].[SnapshotId,StartTime,VolumeSize,Description]' --output table`
- **SSM parameters written by hand** (sign-in client secrets, the optional
  analysis endpoint). Names only, never values:
  `aws ssm get-parameters-by-path --path /deckhead --recursive --query 'Parameters[].Name' --output text`
  Delete with `aws ssm delete-parameter --name <name>`.
- **Pocket ID**: the clients `deckhead-console` and `deckhead-grafana` and
  the two groups. The user removes them in Pocket ID.
- **GitHub**: the remaining variables and secrets (`make ci-preflight` lists
  the names) and the `production` environment. The user removes them.
- **Provider tokens**: the user revokes the DigitalOcean, Linode and
  Cloudflare tokens made for Deckhead at each provider.

## 6. Bootstrap (optional, last)

Only when fleet and core are gone and their state is no longer needed. The
state bucket has `prevent_destroy` and holds old state versions containing
secrets. The procedure in `terraform/bootstrap/README.md`, "Rollback and
destroy", involves moving state back to a local file, emptying every object
version by hand and removing a guard from the code. The user does this
themselves; walk them through it, and do not edit the guard or run the
deletes for them. The edit that removes `prevent_destroy` is never committed.

## 7. Final check and report

For the core region and every region that had a sensor:

```
aws resourcegroupstaggingapi get-resources --region <region> \
  --tag-filters Key=Project,Values=deckhead --query 'ResourceTagMappingList[].ResourceARN' --output text
```

It can keep showing a resource for a while after deletion and does not see
untagged things such as snapshots, so it is a list to check, not proof. Its
output names the account: do not copy it into any file.

Then tell the user, as a list:

1. What was destroyed.
2. What still exists and still costs money, and why (the raw bucket until
   its lock expires, any other bucket not emptied, the snapshot, the state
   bucket and key if bootstrap was kept).
3. What they must do themselves, with a date where there is one.
4. To look at each provider's billing page in a day or two. That, not this
   skill, is the confirmation that nothing is billed.
