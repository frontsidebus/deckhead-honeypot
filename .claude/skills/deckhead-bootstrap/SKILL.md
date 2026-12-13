---
name: deckhead-bootstrap
description: Deploys the whole Deckhead stack for the first time, from an empty AWS account to a working honeypot fleet, console and CI hand-over. Use when the user asks to set up, install, bootstrap or "deploy now" a new Deckhead installation.
---

# First deployment of Deckhead

The authoritative steps are `docs/getting-started.md` and
`docs/runbooks/first-deploy.md`. Read both first and follow them. This skill
adds the order of work for an agent, the questions to ask and the points where
you must stop. If a guide and a script disagree, the script wins: say so.

Allow about an hour plus DNS waiting time. Everything here creates billed
resources; costs are in `docs/overview.md`. Do not quote a price as a fact.

## Rules

- `AGENTS.md`, "Safety rules", applies in full.
- Before every apply: show the plan summary, name what is created, wait for
  an explicit yes. One yes covers one plan.
- Never take a secret in the conversation. The user exports provider tokens in
  the shell that starts the harness, or runs the secret-handling command
  themselves. Test presence without printing: `[[ -n ${NAME:-} ]] && echo set`.
- Site values (zone, hosts, email addresses, account id) go only into
  git-ignored `terraform.tfvars` files and GitHub secrets.
- If a step fails, stop and report. Every step can be re-run after a fix.

## 1. Interview

Ask for these before running anything, and repeat the answers back.

| Ask | Notes |
|---|---|
| A dedicated AWS account and admin credentials for it | An account that holds nothing else. |
| AWS region | Default `us-east-1`. One region for bootstrap, state and core. |
| The DNS zone | The user must be able to create records in it. |
| The Pocket ID host (`id_host`) | An existing Pocket ID (the OIDC sign-in service). Deckhead does not deploy one; the user needs admin access to it. |
| Email for Let's Encrypt | Required, for certificates. |
| Email for alarms (`alarm_email`) | Optional. Without it alarms are raised and nobody is emailed. |
| Is the zone on Cloudflare? | If yes, core creates the DNS records; otherwise the user creates two A records. |
| Which sensors: provider, region, how many | Tokens and scopes: `docs/providers/README.md`. |
| The GitHub repository as `owner/name`, its visibility and the GitHub plan | You pass it as `--repo` to every `scripts/bootstrap.sh` call. Deploy from a private repository: deploy logs contain sensor addresses, the mgmt address and the account id. Required reviewers on a private repository need GitHub Enterprise by GitHub's documentation; without them, step 9 is not done (`docs/getting-started.md`, stage 1). |

Tell the user plainly: AWS and Linode sensors have passed only mock-provider
tests and have not run against a real account, so expect first-run fixes.
Sensor ids are `do-<region>-<nn>`, `li-<region>-<nn>` (at most 23 characters)
or `aws-<region>-<nn>`, for example `do-nyc3-01` and `aws-us-east-1-01`.

## 2. Prerequisites

Needed: `terraform` 1.9 or newer, `aws` v2, `gh`, `jq`, `python3`. Do not
install anything without asking.
`scripts/bootstrap.sh check --no-banner --repo <owner/name from the interview>`
checks most of them and changes nothing. It prints the AWS account and
caller, and a `GitHub repository` line: the user confirms that both are the
intended ones before you go on. Always pass `--repo`. A checkout with two
GitHub remotes (the original and the user's own) can otherwise resolve to
the wrong repository, and the CI roles would then trust that one.

## 3. Bootstrap: state bucket and CI roles

`scripts/bootstrap.sh` asks for confirmation on a terminal and refuses to run
without one unless given `--yes`. Preferred: the user runs
`scripts/bootstrap.sh up --repo <owner/name>` in their own terminal (add
`--region R` for a region other than `us-east-1`). Otherwise:

```
scripts/bootstrap.sh plan --no-banner --repo <owner/name>   # writes terraform.tfvars, shows the plan
# show the plan, wait for yes
scripts/bootstrap.sh up --yes --no-banner --repo <owner/name>
scripts/bootstrap.sh status --no-banner --repo <owner/name>
```

If a command stops with `terraform/bootstrap/backend.tf exists but
backend.hcl does not, so the state bucket is not known` (it ends with
`nothing was changed`), ask the user which case this is. The public copy does
not ship `backend.tf` (`.gitattributes` marks it `export-ignore`); a direct
clone of a deployed repository does.

- The account has never been bootstrapped: the file came with the clone and
  belongs to another deployment. Tell the user, and after a yes delete that
  one file and run the command again; the migrate step writes it back.
- The repository is already bootstrapped and this is a second checkout: copy
  `terraform/bootstrap/backend.hcl.example` to `backend.hcl` and have the
  user fill it in. Do not delete anything.

Afterwards `git status --short terraform/bootstrap/` shows `backend.tf` as
new if the copy did not already track it; it then belongs in the user's next
commit (`git add terraform/bootstrap/backend.tf`). If it prints nothing, the file was already tracked and is unchanged. Only when an AWS sensor is planned outside the bootstrap
region: add that region to `sensor_regions` in
`terraform/bootstrap/terraform.tfvars`, then plan, confirm and
`scripts/bootstrap.sh apply`.

## 4. Core: buckets, queues, mgmt node

Copy `terraform/stacks/core/terraform.tfvars.example` to `terraform.tfvars`
and set `zone`, `id_host`, `letsencrypt_email` (and `region`, `alarm_email` if
given). Leave `sensor_ids` out for now. Then apply with this pattern, which
every later apply in this skill uses:

```
scripts/tf.sh core init
scripts/tf.sh core plan -out=tfplan
terraform -chdir=terraform/stacks/core show -no-color tfplan | scripts/plan-summary.sh core
# show the summary, wait for yes
scripts/tf.sh core apply tfplan
rm -f terraform/stacks/core/tfplan
```

The `deckhead-raw-<type>-silent` alarms go to ALARM a few hours later and
stay there until sensors ship. That is expected.

## 5. DNS

`make dns` prints the records the mgmt node needs. Creating them changes
public DNS: confirm first.

- Cloudflare: set `cloudflare_zone_id` in core's tfvars, the user exports
  `CLOUDFLARE_API_TOKEN`, run `make cf-token-check`, then plan and apply core
  again. Moving a zone to Cloudflare (`docs/runbooks/dns-migration.md`) is a
  separate decision and not part of this skill.
- Otherwise the user creates the records at their DNS host.

Wait until both names resolve to the printed address (`dig +short <name>`).

## 6. Sign-in clients

This needs a Pocket ID API key, so the user runs it, following the Pocket ID
step of `docs/runbooks/first-deploy.md`. Show them what it will do first; this
form makes no API or AWS call:

```
python3 mgmt/pocketid/bootstrap.py --print-only \
  --id-host <id_host> --console-host <console host> --grafana-host <grafana host>
```

The user then adds themselves to the groups `deckhead-console` and
`deckhead-grafana` in Pocket ID.

## 7. Bring up the mgmt node

After a yes, `make mgmt-sync` (it deploys to the node;
`scripts/mgmt-sync.sh --dry-run` shows what it would send). It must end with
status `Success`; otherwise read the journal tail it prints and stop. The user
then opens the console host in a browser: they should be sent to sign in and
land on an empty console.

## 8. Fleet

Copy `terraform/stacks/fleet/terraform.tfvars.example` to `terraform.tfvars`.
Set `core_state_bucket` (the `bucket` line of
`terraform/stacks/fleet/backend.hcl`) and the `sensors` map from the
interview; leave `admin_cidrs` and `admin_ssh_public_keys` empty. The user
exports `DIGITALOCEAN_TOKEN` and/or `LINODE_TOKEN` for the providers in use;
AWS sensors use the AWS credentials already in use. Apply the `fleet` stack
with the pattern from step 4.

Then give core the sensor ids: put the line printed by
`scripts/tf.sh fleet output -raw core_sensor_ids_tfvars` into core's
`terraform.tfvars`, apply core again and run `make mgmt-sync`. `make sensors`
lists the sensors. One takes about five minutes to start shipping; the user
looks for events in the console. Never connect to a sensor to check it.

## 9. Hand over to CI

From here the deploy workflow applies merges to `main` after approval. Follow
`docs/runbooks/first-deploy.md`, step 7, exactly. In order:

1. The user creates the GitHub environment `production` with a required
   reviewer and `main` as the only deployment branch, and protects `main`
   (pull request with an approving review, no force pushes). If the
   repository's plan does not offer required reviewers, stop: do not do the
   rest of this step, and tell the user the deployment stays on the
   workstation path.
2. Set the repository variable `DECKHEAD_SENSORS` to the same sensors as the
   fleet's tfvars, as a JSON object (check it with
   `jq -e 'type=="object" and length>0'`). A sensor missing from it is
   destroyed by the next apply.
3. The user sets each secret with `gh secret set <NAME>`, which prompts for
   the value. Names: the runbook's table and `docs/configuration.md`. AWS
   sensors need no secret.
4. `scripts/ci-preflight.sh github --repo <owner/name>` lists what is
   missing, by name only. At this point it should list only the names that
   the next command sets.
5. Last, because it switches the workflows on: first
   `scripts/bootstrap.sh status --no-banner --repo <owner/name>` must print
   `'production' environment requires a reviewer`; if it does not, stop.
   Then `scripts/bootstrap.sh github --repo <owner/name>` (the user runs it,
   or you with `--yes` after they confirm). It sets four variables and one
   secret.
6. The same preflight command must report nothing missing, and
   `scripts/bootstrap.sh status` must show the workflow on and a required
   reviewer on `production`.

## 10. Finish

- `make fleet-audit`, with `DECKHEAD_SENSORS` and a read token per provider
  set, must end `fleet-audit: ok` with no provider skipped that has sensors.
- `git status --short`: at most `terraform/bootstrap/backend.tf` is new. No
  `terraform.tfvars`, `backend.hcl`, state or plan file may be staged.
- Tell the user what now runs and is billed; that the scheduled deploy each
  Monday needs their approval (it rebuilds sensors and renews certificates,
  and a deploy has to be approved at least every 30 days or a certificate
  can expire);
  and that `deckhead-operate` and `deckhead-teardown` exist.
