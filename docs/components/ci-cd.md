# CI/CD

## In plain language

CI/CD stands for *continuous integration* and *continuous deployment*: the
automation that checks every proposed change and, once a person approves,
puts it into service. Deckhead uses GitHub Actions for both. Three automated
workflows exist:

| Workflow | What it does, in one line | When it runs | Can it change anything? |
|---|---|---|---|
| **ci** | Runs every test and safety check on a proposed change. | On every pull request and every push to `main` | No. It has no access to any cloud account. |
| **deploy** | Shows what a change would do to the cloud accounts, waits for a named person to approve, then applies it. | On changes to `main`, and every Monday | Yes, after approval. |
| **fleet-audit** | Checks that you are not paying for a sensor nobody is using. | Every day | No. Read-only. |

What a manager should take from this:

- **No change reaches the live system without a human approving it.** The
  approval is a GitHub setting: the `production` *environment* with required
  reviewers. That one setting guards the role that can change your AWS
  account. Keep at least one reviewer on it, and make sure it only accepts
  the `main` branch.
- **GitHub holds no permanent AWS password.** Each run proves to AWS which
  repository it is and receives a pass that expires within the hour. A copy
  of the repository made by a stranger cannot obtain one.
- **The repository that deploys should be private.** The log of every
  deployment run contains the sensors' addresses, the management node's
  address, storage names and the AWS account id. In a public repository
  anyone can read those logs. GitHub's documentation says the approval step
  (required reviewers) exists for a private repository only on GitHub
  Enterprise, so check your plan first
  ([../getting-started.md](../getting-started.md), stage 1).
- **The Monday run matters.** It is what rebuilds the sensors and renews
  their certificates. If scheduled runs stop, or nobody approves
  them, sensors stop being refreshed and, after as little as a month, can
  stop reporting: a deploy has to be approved at least every 30 days. GitHub documents that it
  turns scheduled workflows off in a public repository after 60 days without
  activity; check GitHub's current documentation, and check from time to
  time that the Monday run is still happening.
- **A failed daily audit is an alert about cost**: an old sensor may still
  be running and billing.

In a copy of the repository that has not been set up to deploy (a fork, a
fresh clone, a public mirror), the deploy and audit workflows skip
themselves and only the checks run.

## Workflow: ci

`.github/workflows/ci.yml`. Trigger: `pull_request` and pushes to `main`.
Never `pull_request_target`. The token is read-only and checkouts do not
keep it. It runs on pull requests from forks, so nothing in it needs a
secret or a cloud role.

| Job | What it checks |
|---|---|
| `terraform` (one per directory) | `terraform fmt -check`, `init -backend=false`, `validate` and `test` in bootstrap, the three stacks and the three modules with suites. Mock providers. |
| `terraform-lint` | tflint over every stack and module; trivy misconfiguration scan (HIGH and CRITICAL fail; exceptions in `.trivyignore`). |
| `python` (decoy, console, hosts) | pytest, one environment per suite because the two apps pin different versions of shared libraries. Python 3.13. |
| `e2e` | The real decoy image through to the console's scoring. |
| `sensor-rotation` | Real Suricata and Vector images across log rotation. |
| `shell` | shellcheck over every tracked `*.sh`. |
| `workflows` | actionlint over the workflows themselves. |
| `sanitized` | `scripts/check-sanitized.sh --all`: no real domain, address, account id or key in the tree. With the optional secret `DECKHEAD_FORBIDDEN_REGEX` it also applies the operator's own patterns and proves that the commit could be published (`scripts/export-public.sh --check`). Without it, the generic checks run and a warning says so. |
| `gitleaks` | Secret scan of the commits. |

Run the same locally with `make check`. It needs no cloud account; a tool
that is not installed is reported as `SKIPPED` and does not fail the run.
`CONTRIBUTING.md` lists the tools and the three Python environments.

## Workflow: deploy

`.github/workflows/deploy.yml`.

Triggers: pull requests and pushes to `main` that touch `terraform/**`,
`sensor/**`, `mgmt/**`, `apps/**`, `lib/**`, `detections/**` or the workflow
file; manual dispatch; and a schedule, Mondays at 14:17 UTC. A change that
touches only `scripts/**` or documentation does not trigger it.

Only one deployment runs at a time, and one in progress is never cancelled.

### Job: plan

Runs for pull requests from branches of the same repository, and on `main`.
Skipped for forks and for Dependabot, which get no secrets. The test is on
the pull request's author, so a maintainer who pushes to a Dependabot branch
or presses "Update branch" does not start a plan either. Dependency updates
are planned on `main` after the merge.

1. **Preflight** (`scripts/ci-preflight.sh plan`): names any missing
   variable or secret and stops before anything is planned.
2. Assumes the read-only **plan role** through OIDC.
3. Plans core, then fleet, with `-lock=false`.
4. Writes a summary of which resources would be created, changed, replaced
   or destroyed to the run's summary page (`scripts/plan-summary.sh`).
   Attribute values are left out on purpose.
5. Deletes the plan files. They contain the bait seed and sensor keys and
   are never uploaded or passed to another job.

### Job: apply

Runs only on `main`, never for a pull request, and only in the `production`
environment, so it waits for a required reviewer.

1. **Preflight** (`scripts/ci-preflight.sh apply`). An unset, malformed or
   empty `DECKHEAD_SENSORS` stops here: the applies run with
   `-auto-approve`, and an empty sensor map would be a plan to destroy the
   fleet.
2. Assumes the **apply role** through OIDC.
3. Applies core, then fleet.
4. **If the fleet apply fails**, applies only the sensor modules and the
   tripwire module (`scripts/sensor-targets.sh` supplies the `-target`
   list). A sensor is replaced by creating the new one first; if something
   unrelated fails in between, this finishes the replacement so that old
   sensors do not keep running beside new ones. The tripwire is included
   because its `origin` rule must list the new sensors' addresses before
   they first sign in. The job still fails. If this step fails too, the
   rule may still hold the old addresses: run the deploy again on `main`
   (see "A tripwire fired" in the operations runbook).
5. Runs `scripts/mgmt-sync.sh`, so that the management node picks up a new
   bundle.
6. Writes the DNS records to the summary.

**The reviewer's job** is to read the plan summary before approving. Look
for: sensors being destroyed that should not be (a sensor missing from
`DECKHEAD_SENSORS`), every sensor being replaced (expected weekly and after
a bundle change, a surprise otherwise), and anything touching the raw bucket,
the data volume or the bait seed.

### The on switch

Both jobs begin with `vars.AWS_PLAN_ROLE_ARN != ''`. Until that repository
variable is set, every job is skipped and the run ends green.
`scripts/bootstrap.sh github` sets it; do that last
([../getting-started.md](../getting-started.md)).

### Why a fork cannot reach the cloud

- The trigger is `pull_request`, so a fork's run gets no secrets and cannot
  ask for an OIDC token.
- The plan job also skips any pull request whose head is another repository.
- The plan role is read-only and trusts only this repository's pull requests
  and `main`; the apply role trusts only the `production` environment. The
  subjects are exact matches on GitHub's numeric owner and repository ids
  (`terraform/bootstrap/oidc.tf`).
- `production` requires a reviewer and accepts only `main`.

## Workflow: fleet-audit

`.github/workflows/fleet-audit.yml`. Daily at 06:23 UTC, and on manual
dispatch. It is skipped unless both `AWS_PLAN_ROLE_ARN` and
`DECKHEAD_SENSORS` are set.

It does not look while a deploy is replacing sensors, when a sensor briefly
has two instances or none. It has its own concurrency group and asks GitHub
instead: `scripts/wait-for-deploy.sh` waits up to 20 minutes for a deploy run
that is in progress (a run waiting for approval does not count). A finding is
checked a second time a minute later, and only what is still there fails the
run. If the deploy never finishes, the run fails with exit code 2 and
`a deploy is still running after ...; the audit did not look`. The job has
`contents: read`, `id-token: write` and `actions: read`; the last lets its
own `GITHUB_TOKEN` read the list of workflow runs.

It runs `scripts/fleet-audit.sh`, which lists every instance tagged as
Deckhead's on each provider and compares the list with `DECKHEAD_SENSORS`:

| Finding | Meaning |
|---|---|
| `LEFTOVER` | A sensor has more than one instance; the older ones are left from a failed replacement. |
| `UNKNOWN` | An instance belongs to no configured sensor. |
| `MISSING` | A configured sensor has no instance. |

It also notes reserved addresses that are assigned to nothing, which are
billed while idle.

| Exit code | Meaning |
|---|---|
| 0 | Nothing wrong. |
| 1 | Findings. The last line gives the command that removes leftovers. |
| 2 | It could not look: a tool or a token is missing for a provider that has sensors, an API call failed, or there was more than one page of results. Findings are still printed. |

Credentials: the read-only provider tokens (`DIGITALOCEAN_TOKEN_READ`,
`LINODE_TOKEN_READ`) and, for AWS, a session of the read-only plan role
through OIDC. A provider with no credentials and no configured sensors is
skipped with a message. A failed run is the alert: GitHub notifies whoever
last changed the workflow file, so make sure that is someone who will act.

By hand: `make fleet-audit`, with `DECKHEAD_SENSORS` and the read
credentials for the providers in use in the environment. By hand it does not
wait for a deploy and looks once.

## Dependency updates

`.github/dependabot.yml` opens pull requests for GitHub Actions, the Python
requirements, the Terraform providers, the two Dockerfiles and the sensor's
compose file. Everything is pinned (actions by commit SHA, images by digest,
downloads by sha256), so an update is always a reviewed change. A test
(`scripts/tests/test_repo_hygiene.py`) fails if an action is not pinned by
SHA.

Dependabot does not see everything that is pinned. These are updated by
hand, and nothing reminds you:

| What | Where the pin is |
|---|---|
| The management node's images (Quickwit, Grafana, Prometheus, node-exporter) | `mgmt/compose.yaml.tmpl`. It is a template, which Dependabot does not read |
| oauth2-proxy and the Grafana Quickwit plugin | version and sha256 in `mgmt/deploy.sh` |
| `aws_signing_helper` on the sensors | `signing_helper_version` and its sha256 in `terraform/modules/sensor-cloudinit/variables.tf`. Changing it replaces every sensor |
| The AWS CLI on the management node | `awscli_version` and `awscli_sha256` in `terraform/modules/mgmt/variables.tf` |
| The geolocation databases | `scripts/geo-db-pin.sh` rewrites the pin in `mgmt/deploy.sh` |

A Dependabot update of `sensor/compose.yaml` cannot pass CI by itself: the
cowrie and Suricata image pins are repeated as constants in
`sensor/bootstrap.sh`, and a test compares the two. Change the constants in
the same pull request.

Remember that an update to anything in the sensor bundle (for example the
Cowrie image in `sensor/compose.yaml`) replaces every sensor when deployed.

## Publishing a public copy

An operator's working repository is never made public and its branches are
never pushed to a public remote: no check covers its history, and every
commit carries the author's name and email address. A public copy is an
export of one commit, committed in a separate checkout with a neutral author
identity:

```
make export-check                              # would HEAD pass? writes nothing
make export-public DEST=../deckhead-public     # a new or empty directory
make export-public DEST=../deckhead-public REPLACE=1   # refresh an existing checkout
```

`scripts/export-public.sh` copies the committed files of one commit with
`git archive` (no untracked files, no history, and not
`terraform/bootstrap/backend.tf`, which `.gitattributes` marks
`export-ignore` because it belongs to the deployment that wrote it), requires the operator's site
patterns, runs the sanitisation check and gitleaks on the copy, and writes
nothing if anything fails. It never commits or pushes.

## Settings the workflows need

All variables and secrets, and which are required:
[../configuration.md](../configuration.md#github-repository-variables).
`make ci-preflight` lists what is still missing, by name.

Repository settings that are not variables:

| Setting | Why |
|---|---|
| Environment `production` with required reviewers, deployments from `main` only | The gate in front of the apply role. |
| Branch protection on `main` requiring a reviewed pull request | So that what is approved for deployment was itself reviewed. |
| Approval required for workflow runs from outside contributors | A first-time contributor's code is looked at before it runs. |
| Private vulnerability reporting on | `SECURITY.md` depends on it. |
| Optional: copy `.github/CODEOWNERS.example` to `.github/CODEOWNERS` | Requires review by named people for the paths that reach cloud accounts. |

Note: the `gitleaks` job uses `gitleaks-action`. That action's own
documentation says a licence key (a `GITLEAKS_LICENSE` secret) is required
for repositories owned by an organisation, and not for personal accounts.
This is not checked anywhere in this repository; confirm it against the
action's documentation if the job fails in an organisation.

## How it fails and how you notice

| Failure | Where it shows | What to do |
|---|---|---|
| Preflight fails | First step of the plan or apply job; an error annotation lists the missing names. | Set them; `make ci-preflight`. |
| Plan fails with access denied | The plan job. | The plan role lacks a read permission: add it in `terraform/bootstrap/ci_policies.tf`, apply bootstrap by hand. |
| Apply fails with access denied | The apply job. | Same, for the apply policies. For an AWS sensor, check `sensor_regions`. |
| Apply fails part-way through the fleet | The cleanup step runs; the job is red. | Read the first error. Re-run the workflow once it is fixed. |
| The management sync fails | Last steps of the apply job, with the node's deploy output. | [mgmt-node.md](mgmt-node.md). |
| Nobody approved | The run waits, then times out under GitHub's rules. | Approve, or re-run. |
| The Monday run did not happen | No run in the Actions tab; later, `-silent` alarms. | Re-enable the workflow in the Actions tab; run it by hand. |
| The audit is red | The `fleet-audit` run's summary lists the findings. | [../runbooks/operations.md](../runbooks/operations.md), "Leftover droplets". |
| Jobs are all skipped | `AWS_PLAN_ROLE_ARN` is not set. | Intended in a copy that does not deploy. Otherwise `scripts/bootstrap.sh github`. |

Nothing in this repository has been run on GitHub from the public tree: the
workflows are checked by actionlint and by the tests below. The first runs in
a new repository deserve attention.

## Code and tests

| What | Where |
|---|---|
| Workflows | `.github/workflows/ci.yml`, `deploy.yml`, `fleet-audit.yml` |
| Preflight | `scripts/ci-preflight.sh` |
| Audit | `scripts/fleet-audit.sh` |
| Plan summary, cleanup targets | `scripts/plan-summary.sh`, `scripts/sensor-targets.sh` |
| Sanitisation, secret scan, export | `scripts/check-sanitized.sh`, `scripts/secrets-scan.sh`, `scripts/export-public.sh` |
| Entry points | `Makefile` (`make help`) |
| Tests | `scripts/tests/` : `test_repo_hygiene.py` (workflow rules), `test_ci_preflight.py`, `test_fleet_audit.py`, `test_provider_lists.py`, `test_sensors_end_to_end.py`, `test_check_sanitized.py`, `test_export_public.py`, `test_bootstrap_script.py` |
| The CI roles | `terraform/bootstrap/` ([terraform-stacks.md](terraform-stacks.md)) |
