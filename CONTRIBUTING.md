# Contributing

Thank you for looking. This page is what you need to change Deckhead and get
the change accepted. `README.md` says what Deckhead is, `ARCHITECTURE.md` is
the contract between its parts, and `CONVENTIONS.md` holds the rules in full.

Security problems do not go through issues or pull requests: see
`SECURITY.md`.

## Set up

You need no cloud account. Every test runs on your machine.

| Tool | Used for | Needed? |
|---|---|---|
| git, bash, make, jq | everything | yes |
| Python 3.13 | tests, bundle build | yes |
| Terraform 1.16 | `make test-terraform`, `make fmt` | for Terraform changes |
| `envsubst` (gettext) | host configuration tests | for `mgmt/` and `sensor/` changes |
| Docker | shellcheck, actionlint, the end-to-end runs | for `make lint` and `make check` |
| tflint, trivy, gitleaks | extra linters CI also runs | optional: `make check` skips what is missing |

The two apps pin different versions of the same libraries, so the Python
tests need three environments:

```
python3 -m venv .venv         && .venv/bin/pip install -r requirements-dev.txt
python3 -m venv .venv-decoy   && .venv-decoy/bin/pip install -r apps/decoy/requirements.txt \
                              && .venv-decoy/bin/pip install -r apps/decoy/requirements-dev.txt
python3 -m venv .venv-console && .venv-console/bin/pip install -r apps/console/requirements-dev.txt

make test-python PY=.venv/bin/python PY_DECOY=.venv-decoy/bin/python PY_CONSOLE=.venv-console/bin/python
```

The decoy's two requirement files are installed in separate `pip` runs on
purpose: the first is hash-locked.

## Make targets

`make help` lists every one. The ones for contributors:

| Target | What it does |
|---|---|
| `make check` | Everything CI checks. Run it before you open a pull request. Needs docker; reports and skips a linter that is not installed. |
| `make test` | `test-python` and `test-terraform`. |
| `make test-python` | The Python suites (set `PY`, `PY_DECOY`, `PY_CONSOLE` as above). |
| `make test-terraform` | `terraform validate` and `terraform test` in every stack and module, on mock providers. |
| `make lint` | Terraform formatting, shellcheck and the sanitisation check. |
| `make fmt` | Format Terraform. |
| `make sanitized` | The sanitisation check alone (below). |
| `make actionlint` | Lint the GitHub workflows. |
| `make gitleaks` | Secret scan of the committed files. |
| `make e2e`, `make sensor-rotation` | End-to-end runs with real container images. |

The targets that plan, apply or talk to a cloud (`bootstrap`, `plan-*`,
`apply-*`, `mgmt-sync`, `dns*`, `sensors`, `ci-preflight`) are for operators
of a deployment. You do not need them to contribute.

## The sanitisation rule

**No real domain, hostname, IP address, cloud account id, bucket name, email
address, person's name, token, key or certificate is ever committed.** Not in
code, not in a test, not in a comment, not in documentation.

Why: Deckhead is run against real attackers. A committed domain or address
tells them which hosts are honeypots and where the operator's real systems
are, and git history cannot be taken back once it is public. The rule is
enforced by tooling instead of by care:

- Use `example.test` and `example.com` for names, `192.0.2.0/24`,
  `198.51.100.0/24` and `203.0.113.0/24` for addresses, `123456789012` for an
  AWS account id, `your-org` for a GitHub owner and `<placeholder>` for
  anything else.
- `scripts/check-sanitized.sh` (`make sanitized`) fails on AWS account ids,
  access key ids, private keys, token shapes, public IPv4 addresses, home
  directory paths and non-example email addresses. One line can be excused
  with a comment containing `sanitize: allow <check>`; say why next to it.
- An operator also has **site patterns**: their own real zone, names and
  account id, in an untracked `.sanitize-patterns` file (format:
  `scripts/sanitize-patterns.example`) or, in CI, the
  `DECKHEAD_FORBIDDEN_REGEX` secret. They are never committed, and the check
  never prints a pattern or the text that matched, only `path:line`. As a
  contributor you have none, and `make sanitized` then runs the generic checks
  alone and says so.
- CI runs the check and gitleaks on every pull request.

To run the check before every commit:

```
printf '#!/bin/sh\nexec scripts/check-sanitized.sh --staged --regex-only\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

(Operators with a `.sanitize-patterns` file leave out `--regex-only`.)

## Making a change

- **Branches**: topic branches named `feat/…`, `fix/…`, `docs/…` or `ci/…`.
  From a fork, open the pull request against `main`.
- **Commits**: a short subject that names the part and says what is now true,
  for example `console: a daily report of agent-likely sources`. Explain why
  in the body when it is not obvious. A commit made with an AI agent carries a
  `Co-Authored-By` trailer for it.
- **Comments** explain why, in plain sentences. **Tests** are named as
  sentences that state the behaviour (`test_a_site_value_in_the_commit_stops_the_export…`).
- **Interfaces**: if you change something `ARCHITECTURE.md` describes, change
  every consumer and the document in the same pull request.
- **Pinning**: container images by tag and digest, downloads by version and
  sha256, GitHub Actions by full commit SHA with the version in a trailing
  comment, Python requirements exactly. `scripts/tests/test_repo_hygiene.py`
  checks the workflows.
- **Terraform**: every variable has a description, and a validation where a
  wrong value would be dangerous. Renaming a resource needs a `moved` block.
  New modules and stacks get `terraform test` suites on mock providers and are
  added to `TF_DIRS` in the `Makefile` and to the matrix in
  `.github/workflows/ci.yml` (a test fails if they are not).
- **A new sensor provider** is named in several places that cannot import
  one another: the `sensors` validations and a `module "sensor_<provider>"`
  in `terraform/stacks/fleet`, `terraform/modules/sensor-cloudinit`,
  `scripts/ci-preflight.sh`, an `audit_<provider>` in
  `scripts/fleet-audit.sh`, and the console's map (`apps/console/app/geodata.py`).
  `scripts/tests/test_provider_lists.py` fails until they agree, and
  `terraform/stacks/fleet/tests/parity.tftest.hcl` is where the new provider
  joins a fleet beside the others. A provider that needs a token gets a
  read-only secret for plans and a read-write one on the `production`
  environment only.
- **Attacker-facing code** (`apps/decoy/`, `sensor/`, bait text): read
  `ARCHITECTURE.md` section 8 and `docs/decisions.md` entry 7 first. Decoys
  emulate; they never run attacker input or fetch attacker URLs.

Fill in the pull request template. Three of its boxes matter to anyone who
runs a fleet, so reviewers will ask about them:

1. A change to the sensor bundle (`sensor/`, `apps/decoy/`, `lib/`) or to
   sensor user_data **replaces every running sensor** on the next deploy.
   That is sometimes right, but it must be deliberate.
2. A change to `terraform/bootstrap` has to be applied by hand by each
   operator **before** the change is merged, because CI cannot change its own
   permissions.
3. Existing variable names, GitHub secret and variable names, sensor ids and
   Terraform state addresses do not change without a migration.

## What CI does with your pull request

Pull requests from forks run the `ci` workflow only: tests and linters, with a
read-only token, no secrets and no cloud access. The `deploy` and
`fleet-audit` workflows skip themselves in any repository that is not set up
to deploy, and never run for a fork's pull request. A maintainer may have to
approve the first run for a new contributor.

## Maintainers: publishing a copy

The working repository of a deployment is never itself made public, and its
branches are never pushed to a public remote. The checks look at file
contents, not at history, and every commit carries its author's name and
email address. A public copy is published only as an export of one commit
into a separate checkout, made by script, never by hand:

```
make export-check                              # would HEAD pass? writes nothing
make export-public DEST=../deckhead-public     # a new or empty directory
make export-public DEST=../deckhead-public REPLACE=1   # refresh a checkout of the public repository
```

`scripts/export-public.sh` copies the committed files of one commit with
`git archive` (so untracked files, ignored files and history cannot come
along, nor `terraform/bootstrap/backend.tf`, which `.gitattributes` marks
`export-ignore`), requires the site patterns, runs the sanitisation check and gitleaks
on the copy, and writes nothing if anything fails. It never commits or
pushes: review the result with `git status` and `git diff` in the target, and
publish it yourself. Commit there with a neutral author identity (for
example the publishing account's `users.noreply.github.com` address; check
`git config user.name` and `git config user.email` in that checkout first),
and leave `AWS_PLAN_ROLE_ARN` unset in the public repository so that its
deploy and audit workflows skip. `docs/runbooks/operations.md`, "Publish a
public copy", has the steps.

## Licence

By contributing you agree that your contribution is licensed under the MIT
licence in `LICENSE`.
