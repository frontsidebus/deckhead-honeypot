# Conventions

The rules that are easy to break. `CONTRIBUTING.md` says how to set up and
what CI does with a pull request; `ARCHITECTURE.md` is the contract between
the parts. This file is the rule book both refer to.

## Sanitisation

This repo never contains the real DNS zone, real addresses, account ids,
bucket names, client ids, user names, email addresses or a GitHub owner name.

- Site values live in `terraform.tfvars` and `backend.hcl` (both gitignored)
  locally, and in GitHub repository variables and secrets in CI
  ([docs/configuration.md](docs/configuration.md) lists them).
- Examples and tests use `example.test` or `example.com`, the documentation
  address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`),
  `123456789012` for an AWS account id and `your-org` for a GitHub owner.
- `scripts/check-sanitized.sh` enforces this (`make sanitized`). Its generic
  checks are always on. Its site-specific patterns come from an untracked
  `.sanitize-patterns` file, from the file named by
  `DECKHEAD_SANITIZE_PATTERNS`, or from the `DECKHEAD_FORBIDDEN_REGEX`
  secret, so the check does not publish them. It reports `path:line` only,
  never the pattern or the text that matched.
- A patterns file that holds only comments is an error (exit 2), not a pass:
  an empty list of forbidden values would otherwise look like a clean tree.
- One line can be excused with a comment containing `sanitize: allow <check>`.
  Say why next to it.
- A public copy is made only with `scripts/export-public.sh`
  (`make export-check`, `make export-public DEST=<dir>`), which refuses to
  write anything unless the copy passes the check with site patterns.
- `.gitattributes` marks `terraform/bootstrap/backend.tf` `export-ignore`,
  which keeps it out of the public copy and out of `scripts/secrets-scan.sh`
  (both read `git archive`). `scripts/bootstrap.sh` reads that file as "this
  account is already bootstrapped", so a copy that carried it could not run
  a first bootstrap.

## Secrets

- Nothing secret is committed, and Terraform writes no secret except the
  random bait seed, the sensor PKI and the Linode root password nobody uses,
  which exist only in state. State is in an S3 bucket encrypted with its own
  KMS key.
- OIDC client secrets go into SSM Parameter Store with
  `scripts/put-secret.sh` or `mgmt/pocketid/bootstrap.py`. Values are read
  from stdin and never appear in arguments or output.
- Cookie secrets and the Grafana admin password are generated on the mgmt
  host and never leave it.
- CI has no long-lived AWS key. Workflows assume the plan or apply role
  through GitHub OIDC. Provider tokens (DigitalOcean, Linode, Cloudflare)
  come in pairs: a read-only one as a repository secret for plans and the
  audit, and a read-write one as a secret of the `production` environment
  only. AWS sensors need no token.
- Saved Terraform plans are never passed between CI jobs or uploaded: they
  contain the bait seed and the sensor private keys.

## Pinning

Container images are pinned by tag and digest. Downloaded binaries are pinned
by version and sha256. GitHub Actions are pinned by commit SHA with the
version in a trailing comment. Python requirements are pinned exactly. The
one image that is looked up instead of pinned is the EC2 sensor's Ubuntu AMI,
which is found by name and by Canonical's owner id; set `ami_id` on the
module to hold a sensor on one exact image.

## Terraform

- `required_version` and provider constraints in `versions.tf`; lock files
  are committed.
- S3 backend with `use_lockfile = true`; backend settings come from
  `backend.hcl` (see each stack's `backend.hcl.example`), or from
  `TF_STATE_BUCKET` and `TF_STATE_KMS_KEY_ARN` in CI. Run Terraform through
  `scripts/tf.sh <stack> <args>`.
- Every variable has a description, and a validation where a wrong value
  would be dangerous. Every output has a description.
- Every stack has `terraform test` suites that run on mock providers and
  assert the security invariants. A directory with `*.tftest.hcl` files must
  be in `TF_DIRS` in the `Makefile` and in the matrix of
  `.github/workflows/ci.yml`; `scripts/tests/test_repo_hygiene.py` fails
  otherwise. Run `terraform init -backend=false` before `terraform test`.
- Stacks are applied in order: `bootstrap` (by hand), `core`, `fleet`.
- **A change to `terraform/bootstrap` is applied by hand before it is
  merged.** CI cannot change its own permissions.
- **State addresses do not change without a `moved` block.** Variable names,
  GitHub secret and variable names and sensor ids do not change without a
  migration.
- A module in the fleet stack that creates sensor hosts is named
  `sensor_<provider>`; no other module may use that prefix
  (`ARCHITECTURE.md` section 3).

## Sensors

- Sensors are replaced, not repaired. Anything worth keeping is in S3.
- **A change to the sensor bundle (`sensor/`, `apps/decoy/`, `lib/`) or to
  the rendered user data replaces every running sensor on the next deploy.**
  That includes a README inside those directories: the bundle is every file
  except tests and caches. Make such a change on purpose, and say so in the
  pull request.
- Provider-specific first-boot work goes in
  `terraform/modules/sensor-cloudinit`, behind a test on `sensor_provider`,
  so that the user data of the other providers stays byte for byte the same.
- A sensor has no cloud identity of its own on any provider. Never attach an
  instance profile, a role or a key pair to one.
- A new provider is named in several places that cannot import one another.
  `CONTRIBUTING.md` has the checklist, and
  `scripts/tests/test_provider_lists.py` fails until they agree.

## Hosts

- One idempotent entry point per host role: `sensor/bootstrap.sh`,
  `mgmt/deploy.sh`. Both can render into a scratch directory for tests.
- Templates are `*.tmpl`, rendered with an explicit variable list.
- The mgmt node is reached through AWS Systems Manager only. It has no key
  pair and no SSH ingress.

## Tests

All Python tests are offline:

```
python3 -m pytest <dir> -q -p no:cacheprovider
```

Tests that render host configuration use `--destdir` and never touch a host.
Tests are named as sentences that state the behaviour. `make check` runs
everything CI runs; nothing in it needs a cloud account.

## Comments and documentation

Comments explain why, in plain sentences. Documentation says what a thing
does and why it is there, defines a term the first time it appears or links
[docs/glossary.md](docs/glossary.md), and marks anything that has only been
tested on mock providers as such. A command, path, variable name, default or
port in a document is checked against the code before it is written down.

## Branches and commits

Topic branches (`feat/`, `fix/`, `docs/`, `ci/`), merged to `main` by a
maintainer. Merges to `main` deploy after approval on the `production`
environment. Commits made with an AI agent carry a `Co-Authored-By` trailer.

## Attacker-facing code

Read `ARCHITECTURE.md` section 8 and `docs/decisions.md` entry 7 before
changing a decoy or any bait text.
