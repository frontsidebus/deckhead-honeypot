# Conventions

## Sanitisation

This repo never contains the real DNS zone, real addresses, account ids,
client ids, user names or email addresses.

- Site values live in `terraform.tfvars` and `backend.hcl` (both gitignored)
  locally, and in GitHub environment variables and secrets in CI.
- Examples and tests use `example.test` and the documentation address ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- `scripts/check-sanitized.sh` enforces this. Its site-specific patterns come
  from an untracked `.sanitize-patterns` file or the
  `DECKHEAD_FORBIDDEN_REGEX` secret, so the check does not publish them.

## Secrets

- Nothing secret is committed, and Terraform writes no secret except the
  random bait seed and the sensor PKI, which exist only in state.
- OIDC client secrets go into SSM Parameter Store with
  `scripts/put-secret.sh` or `mgmt/pocketid/bootstrap.py`. Values are read
  from stdin and never appear in arguments or output.
- Cookie secrets and the Grafana admin password are generated on the mgmt
  host and never leave it.

## Pinning

Container images are pinned by tag and digest. Downloaded binaries are pinned
by version and sha256. GitHub Actions are pinned by commit SHA with the
version in a trailing comment. Python requirements are pinned exactly.

## Terraform

- `required_version` and provider constraints in `versions.tf`; lock files
  are committed.
- S3 backend with `use_lockfile = true`; backend settings come from
  `backend.hcl` (see each stack's `backend.hcl.example`).
- Every variable has a description, and a validation where a wrong value
  would be dangerous. Every stack has `terraform test` suites that run on
  mock providers and assert the security invariants.
- Stacks are applied in order: `bootstrap` (once, by hand), `core`, `fleet`.

## Hosts

- One idempotent entry point per host role: `sensor/bootstrap.sh`,
  `mgmt/deploy.sh`. Both can render into a scratch directory for tests.
- Templates are `*.tmpl`, rendered with an explicit variable list.
- Sensors are replaced, not repaired. Anything worth keeping is in S3.

## Tests

All Python tests are offline:

```
python3 -m pytest <dir> -q -p no:cacheprovider
```

Tests that render host configuration use `--destdir` and never touch a host.

## Branches and commits

Topic branches (`feat/`, `fix/`, `docs/`, `ci/`), merged to `main` by the
owner. Merges to `main` deploy after approval on the `production`
environment. Commits made with an AI agent carry a `Co-Authored-By` trailer.

## Attacker-facing code

Read `ARCHITECTURE.md` section 8 and `docs/decisions.md` entry 7 before
changing a decoy or any bait text.
