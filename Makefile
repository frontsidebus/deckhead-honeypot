# Deckhead entry points. Run `make help`.
SHELL := /bin/bash
.DEFAULT_GOAL := help

PY         ?= python3
PYTEST     := $(PY) -m pytest -q -p no:cacheprovider
TF_DIRS    := terraform/bootstrap terraform/modules/logging terraform/modules/mgmt terraform/modules/dns-cloudflare terraform/stacks/core terraform/stacks/fleet terraform/stacks/zone
# Lint tools that run from container images are pinned by tag and digest.
SHELLCHECK ?= docker run --rm --network none -v "$(CURDIR):/mnt:ro" -w /mnt koalaman/shellcheck:v0.10.0@sha256:2097951f02e735b613f4a34de20c40f937a6c8f18ecb170612c88c34517221fb
ACTIONLINT ?= docker run --rm --network none -v "$(CURDIR):/repo:ro" -w /repo rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667
UPSTREAM   ?= ../agentic-attack-detections

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---------------------------------------------------------------- checks

# A tool that is not installed is reported and skipped, so that `make check`
# is useful on a machine that has only some of them. CI has all of them.
skipped = echo "SKIPPED $(1): $(2) is not installed (CI runs it)"

.PHONY: check
check: lint actionlint test tflint trivy gitleaks e2e sensor-rotation ## Everything CI checks, with no cloud account (docker for some; a missing tool is reported and skipped)

.PHONY: test
test: test-python test-terraform ## Run every offline test

# The two apps pin different versions of shared dependencies, so each suite
# needs its own environment. PY_DECOY and PY_CONSOLE point at them.
PY_DECOY   ?= $(PY)
PY_CONSOLE ?= $(PY)

.PHONY: test-python
test-python: ## Python tests (set PY_DECOY and PY_CONSOLE to per-app venvs)
	$(PY_DECOY) -m pytest -q -p no:cacheprovider lib/deckhead_bait/tests apps/decoy/tests
	$(PY_CONSOLE) -m pytest -q -p no:cacheprovider apps/console/tests
	$(PYTEST) mgmt/tests sensor/tests scripts/tests

.PHONY: test-terraform
test-terraform: ## terraform validate and test everywhere (mock providers, no credentials)
	@set -e; for d in $(TF_DIRS); do \
	  echo "== $$d"; \
	  terraform -chdir=$$d init -backend=false -input=false >/dev/null; \
	  terraform -chdir=$$d validate; \
	  terraform -chdir=$$d test; \
	done

.PHONY: fmt
fmt: ## Format Terraform
	terraform fmt -recursive terraform

.PHONY: lint
lint: sanitized ## fmt check, shellcheck and the sanitisation check
	terraform fmt -check -recursive terraform
	git ls-files -z --cached --others --exclude-standard '*.sh' | xargs -0 -r $(SHELLCHECK) -S warning

# The site patterns (the real zone, names, account id) exist only on an
# operator's machine. Without them the generic checks still run, as in CI.
.PHONY: sanitized
sanitized: ## No site value or secret-looking string in the tree (the full check needs .sanitize-patterns)
	@if [[ -s .sanitize-patterns || -n "$${DECKHEAD_FORBIDDEN_REGEX:-}" ]]; then \
	  bash scripts/check-sanitized.sh --all; \
	else \
	  echo "NOTE no .sanitize-patterns and no DECKHEAD_FORBIDDEN_REGEX: generic checks only"; \
	  bash scripts/check-sanitized.sh --all --regex-only; \
	fi

.PHONY: actionlint
actionlint: ## Lint the GitHub workflows (needs docker)
	$(ACTIONLINT) -color=false .github/workflows/*.yml

.PHONY: tflint
tflint: ## tflint over every stack and module, as CI runs it
	@if command -v tflint >/dev/null; then \
	  tflint --init --config "$(CURDIR)/.tflint.hcl" && \
	  tflint --recursive --config "$(CURDIR)/.tflint.hcl" --chdir terraform; \
	else $(call skipped,tflint,tflint); fi

.PHONY: trivy
trivy: ## trivy misconfiguration scan as CI runs it (HIGH and CRITICAL fail)
	@if command -v trivy >/dev/null; then \
	  trivy config --exit-code 1 --severity HIGH,CRITICAL --skip-dirs '**/.terraform' --ignorefile .trivyignore .; \
	else $(call skipped,trivy,trivy); fi

# Exit 3 from the script means gitleaks is not available; anything else is its verdict.
.PHONY: gitleaks
gitleaks: ## gitleaks over the files of HEAD (binary on PATH, or the pinned image if docker has it)
	@scripts/secrets-scan.sh; rc=$$?; \
	if [[ $$rc -eq 3 ]]; then $(call skipped,gitleaks,gitleaks); else exit $$rc; fi

.PHONY: e2e
e2e: ## Real decoy image -> console scoring (needs docker)
	@if command -v docker >/dev/null; then $(PY) tests/e2e/decoy_to_score.py; else $(call skipped,e2e,docker); fi

.PHONY: sensor-rotation
sensor-rotation: ## Prove Suricata events survive log rotation into Vector (needs docker)
	@if command -v docker >/dev/null; then $(PY) tests/e2e/suricata_rotation.py; else $(call skipped,sensor-rotation,docker); fi

.PHONY: quickwit-validate
quickwit-validate: ## Prove the index configs against a local Quickwit (needs docker)
	$(PY) mgmt/tests/quickwit_validate.py

# ------------------------------------------------------------ publishing

.PHONY: export-check
export-check: ## Would HEAD pass the checks for publication? Writes nothing (needs .sanitize-patterns)
	scripts/export-public.sh --check

.PHONY: export-public
export-public: ## Write a checked copy of HEAD for publication: DEST=dir (REPLACE=1 to refresh a checkout). Never pushes
	@[[ -n "$(DEST)" ]] || { echo "usage: make export-public DEST=<directory> [REPLACE=1]" >&2; exit 2; }
	scripts/export-public.sh $(if $(REPLACE),--replace) "$(DEST)"

# ------------------------------------------------------------- terraform

.PHONY: bootstrap
bootstrap: ## One-time account setup: state bucket, CI roles, backend.hcl files
	scripts/bootstrap.sh up

.PHONY: plan-core
plan-core: ## Plan the core stack
	scripts/tf.sh core init
	scripts/tf.sh core plan

.PHONY: apply-core
apply-core: ## Apply the core stack
	scripts/tf.sh core init
	scripts/tf.sh core apply

.PHONY: cf-token-check
cf-token-check: ## Check CLOUDFLARE_API_TOKEN reaches terraform and works for the zone (read-only)
	@scripts/cf-token-check.sh

.PHONY: ci-preflight
ci-preflight: ## List the GitHub variables and secrets the deploy workflow still needs, by name (read-only; REPO=owner/name to name the repository)
	@scripts/ci-preflight.sh github $(if $(REPO),--repo "$(REPO)")

.PHONY: plan-fleet
plan-fleet: ## Plan the fleet stack (needs DIGITALOCEAN_TOKEN for DigitalOcean sensors, LINODE_TOKEN for Linode sensors; AWS sensors use your AWS credentials)
	scripts/tf.sh fleet init
	scripts/tf.sh fleet plan

.PHONY: apply-fleet
apply-fleet: ## Apply the fleet stack (same credentials as plan-fleet, with write access)
	scripts/tf.sh fleet init
	scripts/tf.sh fleet apply

.PHONY: dns-compare
dns-compare: ## Before a nameserver change: do the new nameservers answer like the current ones?
	scripts/dns-compare.sh

.PHONY: dns-adopt
dns-adopt: ## Adopt a zone already live on Cloudflare into the zone stack (ZONE=name)
	scripts/dns-adopt.sh $(ZONE)

.PHONY: dns
dns: ## Print the DNS records the mgmt node needs
	@scripts/tf.sh core output -json dns_records | jq -r '.[] | [.type, .name, .value] | @tsv'

.PHONY: fleet-audit
fleet-audit: ## Any sensor instance billed but not in use? Read-only; needs DECKHEAD_SENSORS and a read token per provider in use
	@scripts/fleet-audit.sh

.PHONY: sensors
sensors: ## List sensors and their addresses
	@scripts/tf.sh fleet output -json sensors | jq -r 'to_entries[] | [.key, .value.provider, .value.ip, (.value.size // "-")] | @tsv'

# ------------------------------------------------------------------ mgmt

.PHONY: mgmt-sync
mgmt-sync: ## Tell the mgmt node to fetch and deploy the current bundle
	scripts/mgmt-sync.sh

.PHONY: sync-rules
sync-rules: ## Refresh the vendored ThreatDefence Suricata rules (UPSTREAM=path to checkout)
	sensor/suricata/sync-rules.sh $(UPSTREAM)
