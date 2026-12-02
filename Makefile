# Deckhead entry points. Run `make help`.
SHELL := /bin/bash
.DEFAULT_GOAL := help

PY         ?= python3
PYTEST     := $(PY) -m pytest -q -p no:cacheprovider
TF_DIRS    := terraform/bootstrap terraform/modules/logging terraform/modules/mgmt terraform/modules/dns-cloudflare terraform/stacks/core terraform/stacks/fleet terraform/stacks/zone
SHELLCHECK ?= docker run --rm -v "$(CURDIR):/mnt" -w /mnt koalaman/shellcheck:stable
UPSTREAM   ?= ../agentic-attack-detections

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---------------------------------------------------------------- checks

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
lint: ## fmt check, shellcheck and the sanitisation check
	terraform fmt -check -recursive terraform
	git ls-files -z '*.sh' | xargs -0 -r $(SHELLCHECK) -S warning
	bash scripts/check-sanitized.sh --all

.PHONY: sensor-rotation
sensor-rotation: ## Prove Suricata events survive log rotation into Vector (needs docker)
	$(PY) tests/e2e/suricata_rotation.py

.PHONY: quickwit-validate
quickwit-validate: ## Prove the index configs against a local Quickwit (needs docker)
	$(PY) mgmt/tests/quickwit_validate.py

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
ci-preflight: ## List the GitHub variables and secrets the deploy workflow still needs, by name (read-only)
	@scripts/ci-preflight.sh github

.PHONY: plan-fleet
plan-fleet: ## Plan the fleet stack (needs DIGITALOCEAN_TOKEN, and LINODE_TOKEN for Linode sensors)
	scripts/tf.sh fleet init
	scripts/tf.sh fleet plan

.PHONY: apply-fleet
apply-fleet: ## Apply the fleet stack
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
