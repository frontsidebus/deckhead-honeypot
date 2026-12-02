#!/usr/bin/env bash
# Reduce `terraform show` output on stdin to which resources change and how.
# Attribute values are dropped on purpose: a plan can carry site values that
# should not be copied into a job summary.
set -euo pipefail

stack=${1:-plan}
echo "### $stack"
echo '```'
grep -E '^(  # .* (will be|must be|has been|has changed)|Plan:|No changes\.|Changes to Outputs:)' || echo "no resource changes reported"
echo '```'
