#!/usr/bin/env bash
# Print one -target argument per line for every module in the fleet stack that
# creates sensor hosts: the modules named sensor_<provider>.
#
# The deploy workflow uses the list to finish a sensor replacement after a
# failed apply. Reading the names from the stack means a new provider's
# module is covered without the workflow being edited, as long as it follows
# the naming.
#
# Exit codes: 0 at least one module found, 1 none (the caller must not go on:
# an apply with no -target is an apply of everything).
set -euo pipefail

dir=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/terraform/stacks/fleet}

# A missing directory gives an empty list, and so the error below.
targets=$({ cat "$dir"/*.tf 2>/dev/null || true; } | sed -nE 's/^module "(sensor_[a-z0-9_]+)" *\{.*/-target=module.\1/p' | sort -u)
if [[ -z $targets ]]; then
  echo "sensor-targets: no module \"sensor_<provider>\" found in $dir" >&2
  exit 1
fi
echo "$targets"
