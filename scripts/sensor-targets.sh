#!/usr/bin/env bash
# Print one -target argument per line for every module in the fleet stack that
# creates sensor hosts: the modules named sensor_<provider>. If the stack has
# a module "tripwire", its target follows them on the last line.
#
# The deploy workflow uses the list to finish a sensor replacement after a
# failed apply. Reading the names from the stack means a new provider's
# module is covered without the workflow being edited, as long as it follows
# the naming.
#
# The tripwire is in the list because its `origin` rule holds the sensors'
# addresses. A replacement gives every sensor a new address, and each new
# sensor signs in a couple of minutes after it boots. If the rule were left
# for the next full apply, those sign-ins would set off the alarm.
#
# Exit codes: 0 at least one sensor module found, 1 none (the caller must not
# go on: an apply with no -target is an apply of everything). The tripwire
# alone is not enough: this is for finishing a sensor replacement.
set -euo pipefail

dir=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/terraform/stacks/fleet}

# A missing directory gives an empty list, and so the error below.
config=$(cat "$dir"/*.tf 2>/dev/null || true)
targets=$(sed -nE 's/^module "(sensor_[a-z0-9_]+)" *\{.*/-target=module.\1/p' <<<"$config" | sort -u)
if [[ -z $targets ]]; then
  echo "sensor-targets: no module \"sensor_<provider>\" found in $dir" >&2
  exit 1
fi
echo "$targets"
if grep -qE '^module "tripwire" *\{' <<<"$config"; then
  echo "-target=module.tripwire"
fi
