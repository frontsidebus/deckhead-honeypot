#!/usr/bin/env bash
# Before changing nameservers at the registrar: check that the new
# nameservers answer every managed record the same way the current ones do.
#
#   scripts/dns-compare.sh            # reads the zone stack's outputs
#   scripts/dns-compare.sh --json F   # records and name_servers from a file
#
# Exits 0 only if every record matches. Records that exist only on the new
# side (new names) are reported as "new" and do not fail the check.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
command -v dig >/dev/null || { echo "dig is required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

if [[ ${1:-} == --json ]]; then
  [[ -n ${2:-} ]] || { echo "--json needs a file" >&2; exit 2; }
  out=$(cat "$2")
else
  out=$(terraform -chdir="$root/terraform/stacks/zone" output -json)
fi

new_ns=$(jq -r '.name_servers.value[0]' <<<"$out")
[[ -n $new_ns && $new_ns != null ]] || { echo "no name_servers in the outputs" >&2; exit 1; }

answers() { dig +short +norecurse "@$1" "$2" "$3" | sed -E 's/" "//g' | sort; }

zone=$(jq -r '.zone.value' <<<"$out")
old_ns=$(dig +short NS "$zone" | head -n1)
[[ -n $old_ns ]] || { echo "cannot find current nameservers for the zone" >&2; exit 1; }
if [[ ${old_ns%.} == "${new_ns%.}" ]]; then
  echo "the zone already uses the new nameservers; nothing to compare" >&2
  exit 0
fi

fail=0
while IFS=$'\t' read -r name type; do
  old=$(answers "$old_ns" "$type" "$name")
  new=$(answers "$new_ns" "$type" "$name")
  if [[ -z $old && -n $new ]]; then
    printf 'new    %-5s %s\n' "$type" "$name"
  elif [[ $old == "$new" ]]; then
    printf 'same   %-5s %s\n' "$type" "$name"
  else
    printf 'DIFF   %-5s %s\n         current: %s\n         new:     %s\n' \
      "$type" "$name" "${old//$'\n'/, }" "${new//$'\n'/, }"
    fail=1
  fi
done < <(jq -r '.records.value | map([.name, .type]) | unique | .[] | @tsv' <<<"$out")

if ((fail)); then
  echo "differences found: do not change nameservers yet" >&2
  exit 1
fi
echo "all managed records match"
