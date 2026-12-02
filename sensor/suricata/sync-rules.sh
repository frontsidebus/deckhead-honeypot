#!/usr/bin/env bash
# Refresh the vendored ThreatDefence Suricata rules from a local checkout of
# https://github.com/ThreatDefence/agentic-attack-detections.
#
# The checkout is treated as data: only *.rules files are copied, nothing in
# it is executed. Review the diff before committing.
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1" ]]; then
  echo "usage: $0 <path-to-agentic-attack-detections-checkout>" >&2
  exit 2
fi

src=$(cd "$1" && pwd)
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dest="$here/rules/threatdefence"
upstream_url="https://github.com/ThreatDefence/agentic-attack-detections"

[[ -d "$src/behaviors/suricata" && -f "$src/LICENSE" ]] || {
  echo "$src does not look like the upstream repository" >&2
  exit 1
}

commit=$(git -C "$src" rev-parse HEAD)

mkdir -p "$dest"
find "$dest" -maxdepth 1 -type f -name '*.rules' -delete

count=0
while IFS= read -r -d '' file; do
  [[ -L "$file" ]] && continue
  install -m 0644 "$file" "$dest/$(basename "$file")"
  count=$((count + 1))
done < <(find "$src/behaviors/suricata" "$src"/frameworks/*/suricata -maxdepth 1 -type f -name '*.rules' -print0 | sort -z)

{
  echo "ThreatDefence agentic attack detections (Suricata rules)"
  echo
  echo "Source:  $upstream_url"
  echo "Commit:  $commit"
  echo "Paths:   behaviors/suricata/*.rules, frameworks/*/suricata/*.rules"
  echo "Files:   $count, copied unmodified by sensor/suricata/sync-rules.sh"
  echo
  echo "The *-ip.rules files list addresses reported by upstream as attacker"
  echo "infrastructure. They are third-party indicators, not Deckhead addresses."
  echo
  echo "Licence (MIT), from the upstream LICENSE file:"
  echo
  cat "$src/LICENSE"
} > "$dest/NOTICE"

echo "copied $count rule files from $commit"
