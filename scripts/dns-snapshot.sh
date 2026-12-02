#!/usr/bin/env bash
# Print the records a zone serves today, in the shape of the zone stack's
# `records` variable, by asking the zone's current authoritative nameserver.
#
#   scripts/dns-snapshot.sh <zone> [label ...]
#
# DNS cannot list a zone, so name every label you use (chat, api, id, ...).
# The apex is always included. Compare the result with the registrar's own
# record list before relying on it: anything not named here is not captured.
set -euo pipefail

[[ $# -ge 1 ]] || { sed -n '2,9p' "$0" >&2; exit 2; }
zone=${1%.}
shift
command -v dig >/dev/null || { echo "dig is required" >&2; exit 1; }

ns=$(dig +short NS "$zone" | head -n1)
[[ -n $ns ]] || { echo "no NS records found for the zone" >&2; exit 1; }

emit() {
  local name=$1 type=$2 line key content prio n=0
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    n=$((n + 1))
    key="$(tr '.' '_' <<<"${name%."$zone"}")_${type,,}_$n"
    [[ $name == "$zone" ]] && key="apex_${type,,}_$n"
    case $type in
      MX)
        prio=${line%% *}
        content=${line#* }
        printf '  %s = { name = "%s", type = "MX", content = "%s", priority = %s, ttl = 3600 }\n' \
          "$key" "$name" "${content%.}" "$prio"
        ;;
      TXT)
        # dig prints TXT data quoted, and splits long values into several
        # strings; join them back into one.
        content=$(sed -E 's/" "//g; s/^"//; s/"$//' <<<"$line")
        printf '  %s = { name = "%s", type = "TXT", content = "%s", ttl = 3600 }\n' \
          "$key" "$name" "${content//\"/\\\"}"
        ;;
      CNAME)
        printf '  %s = { name = "%s", type = "CNAME", content = "%s" }\n' "$key" "$name" "${line%.}"
        ;;
      *)
        printf '  %s = { name = "%s", type = "%s", content = "%s" }\n' "$key" "$name" "$type" "$line"
        ;;
    esac
  done < <(dig +short +norecurse "@$ns" "$type" "$name")
}

echo "records = {"
for type in A AAAA MX TXT CAA; do emit "$zone" "$type"; done
for label in "$@"; do
  name="$label.$zone"
  # A name with a CNAME has nothing else.
  if [[ -n $(dig +short +norecurse "@$ns" CNAME "$name") ]]; then
    emit "$name" CNAME
  else
    for type in A AAAA TXT; do emit "$name" "$type"; done
  fi
done
echo "}"
