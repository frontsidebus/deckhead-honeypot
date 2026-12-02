#!/usr/bin/env bash
# Adopt a zone that already exists on Cloudflare into the zone stack, without
# deleting or recreating anything.
#
#   CLOUDFLARE_API_TOKEN=... scripts/dns-adopt.sh <zone> [--force]
#
# Reads the zone and its records from the Cloudflare API (read-only) and
# writes two git-ignored files in terraform/stacks/zone:
#
#   terraform.tfvars   account id, zone and every record as it is served now
#   imports.tf         one import block for the zone and one per record
#
# Then `scripts/tf.sh zone plan` shows what Terraform would change (it should
# be imports plus small in-place updates, never a create or destroy), and
# `apply` adopts everything. Delete imports.tf afterwards.
#
# The token needs Zone: Read and DNS: Read. It is passed to curl on stdin and
# never appears in a command line.
set -euo pipefail

ROOT=${DECKHEAD_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
DIR="$ROOT/terraform/stacks/zone"
API=https://api.cloudflare.com/client/v4
# Types the records module manages through `content`. Others are reported and
# left alone.
TYPES='["A","AAAA","CNAME","TXT","MX","NS"]'

force=0 zone=""
for a in "$@"; do
  case $a in
    --force) force=1 ;;
    -h | --help) sed -n '2,19p' "$0"; exit 0 ;;
    -*) echo "unknown option: $a" >&2; exit 2 ;;
    *) [[ -z $zone ]] || { echo "unexpected argument: $a" >&2; exit 2; }; zone=${a%.} ;;
  esac
done
[[ -n $zone ]] || { sed -n '2,19p' "$0" >&2; exit 2; }
: "${CLOUDFLARE_API_TOKEN:?export CLOUDFLARE_API_TOKEN (Zone: Read and DNS: Read)}"
for t in curl jq; do command -v "$t" >/dev/null || { echo "$t is required" >&2; exit 1; }; done

for f in terraform.tfvars imports.tf; do
  [[ ! -e $DIR/$f || $force -eq 1 ]] || { echo "$DIR/$f exists; pass --force to overwrite it" >&2; exit 1; }
done

api() {
  local body
  body=$(printf 'header = "Authorization: Bearer %s"\n' "$CLOUDFLARE_API_TOKEN" | curl -sS -m 30 -K - "$API$1") ||
    { echo "request to Cloudflare failed: $1" >&2; exit 1; }
  jq -e '.success == true' <<<"$body" >/dev/null 2>&1 ||
    { echo "Cloudflare refused $1: $(jq -c '.errors' <<<"$body" 2>/dev/null || echo "unreadable reply")" >&2; exit 1; }
  printf '%s' "$body"
}

zones=$(api "/zones?name=$zone")
[[ $(jq '.result | length' <<<"$zones") -eq 1 ]] ||
  { echo "the token cannot see exactly one zone with that name" >&2; exit 1; }
zone_id=$(jq -er '.result[0].id' <<<"$zones")
account_id=$(jq -er '.result[0].account.id' <<<"$zones")

records=$(api "/zones/$zone_id/dns_records?per_page=1000")
total=$(jq '.result_info.total_count' <<<"$records")
got=$(jq '.result | length' <<<"$records")
[[ $total -eq $got ]] || { echo "the zone has $total records but only $got were returned" >&2; exit 1; }

# One row per adoptable record, with a stable key: <label>_<type>_<n>.
rows=$(jq -c --arg zone "$zone" --argjson types "$TYPES" '
  [.result[] | select(.type as $t | $types | index($t))]
  | sort_by(.name, .type, .content)
  | group_by([.name, .type])
  | map(to_entries[] | .key as $i | .value
      | (if .name == $zone then "apex" else (.name | rtrimstr("." + $zone)) end
         | ascii_downcase | gsub("[^a-z0-9]"; "_")) as $label
      | {key: "\($label)_\(.type | ascii_downcase)_\($i + 1)", id, name, type, content,
         ttl: (if .ttl < 60 then 300 else .ttl end), priority, proxied})
' <<<"$records")

umask 077
{
  echo "# Written by scripts/dns-adopt.sh from the live zone. Git-ignored."
  echo "cloudflare_account_id = \"$account_id\""
  echo "zone                  = \"$zone\""
  echo
  echo "records = {"
  # tojson gives a valid HCL string once template markers are escaped.
  jq -r '
    def hs: tojson | gsub("\\$\\{"; "$${") | gsub("%\\{"; "%%{");
    .[] | "  \(.key) = { name = \(.name | hs), type = \(.type | hs), content = \(.content | hs), ttl = \(.ttl)"
          + (if .priority != null then ", priority = \(.priority)" else "" end) + " }"
  ' <<<"$rows"
  echo "}"
} >"$DIR/terraform.tfvars"

{
  echo "# Written by scripts/dns-adopt.sh. Git-ignored. Delete after the first apply."
  printf 'import {\n  to = cloudflare_zone.this\n  id = "%s"\n}\n' "$zone_id"
  jq -r --arg z "$zone_id" '
    .[] | "import {\n  to = module.records.cloudflare_dns_record.this[\(.key | tojson)]\n  id = \"\($z)/\(.id)\"\n}"
  ' <<<"$rows"
} >"$DIR/imports.tf"

echo "adopting $(jq length <<<"$rows") record(s) of $total:"
jq -r '.[] | "  \(.type)\t\(.name)" + (if .proxied then "\tPROXIED: terraform will switch it to DNS only" else "" end)' <<<"$rows"
jq -r --argjson types "$TYPES" '
  .result[] | select(.type as $t | $types | index($t) | not)
  | "  skipped \(.type)\t\(.name)\t(not managed by the records module; left as it is)"' <<<"$records"
cat <<EOF

wrote $DIR/terraform.tfvars
wrote $DIR/imports.tf

next:
  scripts/tf.sh zone init
  scripts/tf.sh zone plan     # expect imports and in-place updates; no create, no destroy
  scripts/tf.sh zone apply
  rm $DIR/imports.tf
EOF
