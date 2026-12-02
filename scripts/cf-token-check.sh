#!/usr/bin/env bash
# Check that CLOUDFLARE_API_TOKEN reaches child processes and works for the
# zone the core stack manages, for user-owned and account-owned tokens alike.
# Read-only: two GET requests, nothing changes.
#
#   scripts/cf-token-check.sh        (or: make cf-token-check)
#
# This script is a child process, exactly like `make` and `terraform`. If it
# cannot see the token, neither can they. The token is passed to curl on
# stdin and is never printed.
set -uo pipefail

ROOT=${DECKHEAD_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
API=https://api.cloudflare.com/client/v4
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; }
fix() { printf '        -> %s\n' "$1"; }

for t in curl jq; do command -v "$t" >/dev/null || { bad "$t is not installed"; exit 1; }; done

echo "1. Is the token in the environment?"
if [[ -z ${CLOUDFLARE_API_TOKEN+x} ]]; then
  bad "CLOUDFLARE_API_TOKEN is not in the environment of this script"
  fix "it is unset, or set but not exported, in the shell you ran this from"
  fix "run:  export CLOUDFLARE_API_TOKEN   (after setting it), then run this again"
  others=$(env | sed -n 's/^\(CLOUDFLARE[A-Z_]*\|CF_[A-Z_]*\)=.*/\1/p' | tr '\n' ' ')
  [[ -n $others ]] && fix "other Cloudflare variables that are set: $others"
  exit 1
fi
len=${#CLOUDFLARE_API_TOKEN}
if [[ $len -eq 0 ]]; then
  bad "CLOUDFLARE_API_TOKEN is exported but empty"
  fix "set it again; the paste probably did not land"
  exit 1
fi
if [[ $CLOUDFLARE_API_TOKEN =~ [[:space:]] ]]; then
  bad "the token contains whitespace or a newline ($len characters)"
  fix "set it again without spaces or quotes around it"
  exit 1
fi
ok "exported, $len characters (40 for older tokens, longer with a prefix for newer ones)"

get() {
  local path=$1
  shift
  printf 'header = "Authorization: Bearer %s"\n' "$CLOUDFLARE_API_TOKEN" | curl -sS -m 20 -K - "$@" "$API$path"
}
errors() { jq -c '[.errors[]? | {code, message}]' <<<"$1" 2>/dev/null || echo "unreadable reply"; }

# After a failed zone read: what does the token reach at all? Prints status
# codes, counts and yes/no only.
probe() { # <label> <path>
  local r h
  r=$(get "$2" -w '\n%{http_code}') || { printf '        %-34s unreachable\n' "$1"; return; }
  h=${r##*$'\n'} r=${r%$'\n'*}
  printf '        %-34s HTTP %s %s\n' "$1" "$h" "$(jq -r 'if .success then "ok" else ([.errors[]? | "\(.code) \(.message)"] | join("; ")) end' <<<"$r" 2>/dev/null)"
  last=$r
}
diagnose() {
  local acct last=""
  echo "   What the token can reach:"
  acct=$(sed -n 's/^cloudflare_account_id *= *"\([0-9a-f]\{32\}\)".*/\1/p' "$ROOT/terraform/stacks/zone/terraform.tfvars" 2>/dev/null)
  if [[ -n $acct ]]; then
    probe "account token verify" "/accounts/$acct/tokens/verify"
    printf '        %-34s %s\n' "  status" "$(jq -r '.result.status // "-"' <<<"$last" 2>/dev/null)"
  else
    echo "        (no cloudflare_account_id in the zone stack's terraform.tfvars; verify skipped)"
  fi
  probe "list zones" "/zones?per_page=50"
  printf '        %-34s %s\n' "  zones visible" "$(jq -r '.result | length' <<<"$last" 2>/dev/null || echo "-")"
  printf '        %-34s %s\n' "  core's zone id among them" "$(jq -r --arg z "$zone" 'if any(.result[]?; .id == $z) then "yes" else "NO" end' <<<"$last" 2>/dev/null || echo "-")"
  probe "read core's zone" "/zones/$zone"
  probe "list its DNS records" "/zones/$zone/dns_records?per_page=1"
}

echo "2. Does Cloudflare recognise it as a user-owned token?"
# Informational only. Account-owned tokens (Manage Account > Account API
# Tokens) are valid but unknown to this endpoint; step 3 is the real test.
reply=$(get /user/tokens/verify) || { bad "could not reach api.cloudflare.com"; exit 1; }
if [[ $(jq -r '.success' <<<"$reply" 2>/dev/null) == true ]]; then
  status=$(jq -r '.result.status' <<<"$reply")
  [[ $status == active ]] && ok "user-owned token, active" || { bad "token status is '$status'"; exit 1; }
else
  printf '  note  not a user-owned token: %s\n' "$(errors "$reply")"
  fix "normal for an account-owned token; if step 3 also fails, the token is wrong"
fi

echo "3. Can it read the zone the core stack manages?"
tfvars=$ROOT/terraform/stacks/core/terraform.tfvars
zone=$(sed -n 's/^cloudflare_zone_id *= *"\([0-9a-f]\{32\}\)".*/\1/p' "$tfvars" 2>/dev/null)
if [[ -z $zone ]]; then
  bad "no cloudflare_zone_id found in $tfvars"
  exit 1
fi
reply=$(get "/zones/$zone/dns_records?per_page=1" -w '\n%{http_code}') || { bad "could not reach api.cloudflare.com"; exit 1; }
http=${reply##*$'\n'} reply=${reply%$'\n'*}
if [[ $(jq -r '.success' <<<"$reply" 2>/dev/null) != true ]]; then
  bad "cannot list DNS records in the zone (HTTP $http): $(errors "$reply")"
  fix "the lines below say why: a wrong token, a client IP filter, or a missing permission"
  fix "the token needs DNS: Edit on this zone (DNS: Read is enough for a plan)"
  diagnose
  exit 1
fi
ok "can read DNS records ($(jq -r '.result_info.total_count' <<<"$reply") in the zone)"

echo
echo "All checks passed. 'make apply-core' run from this same shell will see the token."
echo "Not tested: write access (DNS: Edit). That would need a change to a record."
