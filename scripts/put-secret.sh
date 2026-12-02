#!/usr/bin/env bash
# Write one SSM SecureString under /deckhead/ (ARCHITECTURE.md 7). The value is read from
# stdin: typed without echo on a terminal, or piped. It is never an argument of any process
# and never printed.
#
#   scripts/put-secret.sh NAME [--region REGION] [--dry-run]
#
#   NAME   /deckhead/... or the part after /deckhead/, e.g. bait-seed,
#          oauth2/console/client-secret
#
#   scripts/put-secret.sh oauth2/console/client-secret            # prompts, no echo
#   openssl rand -hex 32 | scripts/put-secret.sh bait-seed        # one trailing newline is dropped
#
# No KMS key is named: the parameter gets the account's default aws/ssm key, which is the one
# the mgmt instance role can decrypt with. Run it with operator credentials (the instance
# role cannot write parameters).
# The mgmt node picks a changed parameter up on its next deploy: scripts/mgmt-sync.sh.
# Needs aws (v2) and python3. Exit codes: 0 written, 1 failed, 2 usage.
set -euo pipefail

usage() { sed -n '2,18p' "$0"; }
name="" region=${AWS_REGION:-us-east-1} dry=0
while (($#)); do
  case $1 in
    --region) [[ -n ${2:-} ]] || { echo "--region needs a value" >&2; exit 2; }; region=$2; shift ;;
    --dry-run) dry=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) [[ -z $name ]] || { echo "one NAME only" >&2; exit 2; }; name=$1 ;;
  esac
  shift
done
[[ -n $name ]] || { usage >&2; exit 2; }
[[ $name == /deckhead/* ]] || name=/deckhead/${name#/}
[[ $name =~ ^/deckhead(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+$ ]] || { echo "put-secret: bad parameter name: $name" >&2; exit 2; }
[[ $region =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || { echo "put-secret: bad region: $region" >&2; exit 2; }
for c in aws python3; do command -v "$c" >/dev/null || { echo "put-secret: $c not found" >&2; exit 1; }; done

if [[ -t 0 ]]; then
  read -rsp "value for $name (no echo): " value; echo >&2
  read -rsp "again: " again; echo >&2
  [[ $value == "$again" ]] || { echo "put-secret: the two entries differ" >&2; exit 1; }
  unset again
else
  value=$(cat)   # command substitution drops trailing newlines
fi
[[ -n $value ]] || { echo "put-secret: empty value" >&2; exit 1; }
[[ $value != *$'\n'* ]] || { echo "put-secret: the value spans several lines" >&2; exit 1; }

if ((dry)); then
  echo "put-secret: would write $name (SecureString, ${#value} characters) in $region"
  exit 0
fi

# The request goes to the CLI as --cli-input-json on stdin. The CLI needs a seekable file
# (a pipe fails), so it is a private temp file that is already unlinked when aws starts.
dir=$(mktemp -d "$( [[ -d /dev/shm && -w /dev/shm ]] && echo /dev/shm || echo "${TMPDIR:-/tmp}" )/put-secret.XXXXXX")
trap 'rm -rf "$dir"' EXIT
(
  umask 077
  printf '%s' "$value" | NAME=$name python3 -c '
import json, os, sys
body = {"Name": os.environ["NAME"], "Value": sys.stdin.read(), "Type": "SecureString", "Overwrite": True}
json.dump(body, sys.stdout)' >"$dir/request.json"
)
unset value
exec 3<"$dir/request.json"
rm -f "$dir/request.json"
if aws ssm put-parameter --region "$region" --cli-input-json file:///dev/stdin --query Version --output text <&3 >"$dir/version"; then
  echo "put-secret: wrote $name (version $(cat "$dir/version")) in $region"
else
  echo "put-secret: aws ssm put-parameter failed for $name" >&2
  exit 1
fi
