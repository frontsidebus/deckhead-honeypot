#!/usr/bin/env bash
# Which of the variables and secrets the deploy workflow needs are missing?
# Read-only, and names only: no value is ever printed.
#
#   scripts/ci-preflight.sh github [--repo OWNER/REPO]   (or: make ci-preflight)
#       On an operator machine. Asks GitHub (through gh) which names exist on
#       the repository and on the `production` environment.
#   scripts/ci-preflight.sh plan | apply
#       In the deploy workflow. Looks at the job's own environment, where the
#       step has put each value under its GitHub name.
#
# DECKHEAD_SENSORS is a variable, not a secret, so its value is read and
# checked as well: it must be a JSON object with at least one sensor, each of
# a provider the fleet stack knows. The workflow applies with -auto-approve,
# and an empty map would plan the destruction of every sensor.
#
# Which provider tokens are needed follows from the sensors: a DigitalOcean
# token pair only with a DigitalOcean sensor, a Linode pair only with a Linode
# sensor, and nothing for AWS sensors, which are created with the role the job
# already has. A fleet on one provider never has to set another's secrets.
#
# Exit codes: 0 nothing missing, 1 something required is missing or unusable,
# 2 bad invocation or GitHub could not be asked.
set -uo pipefail

ROOT=${DECKHEAD_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
ENVIRONMENT=production
RUNBOOK="docs/runbooks/first-deploy.md, step 7"

usage() {
  echo "usage: $0 <github [--repo OWNER/REPO] | plan | apply>" >&2
  exit 2
}

mode=${1:-}
[[ $# -gt 0 ]] && shift
repo=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --repo)
      [[ $# -ge 2 && $mode == github ]] || usage
      repo=$2
      shift
      ;;
    *) usage ;;
  esac
  shift
done
case $mode in
  github | plan | apply) ;;
  *) usage ;;
esac

command -v jq >/dev/null || { echo "jq is not installed" >&2; exit 2; }

# ---------------------------------------------------------------- lookups
#
# has <kind> <name>: is the value there? Kinds are variable, secret (on the
# repository) and env-secret (visible to the apply job: on the environment,
# or on the repository).

VARS="" SECRETS="" ENV_SECRETS="" SENSORS="" REGION=""
# The providers of terraform/stacks/fleet (its sensors variable refuses any
# other). scripts/tests/test_provider_lists.py keeps the two in step.
PROVIDERS='["digitalocean", "linode", "aws"]'
REGION_RE='^[a-z]{2}(-[a-z]+)+-[0-9]$'
MISSING=() NOTES=()

load_github() {
  local vars
  command -v gh >/dev/null || { echo "gh is not installed" >&2; exit 2; }
  gh auth status >/dev/null 2>&1 || { echo "gh is not signed in; run: gh auth login" >&2; exit 2; }
  if [[ -z $repo ]]; then
    repo=$(cd "$ROOT" && gh repo view --json nameWithOwner --jq .nameWithOwner 2>/dev/null) ||
      { echo "cannot tell which GitHub repository this is; pass --repo OWNER/REPO" >&2; exit 2; }
  fi
  vars=$(gh variable list -R "$repo" --json name,value 2>/dev/null) ||
    { echo "could not list the variables of $repo (admin access to the repository is needed)" >&2; exit 2; }
  VARS=$(jq -r '.[].name' <<<"$vars")
  SENSORS=$(jq -r '.[] | select(.name == "DECKHEAD_SENSORS") | .value' <<<"$vars")
  REGION=$(jq -r '.[] | select(.name == "DECKHEAD_AWS_REGION") | .value' <<<"$vars")
  SECRETS=$(gh secret list -R "$repo" --json name --jq '.[].name' 2>/dev/null) ||
    { echo "could not list the secrets of $repo (admin access to the repository is needed)" >&2; exit 2; }
  if ! ENV_SECRETS=$(gh secret list -R "$repo" --env "$ENVIRONMENT" --json name --jq '.[].name' 2>/dev/null); then
    ENV_SECRETS=""
    NOTES+=("environment '$ENVIRONMENT' does not exist or cannot be read: create it with a required reviewer")
  fi
}

has() {
  local kind=$1 name=$2
  if [[ $mode != github ]]; then
    [[ -n ${!name:-} ]]
    return
  fi
  case $kind in
    variable) grep -qxF "$name" <<<"$VARS" ;;
    secret) grep -qxF "$name" <<<"$SECRETS" ;;
    env-secret) grep -qxF "$name" <<<"$ENV_SECRETS" || grep -qxF "$name" <<<"$SECRETS" ;;
  esac
}

# ----------------------------------------------------------------- report

label() {
  case $1 in
    env-secret) echo "secret ($ENVIRONMENT)" ;;
    *) echo "$1" ;;
  esac
}

need() {
  local kind=$1 name=$2
  if has "$kind" "$name"; then
    printf '  ok       %-19s %s\n' "$(label "$kind")" "$name"
  else
    printf '  MISSING  %-19s %s\n' "$(label "$kind")" "$name"
    MISSING+=("$name")
  fi
}

optional() {
  local kind=$1 name=$2 without=$3
  if has "$kind" "$name"; then
    printf '  ok       %-19s %s\n' "$(label "$kind")" "$name"
  else
    printf '  not set  %-19s %s (optional: %s)\n' "$(label "$kind")" "$name" "$without"
  fi
}

# Says what is wrong with the sensors map, or nothing when it is usable.
sensors_problem() {
  local json=$1
  if [[ -z ${json//[[:space:]]/} ]]; then
    echo "is not set"
  elif ! jq -es 'length == 1' >/dev/null 2>&1 <<<"$json"; then
    echo "is not valid JSON"
  elif ! jq -e 'type == "object" and all(.[]; type == "object")' >/dev/null 2>&1 <<<"$json"; then
    echo "is not a JSON object of sensors keyed by sensor id"
  elif ! jq -e 'length > 0' >/dev/null 2>&1 <<<"$json"; then
    echo "is an empty map, which would plan the destruction of every sensor"
  elif ! jq -e --argjson known "$PROVIDERS" 'all(.[]; .provider as $p | $known | index($p))' >/dev/null 2>&1 <<<"$json"; then
    echo "has a sensor whose provider is not digitalocean, linode or aws"
  fi
}

uses_provider() { jq -e --arg p "$1" 'any(.[]; .provider == $p)' >/dev/null 2>&1 <<<"$SENSORS"; }

# Is an AWS sensor in a region other than the core stack's? The apply role is
# only allowed the regions the bootstrap stack was given.
aws_sensor_elsewhere() {
  jq -e --arg core "${REGION:-us-east-1}" 'any(.[]; .provider == "aws" and .region != $core)' >/dev/null 2>&1 <<<"$SENSORS"
}

# ------------------------------------------------------------------- main

if [[ $mode == github ]]; then
  load_github
  echo "Deploy workflow preflight for $repo (names only; nothing is changed)"
else
  SENSORS=${DECKHEAD_SENSORS:-}
  REGION=${DECKHEAD_AWS_REGION:-}
  echo "Deploy workflow preflight, $mode job (names only)"
fi

problem=$(sensors_problem "$SENSORS")
if [[ -z $problem ]]; then
  printf '  ok       %-19s %s\n' variable DECKHEAD_SENSORS
  uses_provider digitalocean && want_do=1 || want_do=0
  uses_provider linode && want_li=1 || want_li=0
  # Nothing is required for it, and nothing is checked from here: the note is
  # the one thing an operator has to have done by hand.
  if aws_sensor_elsewhere; then
    NOTES+=("an AWS sensor is outside the core region: that region must be in sensor_regions of terraform/bootstrap, applied by hand, or the apply is denied")
  fi
else
  printf '  UNUSABLE %-19s %s %s\n' variable DECKHEAD_SENSORS "$problem"
  MISSING+=("DECKHEAD_SENSORS")
  # Without the map there is no telling which providers are in use.
  want_do=1 want_li=0
fi

[[ $mode == apply ]] || need variable AWS_PLAN_ROLE_ARN
[[ $mode == plan ]] || need variable AWS_APPLY_ROLE_ARN
need variable TF_STATE_BUCKET
# A variable, not a secret, so its value can be checked. Unset means us-east-1.
if [[ -z $REGION ]]; then
  printf '  not set  %-19s %s (optional: %s)\n' variable DECKHEAD_AWS_REGION "us-east-1 is used"
elif [[ $REGION =~ $REGION_RE ]]; then
  printf '  ok       %-19s %s\n' variable DECKHEAD_AWS_REGION
else
  printf '  UNUSABLE %-19s %s %s\n' variable DECKHEAD_AWS_REGION "is not an AWS region name"
  MISSING+=("DECKHEAD_AWS_REGION")
fi
need secret TF_STATE_KMS_KEY_ARN
need secret DECKHEAD_ZONE
need secret DECKHEAD_ID_HOST
need secret DECKHEAD_LETSENCRYPT_EMAIL
optional secret DECKHEAD_ALARM_EMAIL "alarms are raised but nobody is emailed"

if [[ $want_do -eq 1 ]]; then
  [[ $mode == apply ]] || need secret DIGITALOCEAN_TOKEN_READ
  [[ $mode == plan ]] || need env-secret DIGITALOCEAN_TOKEN
fi
if [[ $want_li -eq 1 ]]; then
  [[ $mode == apply ]] || need secret LINODE_TOKEN_READ
  [[ $mode == plan ]] || need env-secret LINODE_TOKEN
fi

if has secret CLOUDFLARE_ZONE_ID; then
  printf '  ok       %-19s %s\n' secret CLOUDFLARE_ZONE_ID
  [[ $mode == apply ]] || need secret CLOUDFLARE_API_TOKEN_READ
  [[ $mode == plan ]] || need env-secret CLOUDFLARE_API_TOKEN
else
  printf '  not set  %-19s %s (optional: %s)\n' secret CLOUDFLARE_ZONE_ID "the workflow leaves DNS alone"
fi

for note in "${NOTES[@]}"; do printf '  note     %s\n' "$note"; done

if [[ ${#MISSING[@]} -gt 0 ]]; then
  list=$(IFS=,; echo "${MISSING[*]}")
  list=${list//,/, }
  echo
  echo "Preflight failed: ${#MISSING[@]} required value(s) missing or unusable: $list" >&2
  echo "Nothing was planned or applied. Set them as described in $RUNBOOK." >&2
  [[ ${GITHUB_ACTIONS:-} == true ]] && echo "::error title=deploy preflight::missing or unusable: $list ($RUNBOOK)"
  exit 1
fi
echo
echo "Nothing required is missing."
[[ $mode != github ]] || echo "Not checked: that the values are right, or that DECKHEAD_SENSORS matches the fleet's terraform.tfvars."
