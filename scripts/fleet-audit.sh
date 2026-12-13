#!/usr/bin/env bash
# Is Deckhead paying for sensor instances it is not using?
# Read-only: GET requests only. The fleet-audit workflow runs it every day.
#
#   DIGITALOCEAN_TOKEN=... LINODE_TOKEN=... \
#     DECKHEAD_SENSORS='{"do-nyc3-01":{...},"li-us-east-01":{...}}' scripts/fleet-audit.sh
#
# AWS is asked through the aws CLI with whatever credentials the environment
# gives it: in the workflow a short-lived session of the read-only plan role,
# taken through GitHub's OIDC token, never a stored access key. By hand,
# AWS_PROFILE=<a read-only profile> does the same. It looks in the region of
# every configured AWS sensor and in AWS_REGION; name more, comma-separated,
# in DECKHEAD_AWS_REGIONS (a region a sensor was removed from, say).
#
# A sensor is replaced by creating the new instance first and destroying the
# old one at the end of the same apply. If that apply fails in between, the old
# instance keeps running, keeps shipping logs under the same sensor id and
# keeps costing money, and nothing else says so. The deploy workflow cleans up
# after such a failure; this is the check that it worked, and it also finds
# instances that no Terraform state knows.
#
# Every instance tagged `deckhead` should be the one instance of a configured
# sensor. Exit 1 and say which when:
#   - a sensor has more than one instance (the older ones are leftovers);
#   - an instance belongs to no configured sensor;
#   - a configured sensor has no instance.
# Reserved addresses that are assigned to nothing are listed as a note: they
# are billed while unassigned. DigitalOcean's carry no tag, so this cannot
# tell whose they are; Linode's and AWS's do, and only Deckhead's are counted.
#
# Every provider is looked at whose credentials are set, and every provider
# that has a configured sensor must be: missing credentials for one of those
# is exit 2, like anything else that stops this from looking. A provider with
# no credentials and no sensors is skipped, and the output says so.
#
# Tokens go to curl on stdin and are never printed. No address is printed.
#
# Adding a provider: write audit_<provider>, which lists that provider's
# instances as [{sensor, id, created, status}], hands them to `findings` and
# returns non-zero if it could not look; then add the provider to PROVIDERS
# and to the three tables below it. TOKEN_VAR is the environment variable
# that means "there are credentials for this provider", or several names of
# which any one will do.
set -uo pipefail

TAG=${DECKHEAD_TAG:-deckhead}

PROVIDERS=(digitalocean linode aws)
declare -A NAME=([digitalocean]="DigitalOcean" [linode]="Linode" [aws]="AWS")
# AWS: the first is what aws-actions/configure-aws-credentials exports for an
# OIDC session, the second what an operator sets.
declare -A TOKEN_VAR=([digitalocean]=DIGITALOCEAN_TOKEN [linode]=LINODE_TOKEN [aws]="AWS_ACCESS_KEY_ID AWS_PROFILE")
declare -A MODULE=([digitalocean]=module.sensor_digitalocean [linode]=module.sensor_linode [aws]=module.sensor_aws)

for t in curl jq; do command -v "$t" >/dev/null || { echo "fleet-audit: $t is not installed" >&2; exit 2; }; done
jq -e 'type == "object"' >/dev/null 2>&1 <<<"${DECKHEAD_SENSORS:-}" || { echo "fleet-audit: DECKHEAD_SENSORS is not a JSON object" >&2; exit 2; }
# The tag goes into a URL and into a JSON header.
[[ $TAG =~ ^[A-Za-z0-9_-]+$ ]] || { echo "fleet-audit: DECKHEAD_TAG may only contain letters, digits, - and _" >&2; exit 2; }

REPORT=""   # one finding per line, from every provider
TARGETS=""  # -target arguments for the providers that have findings

# get TOKEN BASE PATH [curl arguments...]
get() {
  local token=$1 base=$2 path=$3 reply
  shift 3
  reply=$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -sS -m 30 -K - -w '\n%{http_code}' "$@" "$base$path") || return 1
  [[ ${reply##*$'\n'} == 200 ]] || { echo "fleet-audit: GET ${path%%\?*} answered HTTP ${reply##*$'\n'}" >&2; return 1; }
  printf '%s' "${reply%$'\n'*}"
}

configured() { jq --arg p "$1" '[.[] | select(.provider == $p)] | length' <<<"$DECKHEAD_SENSORS"; }

# findings PROVIDER NOUN INSTANCES
# INSTANCES is a JSON array of {sensor, id, created, status}: every instance
# the provider has for this fleet, with the sensor id each one belongs to.
# Compares it with the configured sensors of that provider and adds what is
# wrong to REPORT.
findings() {
  local provider=$1 noun=$2 instances=$3 lines
  lines=$(jq -r --argjson sensors "$DECKHEAD_SENSORS" --arg provider "$provider" --arg noun "$noun" '
    ($sensors | to_entries | map(select(.value.provider == $provider) | .key)) as $want
    | (group_by(.sensor) | map({sensor: .[0].sensor, all: sort_by(.created)})) as $by
    | [ $by[] | select(.sensor as $n | $want | index($n)) | select(.all | length > 1)
        | .all[:-1][] | "LEFTOVER  \(.sensor)  \($noun) \(.id)  created \(.created)  (\(.status)); a newer \($noun) has this sensor id" ]
    + [ $by[] | select(.sensor as $n | $want | index($n) | not)
        | .all[] | "UNKNOWN   \(.sensor)  \($noun) \(.id)  created \(.created)  (\(.status)); no configured sensor has this id" ]
    + [ $want[] | select(. as $n | $by | map(.sensor) | index($n) | not) | "MISSING   \(.)  has no \($noun)" ]
    | .[]' <<<"$instances") || { echo "fleet-audit: could not read the ${NAME[$provider]} $noun list" >&2; return 1; }
  [[ -z $lines ]] && return 0
  REPORT+="$lines"$'\n'
  TARGETS+=" -target=${MODULE[$provider]}"
}

# A droplet's name is its sensor id.
audit_digitalocean() {
  local api=${DIGITALOCEAN_API:-https://api.digitalocean.com/v2} droplets instances ips idle
  droplets=$(get "$DIGITALOCEAN_TOKEN" "$api" "/droplets?tag_name=$TAG&per_page=200") || return 1
  [[ $(jq -r '.links.pages.next // empty' <<<"$droplets") == "" ]] || { echo "fleet-audit: more than 200 droplets tagged $TAG; this script reads one page" >&2; return 1; }
  instances=$(jq -c '[.droplets[] | {sensor: .name, id, created: .created_at, status}]' <<<"$droplets") || { echo "fleet-audit: could not read the droplet list" >&2; return 1; }
  echo "fleet-audit: $(jq length <<<"$instances") droplet(s) tagged $TAG, $(configured digitalocean) DigitalOcean sensor(s) configured"

  if ips=$(get "$DIGITALOCEAN_TOKEN" "$api" "/reserved_ips?per_page=200") && idle=$(jq '[.reserved_ips[] | select(.droplet == null)] | length' <<<"$ips"); then
    [[ $idle == 0 ]] || echo "fleet-audit: note: $idle reserved address(es) in this account are assigned to no droplet and are billed while they are (they have no tag, so they may not be Deckhead's)"
  else
    echo "fleet-audit: note: reserved addresses could not be listed"
  fi

  findings digitalocean droplet "$instances"
}

# A Linode's label is its sensor id plus a suffix that changes with every
# rebuild (labels are unique per account, and old and new exist together for
# a moment), so the sensor is read from the deckhead-sensor-<id> tag. An
# instance without that tag is taken by its label.
audit_linode() {
  local api=${LINODE_API:-https://api.linode.com/v4} reply instances ips idle
  reply=$(get "$LINODE_TOKEN" "$api" "/linode/instances?page_size=500" -H "X-Filter: {\"tags\":\"$TAG\"}") || return 1
  [[ $(jq -r '.pages // 1' <<<"$reply") == 1 ]] || { echo "fleet-audit: more than 500 Linode instances tagged $TAG; this script reads one page" >&2; return 1; }
  # The tag is checked again here so that the result does not depend on the
  # API having applied the filter.
  instances=$(jq -c --arg tag "$TAG" '
    [.data[] | select((.tags // []) | index($tag))
     | {sensor: (((.tags // []) | map(select(startswith($tag + "-sensor-")) | ltrimstr($tag + "-sensor-")) | first) // .label),
        id, created, status}]' <<<"$reply") || { echo "fleet-audit: could not read the Linode instance list" >&2; return 1; }
  echo "fleet-audit: $(jq length <<<"$instances") Linode instance(s) tagged $TAG, $(configured linode) Linode sensor(s) configured"

  if ips=$(get "$LINODE_TOKEN" "$api" "/networking/reserved/ips?page_size=500") &&
    idle=$(jq --arg tag "$TAG" '[.data[] | select(.linode_id == null and ((.tags // []) | index($tag)))] | length' <<<"$ips"); then
    [[ $idle == 0 ]] || echo "fleet-audit: note: $idle reserved Linode address(es) tagged $TAG are assigned to no instance and are billed while they are"
  else
    echo "fleet-audit: note: reserved Linode addresses could not be listed"
  fi

  findings linode instance "$instances"
}

# An EC2 instance's Name is its sensor id, but names are free text on AWS, so
# the sensor is read from the deckhead-sensor tag that modules/sensor-aws
# sets. Only instances that also carry Project = deckhead are asked for,
# which leaves out the mgmt node (it has no sensor tag) and everything else
# in the account. Terminated instances stay listed for about an hour and are
# not counted.
audit_aws() {
  local regions region reply part instances='[]' idle=0 n addresses=ok
  command -v aws >/dev/null || { echo "fleet-audit: the aws CLI is not installed" >&2; return 1; }
  regions=$(jq -r --arg more "${DECKHEAD_AWS_REGIONS:-},${AWS_REGION:-${AWS_DEFAULT_REGION:-}}" '
    [.[] | select(.provider == "aws") | .region // empty] + ($more | split(",") | map(select(. != ""))) | unique | .[]' <<<"$DECKHEAD_SENSORS") ||
    { echo "fleet-audit: could not work out which AWS regions to look in" >&2; return 1; }
  if [[ -z $regions ]]; then
    echo "fleet-audit: AWS skipped: no AWS sensor is configured and neither AWS_REGION nor DECKHEAD_AWS_REGIONS names a region to look in"
    return 0
  fi
  for region in $regions; do
    # It becomes a command argument and part of an endpoint name.
    [[ $region =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || { echo "fleet-audit: '$region' is not an AWS region name" >&2; return 1; }
    reply=$(aws ec2 describe-instances --region "$region" --output json --no-cli-pager \
      --filters "Name=tag:Project,Values=$TAG" "Name=tag-key,Values=$TAG-sensor" \
      "Name=instance-state-name,Values=pending,running,stopping,stopped" 2>/dev/null) ||
      { echo "fleet-audit: aws ec2 describe-instances failed in $region" >&2; return 1; }
    part=$(jq -c --arg key "$TAG-sensor" '
      [.Reservations[]?.Instances[]?
       | {sensor: (((.Tags // []) | map(select(.Key == $key) | .Value) | first) // .InstanceId),
          id: .InstanceId, created: .LaunchTime, status: .State.Name}]' <<<"$reply") ||
      { echo "fleet-audit: could not read the EC2 instance list of $region" >&2; return 1; }
    instances=$(jq -c --argjson more "$part" '. + $more' <<<"$instances")

    if reply=$(aws ec2 describe-addresses --region "$region" --output json --no-cli-pager \
      --filters "Name=tag:Project,Values=$TAG" "Name=tag-key,Values=$TAG-sensor" 2>/dev/null) &&
      n=$(jq '[.Addresses[]? | select(.InstanceId == null or .InstanceId == "")] | length' <<<"$reply"); then
      idle=$((idle + n))
    else
      addresses=unknown
    fi
  done
  echo "fleet-audit: $(jq length <<<"$instances") EC2 instance(s) tagged $TAG in $(wc -w <<<"$regions" | tr -d ' ') region(s), $(configured aws) AWS sensor(s) configured"
  [[ $idle == 0 ]] || echo "fleet-audit: note: $idle Elastic IP address(es) tagged $TAG are on no instance and are billed while they are"
  [[ $addresses == ok ]] || echo "fleet-audit: note: Elastic IP addresses could not be listed"

  findings aws instance "$instances"
}

unknown=$(jq -r --args '[.[] | .provider // "none"] | unique - $ARGS.positional | join(", ")' "${PROVIDERS[@]}" <<<"$DECKHEAD_SENSORS") ||
  { echo "fleet-audit: DECKHEAD_SENSORS could not be read" >&2; exit 2; }
[[ -z $unknown ]] || { echo "fleet-audit: DECKHEAD_SENSORS has sensors of a provider this script cannot audit: $unknown" >&2; exit 2; }

blind=0
for provider in "${PROVIDERS[@]}"; do
  have=0
  for var in ${TOKEN_VAR[$provider]}; do [[ -z ${!var:-} ]] || have=1; done
  if [[ $have == 0 ]]; then
    vars=${TOKEN_VAR[$provider]// / or }
    if [[ $(configured "$provider") == 0 ]]; then
      echo "fleet-audit: ${NAME[$provider]} skipped: $vars is not set and no ${NAME[$provider]} sensor is configured"
    else
      echo "fleet-audit: $vars is not set" >&2
      blind=1
    fi
    continue
  fi
  "audit_$provider" || blind=1
done

[[ -z $REPORT ]] || printf '%s' "$REPORT"
if [[ $blind == 1 ]]; then
  echo "fleet-audit: could not look at every provider that has sensors" >&2
  exit 2
fi
if [[ -n $REPORT ]]; then
  echo "fleet-audit: FAILED. A leftover is removed by a successful fleet apply; to do only that: scripts/tf.sh fleet apply$TARGETS (docs/runbooks/operations.md, 'Leftover droplets')."
  exit 1
fi
echo "fleet-audit: ok"
