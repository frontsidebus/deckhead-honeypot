#!/usr/bin/env bash
# Start deckhead-sync on the mgmt node through SSM, wait, and show the result. This is the CD
# path (ARCHITECTURE.md 7): deckhead-sync.service refreshes /etc/deckhead/mgmt.env, reads
# /deckhead/mgmt/bundle, downloads and verifies the bundle, swaps /opt/deckhead and runs
# mgmt/deploy.sh.
#
#   scripts/mgmt-sync.sh [--region REGION] [--instance-id ID] [--timeout SECONDS] [--no-wait] [--dry-run]
#
# The instance is found by tags: Name=deckhead-mgmt and Project=deckhead, state running.
# Exactly one must match (or pass --instance-id).
# The command sent is `systemctl start deckhead-sync.service`, followed in the same
# invocation by the tail of the unit's journal (that is where deploy.sh's output goes).
# Needs: ec2:DescribeInstances, ssm:SendCommand (document AWS-RunShellScript, that instance),
# ssm:GetCommandInvocation.
# Exit codes: 0 the unit succeeded; 1 it failed (deploy.sh exit 3, "converged with problems",
# also fails the unit: read the journal tail), or the command could not be sent or did not
# finish; 2 usage.
set -euo pipefail

region=${AWS_REGION:-us-east-1} instance="" timeout=2700 wait=1 dry=0
while (($#)); do
  case $1 in
    --region) region=${2:?--region needs a value}; shift ;;
    --instance-id) instance=${2:?--instance-id needs a value}; shift ;;
    --timeout) timeout=${2:?--timeout needs a value}; shift ;;
    --no-wait) wait=0 ;;
    --dry-run) dry=1 ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ $region =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || { echo "mgmt-sync: bad region: $region" >&2; exit 2; }
[[ $timeout =~ ^[1-9][0-9]{1,4}$ ]] || { echo "mgmt-sync: bad --timeout: $timeout" >&2; exit 2; }
[[ -z $instance || $instance =~ ^i-[0-9a-f]{8,17}$ ]] || { echo "mgmt-sync: bad instance id: $instance" >&2; exit 2; }
command -v aws >/dev/null || { echo "mgmt-sync: aws CLI not found" >&2; exit 1; }

if [[ -z $instance ]]; then
  ids=$(aws ec2 describe-instances --region "$region" \
          --filters Name=tag:Name,Values=deckhead-mgmt Name=tag:Project,Values=deckhead Name=instance-state-name,Values=running \
          --query 'Reservations[].Instances[].InstanceId' --output text)
  read -r -a found <<<"$ids"
  if ((${#found[@]} != 1)); then
    echo "mgmt-sync: expected exactly one running instance tagged Name=deckhead-mgmt, Project=deckhead in $region; found ${#found[@]}" >&2
    exit 1
  fi
  instance=${found[0]}
  [[ $instance =~ ^i-[0-9a-f]{8,17}$ ]] || { echo "mgmt-sync: unexpected instance id from EC2" >&2; exit 1; }
fi
echo "mgmt-sync: instance $instance ($region)"

# `systemctl start` on the oneshot unit returns when the sync has finished, with its result.
# shellcheck disable=SC2016  # expanded on the node, not here
remote='systemctl start deckhead-sync.service; rc=$?; journalctl -u deckhead-sync.service -n 150 --no-pager -o cat; exit $rc'
send=(aws ssm send-command --region "$region" --instance-ids "$instance"
      --document-name AWS-RunShellScript --comment "deckhead-sync (scripts/mgmt-sync.sh)"
      --timeout-seconds 600
      --parameters "{\"commands\":[\"$remote\"],\"executionTimeout\":[\"$timeout\"]}"
      --query Command.CommandId --output text)
if ((dry)); then printf 'mgmt-sync: would run:'; printf ' %q' "${send[@]}"; echo; exit 0; fi

cmd=$("${send[@]}")
[[ $cmd =~ ^[0-9a-f-]{36}$ ]] || { echo "mgmt-sync: send-command returned no command id" >&2; exit 1; }
echo "mgmt-sync: command $cmd sent"
((wait)) || { echo "mgmt-sync: not waiting; later: aws ssm get-command-invocation --region $region --command-id $cmd --instance-id $instance"; exit 0; }

inv() { aws ssm get-command-invocation --region "$region" --command-id "$cmd" --instance-id "$instance" --query "$1" --output text 2>/dev/null || true; }
status=Pending
deadline=$((SECONDS + timeout + 120))
while ((SECONDS < deadline)); do
  status=$(inv Status)
  case $status in
    Success|Failed|Cancelled|TimedOut|Cancelling) break ;;
  esac
  sleep "${MGMT_SYNC_POLL_SECONDS:-5}"
done

# SSM keeps the first 24000 characters of each stream.
echo "----- journal tail (deckhead-sync.service) -----"; inv StandardOutputContent
echo "----- stderr -----"; inv StandardErrorContent
rc=$(inv ResponseCode)
echo "mgmt-sync: status $status, exit code ${rc:-unknown}"
[[ $status == Success ]] || exit 1
