#!/usr/bin/env bash
# Run terraform in one stack with the right backend settings.
#
#   scripts/tf.sh <bootstrap|core|fleet|zone> <terraform args...>
#
# `init` takes its backend settings from TF_STATE_BUCKET and
# TF_STATE_KMS_KEY_ARN when they are set (CI), otherwise from the stack's
# untracked backend.hcl (local use).
set -euo pipefail

usage() {
  echo "usage: $0 <bootstrap|core|fleet|zone> <terraform args...>" >&2
  exit 2
}

[[ $# -ge 2 ]] || usage
stack=$1
shift

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
case "$stack" in
  bootstrap) dir="$root/terraform/bootstrap" ;;
  core | fleet | zone) dir="$root/terraform/stacks/$stack" ;;
  *) usage ;;
esac

cmd=$1
shift

if [[ $cmd == init && $stack != bootstrap ]]; then
  if [[ -n ${TF_STATE_BUCKET:-} ]]; then
    : "${TF_STATE_KMS_KEY_ARN:?TF_STATE_KMS_KEY_ARN must be set with TF_STATE_BUCKET}"
    exec terraform -chdir="$dir" init -input=false \
      -backend-config="bucket=$TF_STATE_BUCKET" \
      -backend-config="key=$stack/terraform.tfstate" \
      -backend-config="region=${AWS_REGION:-us-east-1}" \
      -backend-config="encrypt=true" \
      -backend-config="kms_key_id=$TF_STATE_KMS_KEY_ARN" \
      -backend-config="use_lockfile=true" \
      "$@"
  fi
  if [[ -f $dir/backend.hcl ]]; then
    exec terraform -chdir="$dir" init -input=false -backend-config=backend.hcl "$@"
  fi
  echo "no backend settings: set TF_STATE_BUCKET or create $dir/backend.hcl" >&2
  exit 1
fi

exec terraform -chdir="$dir" "$cmd" "$@"
