#!/usr/bin/env bash
# Deckhead mgmt node: converge on the bundle currently published in SSM.
#
#   1. refresh /etc/deckhead/mgmt.env from SSM (non-secret settings)
#   2. read the bundle pointer {"key","sha256"} from SSM
#   3. download it from the artifacts bucket and verify the sha256
#   4. unpack beside /opt/deckhead and swap it in by rename
#   5. run /opt/deckhead/mgmt/deploy.sh --env /etc/deckhead/mgmt.env
#
# Runs at boot (deckhead-sync.service) and on demand through SSM Run Command.
# Safe to run repeatedly; concurrent runs queue on a lock.
set -euo pipefail
umask 022

ENV_FILE=/etc/deckhead/mgmt.env
ENV_PARAM=/deckhead/mgmt/env
BUNDLE_PARAM=/deckhead/mgmt/bundle
DEST=/opt/deckhead
# On first boot the instance can be up before Terraform has written the
# pointer, so wait for it rather than fail.
PARAM_WAIT_SECONDS=${DECKHEAD_SYNC_PARAM_WAIT:-600}
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

log() { printf '%s deckhead-sync: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
die() {
  log "ERROR: $*"
  exit 1
}

[[ $EUID -eq 0 ]] || die "must run as root"

exec 9>/run/lock/deckhead-sync.lock
flock -w 900 9 || die "another sync has held the lock for 15 minutes"

work=""
cleanup() {
  # Only ever a directory this run created with mktemp under /opt.
  if [[ -n $work && -d $work && $work == /opt/.deckhead-sync.* ]]; then
    rm -rf -- "$work"
  fi
}
trap cleanup EXIT

load_env() {
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  : "${AWS_REGION:?missing in $ENV_FILE}" "${ARTIFACTS_BUCKET:?missing in $ENV_FILE}"
  export AWS_DEFAULT_REGION=$AWS_REGION
}

# Terraform also publishes the env file as an SSM parameter so settings such
# as SENSOR_IDS can change without replacing the instance.
refresh_env() {
  local new tmp
  if ! new=$(aws ssm get-parameter --name "$ENV_PARAM" --query Parameter.Value --output text 2>/dev/null); then
    log "cannot read $ENV_PARAM; keeping the existing $ENV_FILE"
    return 0
  fi
  # The file is sourced as root: accept plain KEY=value lines only.
  if grep -qvE '^[A-Z][A-Z0-9_]*=[A-Za-z0-9@%+=:,./_-]*$' <<<"$new"; then
    die "$ENV_PARAM contains a line that is not a plain KEY=value setting"
  fi
  if [[ $new == "$(cat "$ENV_FILE")" ]]; then
    return 0
  fi
  tmp=$(mktemp "$ENV_FILE.XXXXXX")
  printf '%s\n' "$new" >"$tmp"
  chmod 0644 "$tmp"
  mv -f -- "$tmp" "$ENV_FILE"
  log "updated $ENV_FILE from $ENV_PARAM"
  load_env
}

read_pointer() {
  local deadline=$((SECONDS + PARAM_WAIT_SECONDS)) err
  err=$(mktemp)
  until pointer=$(aws ssm get-parameter --name "$BUNDLE_PARAM" --query Parameter.Value --output text 2>"$err"); do
    if ((SECONDS >= deadline)); then
      log "$(tr '\n' ' ' <"$err")"
      rm -f -- "$err"
      die "cannot read $BUNDLE_PARAM"
    fi
    log "waiting for $BUNDLE_PARAM"
    sleep 15
  done
  rm -f -- "$err"

  bundle_key=$(jq -er '.key' <<<"$pointer") || die "$BUNDLE_PARAM has no key"
  bundle_sha=$(jq -er '.sha256' <<<"$pointer") || die "$BUNDLE_PARAM has no sha256"
  [[ $bundle_sha =~ ^[0-9a-f]{64}$ ]] || die "$BUNDLE_PARAM sha256 is not 64 hex characters"
  [[ $bundle_key == "mgmt/bundle-$bundle_sha.zip" ]] || die "bundle key '$bundle_key' does not match its sha256"
}

install_bundle() {
  if [[ -f $DEST/.bundle-sha256 && $(<"$DEST/.bundle-sha256") == "$bundle_sha" ]]; then
    log "bundle $bundle_sha already unpacked"
    return 0
  fi

  # Same filesystem as $DEST so the final step is a rename, not a copy.
  work=$(mktemp -d /opt/.deckhead-sync.XXXXXX)
  log "downloading s3://$ARTIFACTS_BUCKET/$bundle_key"
  aws s3api get-object --bucket "$ARTIFACTS_BUCKET" --key "$bundle_key" "$work/bundle.zip" >/dev/null
  echo "$bundle_sha  $work/bundle.zip" | sha256sum --check --strict --status ||
    die "sha256 mismatch for $bundle_key; refusing to unpack"

  mkdir "$work/tree"
  unzip -q "$work/bundle.zip" -d "$work/tree"
  [[ -f $work/tree/mgmt/deploy.sh ]] || die "bundle has no mgmt/deploy.sh"
  printf '%s\n' "$bundle_sha" >"$work/tree/.bundle-sha256"
  chown -R root:root "$work/tree"
  chmod -R go-w "$work/tree"
  chmod 0755 "$work/tree"

  # Nothing above touched $DEST. The swap is two renames; the previous tree
  # is kept as /opt/deckhead.prev for a manual rollback.
  if [[ -e /opt/deckhead.prev ]]; then
    rm -rf -- /opt/deckhead.prev
  fi
  if [[ -e $DEST ]]; then
    mv -T -- "$DEST" /opt/deckhead.prev
  fi
  mv -T -- "$work/tree" "$DEST"
  log "installed bundle $bundle_sha"
}

load_env
refresh_env
read_pointer
install_bundle

log "running $DEST/mgmt/deploy.sh"
if [[ -x $DEST/mgmt/deploy.sh ]]; then
  "$DEST/mgmt/deploy.sh" --env "$ENV_FILE" 9>&-
else
  bash "$DEST/mgmt/deploy.sh" --env "$ENV_FILE" 9>&-
fi
log "done"
