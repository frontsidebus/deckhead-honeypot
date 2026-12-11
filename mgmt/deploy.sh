#!/usr/bin/env bash
# mgmt/deploy.sh - build or converge the Deckhead management node. Run ON the node, as root,
# from the unpacked mgmt bundle (/opt/deckhead). deckhead-sync runs it at boot and on every
# bundle change (ARCHITECTURE.md 7).
#
#   sudo bash /opt/deckhead/mgmt/deploy.sh [--env FILE] [--dry-run] [--no-start] [--staging-certs]
#   bash mgmt/deploy.sh --destdir /tmp/stage --env FILE     # stage files locally, run nothing
#
# Order: env -> render -> secrets (SSM) -> IMDS guard -> oauth2-proxy -> nginx + certs ->
#        compose stack (quickwit, console, grafana, prometheus, node-exporter) ->
#        Quickwit indexes and SQS sources -> verify
#
# Idempotent: files are only rewritten when content or mode differ, services are only
# reloaded/restarted when something they read changed, host-generated secrets are never
# overwritten, certs are only requested for names that have none.
#
#   --env FILE        non-secret site values (default /etc/deckhead/mgmt.env, written by user_data)
#   --dry-run         print what would change (diffs for non-secret files), change nothing
#   --destdir DIR     install every rendered file under DIR and only print the host commands
#                     (tests use this; DESTDIR=DIR in the environment does the same)
#   --no-start        install files but start, restart and reload nothing, request no certs,
#                     build no image and leave Quickwit's indexes alone
#   --staging-certs   use the Let's Encrypt staging CA (rehearsal)
#
# Secrets come from SSM Parameter Store with the instance role and are written to root-only
# files; values are never printed and never passed as process arguments. Tests point
# DECKHEAD_SECRETS_DIR at a directory that mirrors the parameter names
# (DIR/deckhead/oauth2/console/client-id, ...) instead. DECKHEAD_DOWNLOAD_DIR may hold the
# pinned downloads (oauth2-proxy tarball, Grafana plugin zip, the two DB-IP Lite .mmdb.gz
# files); they are sha256-verified either way.
#
# Exit codes: 0 converged, 1 fatal, 2 usage, 3 converged with problems (listed at the end).
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)

ENV_FILE=/etc/deckhead/mgmt.env
DRY_RUN=0 NO_START=0 STAGING=0
DESTDIR=${DESTDIR:-}
need_value() { [[ -n ${2:-} && $2 != --* ]] || { echo "$1 needs a value" >&2; exit 2; }; }
while (($#)); do
  case $1 in
    --env) need_value "$@"; ENV_FILE=$2; shift ;;
    --destdir) need_value "$@"; DESTDIR=$2; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --no-start) NO_START=1 ;;
    --staging-certs) STAGING=1 ;;
    -h|--help) sed -n '2,34p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
DESTDIR=${DESTDIR%/}
[[ -z $DESTDIR || $DESTDIR == /* ]] || { echo "--destdir must be an absolute path" >&2; exit 2; }

# ---------------------------------------------------------------- versions (pinned)
OAUTH2_PROXY_VERSION=v7.15.6
OAUTH2_PROXY_TARBALL=oauth2-proxy-${OAUTH2_PROXY_VERSION}.linux-amd64.tar.gz
OAUTH2_PROXY_URL=https://github.com/oauth2-proxy/oauth2-proxy/releases/download/${OAUTH2_PROXY_VERSION}/${OAUTH2_PROXY_TARBALL}
OAUTH2_PROXY_TARBALL_SHA256=91b3e86d9c2de679a516e6696704e3fd1acf67e8b8f7be77b618f086f72fb1f0
OAUTH2_PROXY_BINARY_SHA256=cbaad42f283a1f729ced94b39f7c453039c3aa8d20c9a44c6ff67a4f02072fb2

QW_PLUGIN_ID=quickwit-quickwit-datasource
QW_PLUGIN_VERSION=0.6.3
QW_PLUGIN_ZIP=${QW_PLUGIN_ID}-${QW_PLUGIN_VERSION}.zip
QW_PLUGIN_URL=https://github.com/quickwit-oss/quickwit-datasource/releases/download/v${QW_PLUGIN_VERSION}/${QW_PLUGIN_ZIP}
QW_PLUGIN_SHA256=0d5b7ef8298e7b421613dda3d84185fde80a595ba3ff75d0d22e9dcb17bdd18f

# DB-IP Lite geolocation databases for the console's traffic map: IP to Country and IP to ASN,
# MMDB, one pinned month. Licence CC BY 4.0: the console shows "IP Geolocation by DB-IP" with a
# link wherever the data is shown. The sha256 is of the .mmdb.gz as downloaded. DB-IP keeps
# only the current and the previous month online, so a pin older than that can no longer be
# downloaded: bump all three lines together with scripts/geo-db-pin.sh (mgmt/README.md).
GEO_DB_MONTH=2026-11
GEO_COUNTRY_SHA256=75fe430010f6d38a8c4331c202bf0df6ce3221a6e6d823b9e5a6d951e4cf9758
GEO_ASN_SHA256=36a8c45136877d8df48ad371de6c9c97c861dedd356277f30de730c16fc0f928
GEO_DB_URL=https://download.db-ip.com/free

# Container uids (compose.yaml.tmpl, imds-guard.nft)
QUICKWIT_UID=10002 GRAFANA_UID=472 PROMETHEUS_UID=65534

# mgmt.env keys (ARCHITECTURE.md 7). All required except SENSOR_IDS, which is empty until
# the fleet stack has been applied.
ENV_VARS=(AWS_REGION RAW_BUCKET INDEX_BUCKET ARTIFACTS_BUCKET SQS_URL_COWRIE SQS_URL_DECOY SQS_URL_SURICATA
          CONSOLE_HOST GRAFANA_HOST ID_HOST LETSENCRYPT_EMAIL CONSOLE_GROUP GRAFANA_GROUP)
# Optional tuning, with defaults below (not part of the contract; set them in mgmt.env to
# override). RETENTION_DAYS is applied to the index configs separately.
TUNING_VARS=(NO_INGEST_MINUTES GRAFANA_DEFAULT_ROLE QUICKWIT_MEM_LIMIT QUICKWIT_SPLIT_STORE_MAX QUICKWIT_SPLIT_CACHE_MAX)

SITES=(10-console 20-grafana)
declare -A SITE_HOST=() HOST_OF=() GROUP_OF=() PORT_OF=([console]=4180 [grafana]=4181)
APPS=(console grafana)
LOG_TYPES=(cowrie decoy suricata)

SECRETS=/etc/deckhead/secrets
STACK=/srv/deckhead
DATA=/var/lib/deckhead
QW=http://127.0.0.1:7280
PROBLEMS=()

# ---------------------------------------------------------------- helpers
log()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '\033[33m!!  %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31mxx  %s\033[0m\n' "$*" >&2; exit 1; }
problem() { PROBLEMS+=("$*"); warn "$*"; }

# Host-affecting commands: printed under --dry-run, printed-not-run under --destdir.
run() {
  if ((DRY_RUN)); then printf '    + %s\n' "$*"
  elif [[ -n $DESTDIR ]]; then printf '    + (staged, not run) %s\n' "$*"
  else "$@"; fi
}
live() { ((DRY_RUN == 0)) && [[ -z $DESTDIR ]]; }
starting() { live && ((NO_START == 0)); }
# Service actions: skipped with a note under --no-start.
svc() { if ((NO_START)); then info "(--no-start) skipped: $*"; else run "$@"; fi; }

# put SRC DEST MODE [OWNER:GROUP] [secret] -> returns 0 if DEST was (or would be) changed
put() {
  local src=$1 dst=$DESTDIR$2 mode=$3 own=${4:-root:root} secret=${5:-}
  if [[ -f $dst ]] && cmp -s "$src" "$dst" && [[ $(stat -c %a "$dst") == "${mode#0}" ]]; then
    if live && [[ $(stat -c %u:%g "$dst") != "$(owner_ids "$own")" ]]; then chown "$own" "$dst"; info "chown $own $2"; fi
    return 1
  fi
  info "install $2 ($mode $own)"
  if ((DRY_RUN)); then
    [[ -z $secret && -f $dst ]] && { diff -u "$dst" "$src" | sed 's/^/      /' || true; }
    return 0
  fi
  install -D -m "$mode" "$src" "$dst"
  [[ -z $DESTDIR ]] && chown "$own" "$dst"
  return 0
}
owner_ids() {   # USER:GROUP (names or numbers) -> uid:gid
  local u=${1%%:*} g=${1##*:}
  [[ $u =~ ^[0-9]+$ ]] || u=$(id -u "$u" 2>/dev/null || echo "?")
  [[ $g =~ ^[0-9]+$ ]] || g=$(getent group "$g" 2>/dev/null | cut -d: -f3 || echo "?")
  printf '%s:%s' "$u" "$g"
}

# put_tree SRCDIR DESTDIR_PATH MODE -> 0 if any file changed. Files only, no pruning.
put_tree() {
  local changed=1 f
  while IFS= read -r -d '' f; do
    if put "$f" "$2/${f#"$1"/}" "$3"; then changed=0; fi
  done < <(find "$1" -type f -print0 | sort -z)
  return $changed
}

mkdir_p() {   # DIR MODE [OWNER:GROUP]
  local d=$DESTDIR$1
  ((DRY_RUN)) && { [[ -d $d ]] || info "mkdir $1 ($2)"; return 0; }
  install -d -m "$2" "$d"
  if [[ -z $DESTDIR && -n ${3:-} ]]; then chown "$3" "$d"; fi
  return 0
}

symlink() {   # TARGET LINK -> 0 if changed
  local l=$DESTDIR$2
  [[ -L $l && $(readlink "$l") == "$1" ]] && return 1
  info "link $2 -> $1"
  ((DRY_RUN)) || { mkdir -p "$(dirname "$l")"; ln -sfn "$1" "$l"; }
  return 0
}

unlink_if() {   # LINK -> 0 if removed
  [[ -e $DESTDIR$1 || -L $DESTDIR$1 ]] || return 1
  info "remove $1"
  ((DRY_RUN)) || rm -f "$DESTDIR$1"
  return 0
}

service_active() { live && systemctl is-active --quiet "$1"; }
# /etc/letsencrypt is a symlink to the data volume; look there, so that it also works staged
has_cert() { [[ -s $DESTDIR$DATA/letsencrypt/live/$1/fullchain.pem ]]; }

# nginx -t, then reload (or start). Live: a failed test restores /etc/nginx from the
# newest backup and stops the deploy. Otherwise the commands are only printed.
nginx_apply() {
  if starting; then
    if ! nginx -t; then
      local latest; latest=$(find /var/backups/deckhead -maxdepth 1 -name 'nginx-*.tar.gz' | sort | tail -1)
      [[ -n $latest ]] || die "nginx -t failed and there is no backup to restore"
      rm -rf /etc/nginx/sites-enabled; tar -C / -xzf "$latest"
      die "nginx -t failed; restored /etc/nginx from $latest (nginx not reloaded)"
    fi
    systemctl enable nginx
    if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
  else svc nginx -t; svc systemctl reload nginx; fi
}

render() {   # SRC DST VARS...
  local src=$1 dst=$2; shift 2
  bash "$HERE/lib/render.sh" --vars "$*" --optional "SENSOR_IDS" "$src" "$dst"
}

# Parameter value on stdout. 0 found, 1 not found / not readable, 2 not attempted.
# The value only ever travels through a pipe into a shell variable.
fetch_param() {   # NAME
  if [[ -n ${DECKHEAD_SECRETS_DIR:-} ]]; then
    [[ -f $DECKHEAD_SECRETS_DIR$1 ]] || return 1
    cat "$DECKHEAD_SECRETS_DIR$1"
  elif live; then
    aws ssm get-parameter --region "$AWS_REGION" --name "$1" --with-decryption \
      --query Parameter.Value --output text 2>/dev/null || return 1
  else
    return 2
  fi
}

# store_secret VALUE DEST MODE [OWNER:GROUP] -> 0 if DEST changed. Never prints VALUE.
store_secret() {
  local dst=$DESTDIR$2 mode=$3 own=${4:-root:root}
  if [[ -f $dst && $(<"$dst") == "$1" && $(stat -c %a "$dst") == "${mode#0}" ]]; then return 1; fi
  info "install $2 ($mode $own, secret)"
  ((DRY_RUN)) && return 0
  ( umask 077; mkdir -p "$(dirname "$dst")"; printf '%s' "$1" >"$dst.new" )
  chmod "$mode" "$dst.new"
  [[ -z $DESTDIR ]] && chown "$own" "$dst.new"
  mv -f "$dst.new" "$dst"
  return 0
}

# SSM parameter -> root-only file. 0 if the file changed. A parameter that cannot be read
# leaves an existing file alone (so a brief SSM outage does not take the sites down).
sync_param() {   # NAME DEST
  local v rc=0
  v=$(fetch_param "$1") || rc=$?
  if ((rc == 2)); then
    if ((DRY_RUN)); then info "+ aws ssm get-parameter --with-decryption --name $1  -> $2 (0600 root)"; return 1; fi
    # staged without DECKHEAD_SECRETS_DIR: a placeholder, so that the tree is complete
    v=STAGED-PLACEHOLDER-NOT-A-SECRET
  elif ((rc)) || [[ -z $v ]]; then
    if [[ -s $DESTDIR$2 ]]; then problem "SSM parameter $1 not readable; keeping the existing $2"
    else problem "SSM parameter $1 not readable and $2 does not exist yet"; fi
    return 1
  fi
  [[ $v != *$'\n'* ]] || { problem "SSM parameter $1 spans several lines; not installed"; return 1; }
  store_secret "$v" "$2" 0600
}

gen_secret() {   # DEST NBYTES MODE [OWNER:GROUP] -> never overwrites
  [[ -s $DESTDIR$1 ]] && return 1
  # URL-safe base64, no newline, no padding issues for oauth2-proxy (32 bytes -> 44 chars)
  store_secret "$(head -c "$2" /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n')" "$1" "$3" "${4:-root:root}"
}

# Pinned download -> FILE, sha256-verified. Uses DECKHEAD_DOWNLOAD_DIR/<name> when present.
# 0 ok, 1 not available (staged / dry run without a local copy).
fetch_verified() {   # URL SHA256 OUT
  local name=${1##*/}
  if [[ -n ${DECKHEAD_DOWNLOAD_DIR:-} && -f $DECKHEAD_DOWNLOAD_DIR/$name ]]; then cp "$DECKHEAD_DOWNLOAD_DIR/$name" "$3"
  elif live; then curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 -o "$3" "$1"
  else return 1; fi
  echo "$2  $3" | sha256sum -c --quiet - || die "sha256 mismatch for $name"
}

# DB-IP Lite database -> DATA/geo/dbip-KIND-lite.mmdb, sha256-verified before it is unpacked
# and swapped in by rename. Returns 0 when the file changed. Unlike the other pinned
# downloads this one is optional: any failure is a warning, never a problem (exit code 3) or
# a stop, and a database that is already installed stays where it is. Without one the
# console runs and its map says that it has no data.
install_geo_db() {   # KIND SHA256
  local kind=$1 sha=$2 name=dbip-$1-lite-$GEO_DB_MONTH.mmdb.gz dst=$DATA/geo/dbip-$1-lite.mmdb
  local marker=$DATA/geo/.dbip-$1-lite.sha256 gz=$BUILD/geo/dbip-$1-lite.mmdb.gz have="no database installed"
  if [[ -s $DESTDIR$dst ]]; then
    [[ $(cat "$DESTDIR$marker" 2>/dev/null) == "$sha" ]] && return 1
    have="keeping the installed one"
  fi
  info "install DB-IP $kind Lite $GEO_DB_MONTH -> $dst"
  if ((DRY_RUN)); then info "+ curl -fsSL $GEO_DB_URL/$name  (verify sha256, gunzip, rename into place)"; return 1; fi
  mkdir -p "$BUILD/geo"
  if [[ -n ${DECKHEAD_DOWNLOAD_DIR:-} && -f $DECKHEAD_DOWNLOAD_DIR/$name ]]; then cp "$DECKHEAD_DOWNLOAD_DIR/$name" "$gz"
  elif live; then
    if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 --max-filesize 134217728 -o "$gz" "$GEO_DB_URL/$name"; then
      warn "DB-IP $kind Lite $GEO_DB_MONTH could not be downloaded ($have). DB-IP only keeps two months online: bump the pin with scripts/geo-db-pin.sh"
      return 1
    fi
  else info "(staged: database not downloaded; set DECKHEAD_DOWNLOAD_DIR to stage it)"; return 1; fi
  if ! echo "$sha  $gz" | sha256sum -c --quiet - >/dev/null 2>&1; then
    warn "sha256 mismatch for $name: not installed ($have)"
    return 1
  fi
  if ! gzip -dc "$gz" >"$BUILD/geo/dbip-$kind-lite.mmdb" || [[ ! -s $BUILD/geo/dbip-$kind-lite.mmdb ]]; then
    warn "$name could not be unpacked: not installed ($have)"
    return 1
  fi
  # same directory, then rename: the console never sees half a file
  if ! { install -m 0644 "$BUILD/geo/dbip-$kind-lite.mmdb" "$DESTDIR$dst.new" && printf '%s\n' "$sha" >"$DESTDIR$marker.new" &&
         chmod 0644 "$DESTDIR$marker.new" && { [[ -n $DESTDIR ]] || chown root:root "$DESTDIR$dst.new" "$DESTDIR$marker.new"; } &&
         mv -f "$DESTDIR$dst.new" "$DESTDIR$dst" && mv -f "$DESTDIR$marker.new" "$DESTDIR$marker"; }; then
    rm -f "$DESTDIR$dst.new" "$DESTDIR$marker.new"
    warn "DB-IP $kind Lite could not be written to $DATA/geo ($have)"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------- env
[[ -f $ENV_FILE ]] || die "no env file at $ENV_FILE (user_data writes /etc/deckhead/mgmt.env; or pass --env FILE)"
if live; then
  [[ $EUID -eq 0 ]] || die "run as root (or use --dry-run / --destdir)"
  [[ $(stat -c %u "$ENV_FILE") == 0 && ! $(stat -c %A "$ENV_FILE") =~ ^.{5}w|^.{8}w ]] ||
    die "$ENV_FILE is sourced as root: it must be owned by root and not group/world-writable"
fi
set -a; # shellcheck source=/dev/null
source "$ENV_FILE"; set +a
: "${SENSOR_IDS:=}"
: "${RETENTION_DAYS:=180}" "${NO_INGEST_MINUTES:=60}" "${GRAFANA_DEFAULT_ROLE:=Viewer}"
: "${QUICKWIT_MEM_LIMIT:=2g}" "${QUICKWIT_SPLIT_STORE_MAX:=10G}" "${QUICKWIT_SPLIT_CACHE_MAX:=5G}"
export SENSOR_IDS RETENTION_DAYS NO_INGEST_MINUTES GRAFANA_DEFAULT_ROLE
export QUICKWIT_MEM_LIMIT QUICKWIT_SPLIT_STORE_MAX QUICKWIT_SPLIT_CACHE_MAX
for v in "${ENV_VARS[@]}"; do [[ -n ${!v:-} ]] || die "$v is empty in $ENV_FILE"; done

# These values land in nginx, TOML, YAML and systemd files: accept only what cannot break
# out of them.
check() { [[ ${!1} =~ $2 ]] || die "$1 in $ENV_FILE has an unexpected format"; }
HOST_RE='^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'
for v in CONSOLE_HOST GRAFANA_HOST ID_HOST; do check "$v" "$HOST_RE"; done
for v in RAW_BUCKET INDEX_BUCKET ARTIFACTS_BUCKET; do check "$v" '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$'; done
for v in SQS_URL_COWRIE SQS_URL_DECOY SQS_URL_SURICATA; do
  check "$v" '^https://sqs\.[a-z0-9-]+\.amazonaws\.com/[0-9]{12}/[A-Za-z0-9_-]{1,80}$'
done
check AWS_REGION '^[a-z]{2}(-[a-z]+)+-[0-9]$'
check LETSENCRYPT_EMAIL '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$'
check CONSOLE_GROUP '^[A-Za-z0-9_.-]{1,64}$'
check GRAFANA_GROUP '^[A-Za-z0-9_.-]{1,64}$'
check SENSOR_IDS '^([a-z0-9-]{1,32}(,[a-z0-9-]{1,32})*)?$'
check RETENTION_DAYS '^[1-9][0-9]{0,3}$'
check NO_INGEST_MINUTES '^[1-9][0-9]{0,3}$'
check GRAFANA_DEFAULT_ROLE '^(Viewer|Editor)$'
check QUICKWIT_MEM_LIMIT '^[1-9][0-9]*[mg]$'
check QUICKWIT_SPLIT_STORE_MAX '^[1-9][0-9]*[MG]$'
check QUICKWIT_SPLIT_CACHE_MAX '^[1-9][0-9]*[MG]$'
[[ $CONSOLE_HOST != "$GRAFANA_HOST" ]] || die "CONSOLE_HOST and GRAFANA_HOST must differ (one cert, cookie and OIDC client per app)"

SITE_HOST=([10-console]=$CONSOLE_HOST [20-grafana]=$GRAFANA_HOST)
HOST_OF=([console]=$CONSOLE_HOST [grafana]=$GRAFANA_HOST)
GROUP_OF=([console]=$CONSOLE_GROUP [grafana]=$GRAFANA_GROUP)

# user_data installs docker, nginx, certbot, awscli, unzip, jq and curl. The two small
# packages below are not on its list; install them rather than fail (or run unguarded).
if live; then
  for pair in envsubst:gettext-base nft:nftables; do
    command -v "${pair%%:*}" >/dev/null && continue
    info "install package ${pair##*:}"
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y --no-install-recommends "${pair##*:}" >/dev/null ||
      warn "could not install ${pair##*:}"
  done
fi
need_cmds=(envsubst sha256sum base64 install diff)
if live; then need_cmds+=(aws curl docker nginx certbot systemctl python3 tar flock); fi
missing=()
for c in "${need_cmds[@]}"; do command -v "$c" >/dev/null || missing+=("$c"); done
((${#missing[@]} == 0)) || die "missing commands: ${missing[*]} (user_data installs them; envsubst is gettext-base)"
if live; then
  docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"
  [[ $REPO == /opt/deckhead ]] || warn "running from $REPO; the stack builds and mounts /opt/deckhead"
  # deckhead-sync runs at boot and on demand: never two deploys at once
  exec 9>/run/deckhead-deploy.lock
  flock -n 9 || die "another deploy.sh is running (/run/deckhead-deploy.lock)"
fi

BUILD=$(mktemp -d); trap 'rm -rf "$BUILD"' EXIT
chmod 0700 "$BUILD"

# ================================================================ 1. render
log "1/8 render templates"
# deckhead-sync swaps /opt/deckhead by rename for every new bundle. A running container
# keeps the old tree behind its bind mounts, so the bundle id is part of the console's
# definition: a new bundle makes `compose up` recreate it.
BUNDLE_ID=unversioned
[[ -s $REPO/.bundle-sha256 ]] && BUNDLE_ID=$(<"$REPO/.bundle-sha256")
[[ $BUNDLE_ID =~ ^[0-9a-f]{64}$|^unversioned$ ]] || die "$REPO/.bundle-sha256 is not a sha256"
export BUNDLE_ID
render "$HERE/compose.yaml.tmpl" "$BUILD/stack/compose.yaml" "${ENV_VARS[@]}" "${TUNING_VARS[@]}" BUNDLE_ID
render "$HERE/quickwit/quickwit.yaml.tmpl" "$BUILD/stack/quickwit/quickwit.yaml" "${ENV_VARS[@]}" "${TUNING_VARS[@]}"
render "$HERE/quickwit/sources" "$BUILD/quickwit/sources" "${ENV_VARS[@]}"
render "$HERE/prometheus" "$BUILD/stack/prometheus" "${ENV_VARS[@]}" "${TUNING_VARS[@]}"
render "$HERE/grafana/provisioning" "$BUILD/stack/grafana/provisioning" "${ENV_VARS[@]}"
render "$HERE/nginx" "$BUILD/nginx" "${ENV_VARS[@]}"
# Index configs are plain YAML (usable as they are with `quickwit index create`); only the
# retention period is site-tunable.
mkdir -p "$BUILD/quickwit/indexes"
for t in "${LOG_TYPES[@]}"; do
  sed -E "s/^(  period: )180 days\$/\\1${RETENTION_DAYS} days/" "$HERE/quickwit/indexes/deckhead-$t.yaml" \
    >"$BUILD/quickwit/indexes/deckhead-$t.yaml"
  grep -qx "  period: ${RETENTION_DAYS} days" "$BUILD/quickwit/indexes/deckhead-$t.yaml" ||
    die "deckhead-$t.yaml: no 'period: 180 days' line to apply RETENTION_DAYS to"
done
info "rendered for $CONSOLE_HOST, $GRAFANA_HOST (issuer $ID_HOST), retention ${RETENTION_DAYS} days"

# ================================================================ 2. directories + secrets
log "2/8 directories and secrets"
if live && ! mountpoint -q "$DATA"; then
  warn "$DATA is not a mount point: certs, Grafana and the Quickwit cache will not survive instance replacement"
fi
mkdir_p /etc/deckhead 0755
mkdir_p "$SECRETS" 0700 root:root
mkdir_p "$DATA" 0755
mkdir_p "$DATA/quickwit" 0750 "$QUICKWIT_UID:$QUICKWIT_UID"
mkdir_p "$DATA/grafana" 0750 "$GRAFANA_UID:$GRAFANA_UID"
mkdir_p "$DATA/grafana-plugins" 0755 root:root
mkdir_p "$DATA/prometheus" 0750 "$PROMETHEUS_UID:$PROMETHEUS_UID"
mkdir_p "$DATA/quickwit-applied" 0755 root:root
mkdir_p "$DATA/letsencrypt" 0755 root:root
mkdir_p "$DATA/geo" 0755 root:root
mkdir_p "$DATA/health" 0755 root:root

if live && ! getent passwd oauth2-proxy >/dev/null; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin oauth2-proxy
elif ! live; then info "(ensure system user oauth2-proxy: useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin)"; fi

declare -A O2P_CHANGED=([console]=0 [grafana]=0)
mkdir_p /etc/oauth2-proxy 0755
for app in "${APPS[@]}"; do
  d=/etc/oauth2-proxy/$app
  mkdir_p "$d" 0750 root:oauth2-proxy
  if sync_param "/deckhead/oauth2/$app/client-id" "$d/client-id"; then O2P_CHANGED[$app]=1; fi
  if sync_param "/deckhead/oauth2/$app/client-secret" "$d/client-secret"; then O2P_CHANGED[$app]=1; fi
  if gen_secret "$d/cookie-secret" 32 0600; then O2P_CHANGED[$app]=1; fi
done

sync_param /deckhead/bait-seed "$SECRETS/bait-seed" || true
# The console takes the seed from its environment; compose reads it from this root-only
# env file (single-quoted: taken literally). A changed env file changes the service
# definition, so `compose up` recreates the console by itself.
seed=""
[[ -s $DESTDIR$SECRETS/bait-seed ]] && seed=$(<"$DESTDIR$SECRETS/bait-seed")
if [[ $seed == *\'* ]]; then problem "/deckhead/bait-seed contains a single quote; console.env left without it"; seed=""; fi
[[ -n $seed ]] || { ((DRY_RUN)) || warn "no bait seed: the console starts, but cannot resolve bait tokens"; }
# Optional: the model that explains the Overview's signals (apps/console/README.md, "Signals").
# Three parameters, all or none; without them the console lists its findings and says the
# analysis is off. None is a problem when absent, and the endpoint is named nowhere else.
analyst="" a_url="" a_model="" a_key=""
a_url=$(fetch_param /deckhead/analyst/url) || a_url=""
a_model=$(fetch_param /deckhead/analyst/model) || a_model=""
a_key=$(fetch_param /deckhead/analyst/api-key) || a_key=""
if [[ -n $a_url$a_model$a_key ]]; then
  if [[ -z $a_url || -z $a_model || -z $a_key ]]; then
    problem "analysis: /deckhead/analyst/url, model and api-key must all be set; the console runs without it"
  elif [[ $a_url$a_model$a_key == *\'* || $a_url$a_model$a_key == *$'\n'* ]]; then
    problem "analysis: a /deckhead/analyst/ parameter contains a quote or spans lines; the console runs without it"
  else
    analyst=$'\n'"ANALYST_URL='$a_url'"$'\n'"ANALYST_MODEL='$a_model'"$'\n'"ANALYST_API_KEY='$a_key'"
  fi
fi
if ((DRY_RUN == 0)) || [[ -n $seed ]]; then
  store_secret "BAIT_SEED='$seed'$analyst" "$SECRETS/console.env" 0600 || true
fi
unset seed analyst a_url a_model a_key

GRAFANA_CHANGED=0
# Readable by the grafana container user only (bind-mounted as a single file); the
# directory above it stays root 0700.
if gen_secret "$SECRETS/grafana-admin-password" 24 0400 "$GRAFANA_UID:$GRAFANA_UID"; then GRAFANA_CHANGED=1; fi

# ================================================================ 3. IMDS guard
log "3/8 instance metadata guard (nftables)"
put "$HERE/systemd/imds-guard.nft" /etc/deckhead/imds-guard.nft 0644 && IMDS_CHANGED=1 || IMDS_CHANGED=0
if put "$HERE/systemd/deckhead-imds-guard.service" /etc/systemd/system/deckhead-imds-guard.service 0644; then
  IMDS_CHANGED=1; svc systemctl daemon-reload
fi
if live && ! command -v nft >/dev/null; then
  problem "nft is not installed: containers other than Quickwit can reach the instance role credentials (apt-get install nftables)"
else
  svc systemctl enable deckhead-imds-guard
  if ((IMDS_CHANGED)) || ! service_active deckhead-imds-guard; then svc systemctl restart deckhead-imds-guard; fi
fi

# Health data for the console: alarm states and sensor fingerprints, read on the host
# because the console container has no AWS credentials (mgmt/scripts/health.py).
HEALTH_CHANGED=0
for u in deckhead-health.service deckhead-health.timer; do
  if put "$HERE/systemd/$u" "/etc/systemd/system/$u" 0644; then HEALTH_CHANGED=1; fi
done
if ((HEALTH_CHANGED)); then svc systemctl daemon-reload; fi
svc systemctl enable --now deckhead-health.timer
# Once now, so the console has data before the timer first fires. A failure is the
# collector's to report (journalctl -u deckhead-health); it never stops a deploy.
if starting; then systemctl start deckhead-health.service || warn "deckhead-health did not run cleanly (journalctl -u deckhead-health)"; fi

# The node is administered through SSM only and the security group has no port 22 rule.
# Ubuntu still ships sshd (socket-activated on 24.04); stop it so nothing listens.
if live; then
  for u in ssh.socket ssh.service; do
    if systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u" 2>/dev/null; then
      svc systemctl disable --now "$u"; info "disabled $u"
    fi
  done
fi

# ================================================================ 4. oauth2-proxy
log "4/8 oauth2-proxy $OAUTH2_PROXY_VERSION (console :4180, grafana :4181)"
BIN=/usr/local/bin/oauth2-proxy
BIN_CHANGED=0
have=$( [[ -f $DESTDIR$BIN ]] && sha256sum "$DESTDIR$BIN" | cut -d' ' -f1 || echo none)
if [[ $have != "$OAUTH2_PROXY_BINARY_SHA256" ]]; then
  info "install $BIN $OAUTH2_PROXY_VERSION (have: $have)"
  if ((DRY_RUN)); then info "+ curl -fsSL $OAUTH2_PROXY_URL  (verify tarball + binary sha256)"
  elif fetch_verified "$OAUTH2_PROXY_URL" "$OAUTH2_PROXY_TARBALL_SHA256" "$BUILD/$OAUTH2_PROXY_TARBALL"; then
    mkdir -p "$BUILD/o2p"; tar -C "$BUILD/o2p" -xzf "$BUILD/$OAUTH2_PROXY_TARBALL"
    b=$BUILD/o2p/oauth2-proxy-${OAUTH2_PROXY_VERSION}.linux-amd64/oauth2-proxy
    echo "$OAUTH2_PROXY_BINARY_SHA256  $b" | sha256sum -c --quiet - || die "oauth2-proxy binary sha256 mismatch"
    install -D -m 0755 "$b" "$DESTDIR$BIN"
    BIN_CHANGED=1
  else info "(staged: binary not downloaded; set DECKHEAD_DOWNLOAD_DIR to stage it)"; fi
fi
if put "$HERE/oauth2-proxy/oauth2-proxy@.service" /etc/systemd/system/oauth2-proxy@.service 0644; then
  BIN_CHANGED=1; svc systemctl daemon-reload
fi
for app in "${APPS[@]}"; do
  d=/etc/oauth2-proxy/$app
  # The client id is not a secret, but it lives in SSM next to the secret (the Pocket ID
  # bootstrap writes both), so the config is rendered once it has been fetched.
  cid=client-id-not-fetched-yet
  [[ -s $DESTDIR$d/client-id ]] && cid=$(<"$DESTDIR$d/client-id")
  [[ $cid =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { problem "$d/client-id has an unexpected format; $app config not rendered"; continue; }
  APP=$app APP_HOST=${HOST_OF[$app]} APP_GROUP=${GROUP_OF[$app]} APP_PORT=${PORT_OF[$app]} APP_CLIENT_ID=$cid \
    render "$HERE/oauth2-proxy/oauth2-proxy.cfg.tmpl" "$BUILD/oauth2-proxy/$app.cfg" APP APP_HOST APP_GROUP APP_PORT APP_CLIENT_ID ID_HOST
  if put "$BUILD/oauth2-proxy/$app.cfg" "$d/oauth2-proxy.cfg" 0640 root:oauth2-proxy; then O2P_CHANGED[$app]=1; fi
  unit=oauth2-proxy@$app
  svc systemctl enable "$unit"
  if [[ -s $DESTDIR$d/client-secret && -s $DESTDIR$d/cookie-secret && $cid != client-id-not-fetched-yet ]]; then
    if service_active "$unit"; then
      if ((BIN_CHANGED || O2P_CHANGED[$app])); then svc systemctl restart "$unit"; fi
    else svc systemctl start "$unit"; fi
  else
    warn "$unit NOT started: no client id/secret yet (run mgmt/pocketid/bootstrap.py, then deploy again)"
    warn "  until then https://${HOST_OF[$app]} answers 500 (auth subrequest fails closed)"
  fi
done

# ================================================================ 5. nginx + certs
log "5/8 nginx and TLS certs"
NGX_CHANGED=0
if live; then
  mkdir -p /var/backups/deckhead
  tar -C / -czf "/var/backups/deckhead/nginx-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" etc/nginx 2>/dev/null || true
  find /var/backups/deckhead -maxdepth 1 -name 'nginx-*.tar.gz' | sort | head -n -10 | xargs -r rm -f
fi

# /etc/letsencrypt lives on the data volume, so a replaced instance finds its account key and
# certs again instead of asking Let's Encrypt for new ones (rate limits). certbot's links
# under live/ are relative, so the tree can be moved as a whole.
if live && [[ -d /etc/letsencrypt && ! -L /etc/letsencrypt ]]; then
  info "move /etc/letsencrypt to $DATA/letsencrypt (files already there win)"
  cp -an /etc/letsencrypt/. "$DATA/letsencrypt/"
  rm -rf /etc/letsencrypt
fi
symlink "$DATA/letsencrypt" /etc/letsencrypt || true
put "$HERE/letsencrypt/renewal-hooks/deploy/reload-nginx.sh" "$DATA/letsencrypt/renewal-hooks/deploy/reload-nginx.sh" 0755 || true
mkdir_p /var/www/letsencrypt 0755

if put "$HERE/nginx/nginx.conf" /etc/nginx/nginx.conf 0644; then NGX_CHANGED=1; fi
if put "$HERE/nginx/conf.d/deckhead-http.conf" /etc/nginx/conf.d/deckhead-http.conf 0644; then NGX_CHANGED=1; fi
for s in proxy-common tls-common; do
  if put "$HERE/nginx/snippets/$s.conf" "/etc/nginx/snippets/$s.conf" 0644; then NGX_CHANGED=1; fi
done
if put "$HERE/nginx/sites-available/00-default" /etc/nginx/sites-available/00-default 0644; then NGX_CHANGED=1; fi
if symlink /etc/nginx/sites-available/00-default /etc/nginx/sites-enabled/00-default; then NGX_CHANGED=1; fi
if unlink_if /etc/nginx/sites-enabled/default; then NGX_CHANGED=1; fi

# A site's :443 server cannot load before its cert exists. Until then sites-enabled/SITE
# points at the ACME-only port-80 stub; the cert is issued through it and the link is
# swapped to the full site. The other site is never taken down for this.
need=()
for s in "${SITES[@]}"; do
  n=${SITE_HOST[$s]}
  if put "$BUILD/nginx/sites-available/$s" "/etc/nginx/sites-available/$s" 0644; then NGX_CHANGED=1; fi
  if put "$BUILD/nginx/bootstrap/$s-acme" "/etc/nginx/sites-available/$s-acme" 0644; then NGX_CHANGED=1; fi
  if has_cert "$n"; then
    if symlink "/etc/nginx/sites-available/$s" "/etc/nginx/sites-enabled/$s"; then NGX_CHANGED=1; fi
  else
    need+=("$n")
    if symlink "/etc/nginx/sites-available/$s-acme" "/etc/nginx/sites-enabled/$s"; then NGX_CHANGED=1; fi
  fi
done
certs_args=(); ((STAGING)) && certs_args+=(--staging)
if ((${#need[@]})); then
  info "no cert yet for: ${need[*]} (ACME-only stub linked)"
  nginx_apply; NGX_CHANGED=0
  if starting; then
    LETSENCRYPT_EMAIL=$LETSENCRYPT_EMAIL bash "$HERE/scripts/certs.sh" "${certs_args[@]}" "${need[@]}" ||
      problem "certbot failed for: ${need[*]} (DNS? port 80?); those sites stay on the ACME stub until the next deploy"
  else
    LETSENCRYPT_EMAIL=$LETSENCRYPT_EMAIL bash "$HERE/scripts/certs.sh" --dry-run "${certs_args[@]}" "${need[@]}" | sed 's/^/    /'
  fi
  for s in "${SITES[@]}"; do
    if has_cert "${SITE_HOST[$s]}" && symlink "/etc/nginx/sites-available/$s" "/etc/nginx/sites-enabled/$s"; then NGX_CHANGED=1; fi
  done
else
  info "certs present for: ${SITE_HOST[*]}"
fi
if ((NGX_CHANGED)); then nginx_apply
elif starting && ! systemctl is-active --quiet nginx; then nginx_apply
else info "nginx unchanged"; fi
svc systemctl enable --now certbot.timer

# ================================================================ 6. compose stack
log "6/8 compose stack ($STACK)"
QW_CHANGED=0 PROM_CHANGED=0
put "$BUILD/stack/compose.yaml" "$STACK/compose.yaml" 0644 || true
if put "$BUILD/stack/quickwit/quickwit.yaml" "$STACK/quickwit/quickwit.yaml" 0644; then QW_CHANGED=1; fi
if put_tree "$BUILD/stack/prometheus" "$STACK/prometheus" 0644; then PROM_CHANGED=1; fi
if put_tree "$BUILD/stack/grafana" "$STACK/grafana" 0644; then GRAFANA_CHANGED=1; fi
# Grafana logs an error for each provisioning directory that does not exist
for d in plugins alerting; do mkdir_p "$STACK/grafana/provisioning/$d" 0755; done

# Quickwit datasource plugin: pinned zip, sha256-verified, unpacked root-owned and mounted
# read-only. Grafana downloads nothing at runtime (GF_PLUGINS_PREINSTALL_DISABLED).
PLUGINS=$DATA/grafana-plugins
if [[ $(cat "$DESTDIR$PLUGINS/$QW_PLUGIN_ID/.deckhead-sha256" 2>/dev/null) != "$QW_PLUGIN_SHA256" ]]; then
  info "install Grafana plugin $QW_PLUGIN_ID $QW_PLUGIN_VERSION -> $PLUGINS"
  if ((DRY_RUN)); then info "+ curl -fsSL $QW_PLUGIN_URL  (verify sha256, unpack)"
  elif fetch_verified "$QW_PLUGIN_URL" "$QW_PLUGIN_SHA256" "$BUILD/$QW_PLUGIN_ZIP"; then
    mkdir -p "$BUILD/plugin"
    python3 -I -m zipfile -e "$BUILD/$QW_PLUGIN_ZIP" "$BUILD/plugin"
    [[ -f $BUILD/plugin/$QW_PLUGIN_ID/plugin.json ]] || die "$QW_PLUGIN_ZIP: unexpected layout"
    # zipfile drops the mode bits; only the backend for this platform needs to run
    find "$BUILD/plugin/$QW_PLUGIN_ID" -name 'gpx_*' ! -name '*_linux_amd64' -delete
    printf '%s\n' "$QW_PLUGIN_SHA256" >"$BUILD/plugin/$QW_PLUGIN_ID/.deckhead-sha256"
    find "$BUILD/plugin" -type d -exec chmod 0755 {} +
    find "$BUILD/plugin" -type f -exec chmod 0644 {} +
    chmod 0755 "$BUILD/plugin/$QW_PLUGIN_ID"/gpx_*_linux_amd64
    rm -rf "$DESTDIR$PLUGINS/${QW_PLUGIN_ID:?}"
    cp -r "$BUILD/plugin/$QW_PLUGIN_ID" "$DESTDIR$PLUGINS/$QW_PLUGIN_ID"
    GRAFANA_CHANGED=1
  else info "(staged: plugin not downloaded; set DECKHEAD_DOWNLOAD_DIR to stage it)"; fi
fi

# Geolocation databases for the console's traffic map (mounted read-only; the console opens
# them once at start, so a new file means a restart). Optional: see install_geo_db.
GEO_CHANGED=0
if install_geo_db country "$GEO_COUNTRY_SHA256"; then GEO_CHANGED=1; fi
if install_geo_db asn "$GEO_ASN_SHA256"; then GEO_CHANGED=1; fi
if ((DRY_RUN == 0)) && [[ ! -s $DESTDIR$DATA/geo/dbip-country-lite.mmdb ]]; then
  warn "no geolocation database in $DATA/geo: the console runs, its traffic map stays empty until a deploy installs one"
fi

compose=(docker compose -f "$STACK/compose.yaml")
if live && [[ ! -f /opt/deckhead/apps/console/Dockerfile ]]; then
  die "/opt/deckhead/apps/console/Dockerfile is missing: the bundle is incomplete"
fi
running_before=""
if starting; then running_before=$("${compose[@]}" ps --services --status running 2>/dev/null || true); fi
svc "${compose[@]}" build console
svc "${compose[@]}" up -d --remove-orphans
# `up` recreates a service when its definition or image changed, not when a bind-mounted
# config file did. Only services that were already running need the restart.
was_running() { grep -qx "$1" <<<"$running_before"; }
restart=()
if ((QW_CHANGED)) && was_running quickwit; then restart+=(quickwit); fi
if ((PROM_CHANGED)) && was_running prometheus; then restart+=(prometheus); fi
if ((GRAFANA_CHANGED)) && was_running grafana; then restart+=(grafana); fi
if ((GEO_CHANGED)) && was_running console; then restart+=(console); fi
if ((${#restart[@]})); then svc "${compose[@]}" restart "${restart[@]}"; fi

# ================================================================ 7. Quickwit indexes + sources
log "7/8 Quickwit indexes and SQS sources"
# The rendered configs are kept in the stack dir for review; Quickwit only ever gets them
# through its API (quickwit/apply.sh: create when absent, update indexes, never touch an
# existing source).
for t in "${LOG_TYPES[@]}"; do
  put "$BUILD/quickwit/indexes/deckhead-$t.yaml" "$STACK/quickwit/indexes/deckhead-$t.yaml" 0644 || true
  put "$BUILD/quickwit/sources/sqs-$t.yaml" "$STACK/quickwit/sources/sqs-$t.yaml" 0644 || true
done
if starting; then
  bash "$HERE/quickwit/apply.sh" --url "$QW" --configs "$STACK/quickwit" --state "$DATA/quickwit-applied" ||
    problem "Quickwit indexes/sources not fully applied (see the lines above; docker logs deckhead-quickwit-1)"
else
  info "(not run) quickwit/apply.sh --url $QW --configs $STACK/quickwit --state $DATA/quickwit-applied"
fi

# ================================================================ 8. verify
log "8/8 verify"
probe() {   # LABEL URL EXPECTED_CODE
  local code; code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$2" 2>/dev/null) || code=000
  if [[ $code == "$3" ]]; then info "ok    $1 ($code)"; else problem "$1: expected HTTP $3, got $code ($2)"; fi
}
if starting; then
  for u in nginx oauth2-proxy@console oauth2-proxy@grafana deckhead-imds-guard deckhead-health.timer; do
    if systemctl is-active --quiet "$u"; then info "ok    $u active"; else problem "$u is not active (journalctl -u $u)"; fi
  done
  # Grafana and the console need a moment after `up`, and either may have just been recreated.
  for ((i = 0; i < 30; i++)); do
    [[ $(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:3000/api/health 2>/dev/null) == 200 &&
      $(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:3300/healthz 2>/dev/null) == 200 ]] && break
    sleep 2
  done
  probe "quickwit readyz" "$QW/health/readyz" 200
  probe "console healthz" http://127.0.0.1:3300/healthz 200
  probe "grafana health" http://127.0.0.1:3000/api/health 200
  probe "prometheus ready" http://127.0.0.1:9090/-/ready 200
  probe "node-exporter" http://127.0.0.1:9100/metrics 200
  probe "oauth2-proxy console" http://127.0.0.1:4180/ping 200
  probe "oauth2-proxy grafana" http://127.0.0.1:4181/ping 200
  for s in "${SITES[@]}"; do
    n=${SITE_HOST[$s]}
    if has_cert "$n"; then info "ok    cert for $n"; else problem "no cert for $n: site is on its ACME stub"; fi
  done
  # Anything listening beyond loopback other than nginx is a finding.
  pub=$(ss -Hltn 2>/dev/null | awk '{print $4}' | grep -Ev '^(127\.|\[::1\])' | grep -Ev ':(80|443)$' | sort -u | tr '\n' ' ' || true)
  if [[ -n ${pub// /} ]]; then warn "non-loopback listeners besides 80/443: $pub (expected: none but nginx; the security group is the outer gate)"; fi
else
  info "(not run) systemctl is-active nginx oauth2-proxy@console oauth2-proxy@grafana deckhead-imds-guard"
  info "(not run) probes: quickwit :7280, console :3300, grafana :3000, prometheus :9090, node-exporter :9100, oauth2-proxy :4180 :4181"
fi

if ((${#PROBLEMS[@]})); then
  warn "${#PROBLEMS[@]} problem(s):"
  for p in "${PROBLEMS[@]}"; do warn "  - $p"; done
fi
log "done$( ((DRY_RUN)) && echo ' (dry run: nothing changed)')$( [[ -n $DESTDIR ]] && echo " (staged under $DESTDIR)")$( ((NO_START)) && echo ' (--no-start)')"
if ((${#PROBLEMS[@]})); then exit 3; fi
exit 0
