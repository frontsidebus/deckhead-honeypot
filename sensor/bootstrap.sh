#!/usr/bin/env bash
# Deckhead sensor bootstrap (Ubuntu 24.04). Idempotent: cloud-init runs it
# once on first boot, and it can be re-run by hand.
#
#   bootstrap.sh                      configure this host and start the stack
#   bootstrap.sh --destdir DIR        render configuration under DIR and stop
#                                     (tests; touches nothing else)
#
# With --destdir, DIR/etc/deckhead/sensor.env must exist, and the network
# facts come from DECKHEAD_IFACE, DECKHEAD_PUBLIC_IP and DECKHEAD_HOME_NET.
#
# Run it as `bash bootstrap.sh`: the bundle is unpacked without mode bits.
set -euo pipefail

BUNDLE_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SENSOR_DIR="$BUNDLE_ROOT/sensor"
DESTDIR=""

# Fixed ids. compose.yaml and nftables/deckhead.nft use the same numbers.
UID_SIGNER=870
UID_VECTOR=871
UID_DECOY=10001
UID_COWRIE=999
UID_SURICATA=998

# Fingerprint of Docker's apt signing key (https://docs.docker.com/engine/install/ubuntu/).
DOCKER_KEY_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88

# The same strings as in compose.yaml; sensor/tests checks they match.
COWRIE_IMAGE='cowrie/cowrie:3.1.11@sha256:062e773fdf1ad14ccc009126d1f777881164ed5c8f3f1a6832b345ba2d62894c'
SURICATA_IMAGE='jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3'

log() { printf 'deckhead-bootstrap: %s\n' "$*"; }
die() {
  printf 'deckhead-bootstrap: ERROR: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --destdir)
      [[ $# -ge 2 ]] || die "--destdir needs a directory"
      DESTDIR=$2
      shift 2
      ;;
    -h | --help)
      sed -n '2,13p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

ETC="${DESTDIR}/etc/deckhead"
[[ -f "$ETC/sensor.env" ]] || die "$ETC/sensor.env is missing"

# Only names from the contract are read; the file is not sourced.
env_value() {
  local key=$1 line
  line=$(grep -m1 -E "^${key}=" "$ETC/sensor.env") || die "sensor.env lacks $key"
  printf '%s' "${line#*=}"
}
SENSOR_ID=$(env_value SENSOR_ID)
SENSOR_PROVIDER=$(env_value SENSOR_PROVIDER)
ADMIN_SSH_PORT=$(env_value ADMIN_SSH_PORT)
[[ "$SENSOR_ID" =~ ^[a-z0-9-]{1,32}$ ]] || die "bad SENSOR_ID"
[[ -z "$ADMIN_SSH_PORT" || "$ADMIN_SSH_PORT" =~ ^[0-9]{4,5}$ ]] || die "bad ADMIN_SSH_PORT"

# ---------------------------------------------------------------------------
# Network facts
# ---------------------------------------------------------------------------

detect_network() {
  if [[ -n "$DESTDIR" ]]; then
    IFACE=${DECKHEAD_IFACE:?set DECKHEAD_IFACE with --destdir}
    PUBLIC_IP=${DECKHEAD_PUBLIC_IP:?set DECKHEAD_PUBLIC_IP with --destdir}
    HOME_NET=${DECKHEAD_HOME_NET:-$PUBLIC_IP}
    return
  fi

  # The interface of the default route, and the global addresses on it. On
  # DigitalOcean the list includes the anchor address that reserved-IP
  # traffic is delivered to; the public address is the first non-private one.
  IFACE=$(ip -4 -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
  [[ -n "$IFACE" ]] || die "no IPv4 default route"
  HOME_NET=$(ip -4 -o addr show dev "$IFACE" scope global | awk '{split($4, a, "/"); print a[1]}' | sort -u | paste -sd, -)
  [[ -n "$HOME_NET" ]] || die "no global IPv4 address on $IFACE"
  PUBLIC_IP=$(tr ',' '\n' <<<"$HOME_NET" | grep -Ev '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' | head -n1 || true)
  [[ -n "$PUBLIC_IP" ]] || PUBLIC_IP=${HOME_NET%%,*}

  # A DigitalOcean reserved IP is not configured on the droplet; ask the
  # metadata service so the decoy advertises the address attackers use.
  if [[ "$SENSOR_PROVIDER" == "digitalocean" ]]; then
    local md=http://169.254.169.254/metadata/v1/reserved_ip/ipv4 reserved
    if [[ "$(curl -fsS --max-time 3 "$md/active" 2>/dev/null || true)" == "true" ]]; then
      reserved=$(curl -fsS --max-time 3 "$md/ip_address" 2>/dev/null || true)
      if [[ "$reserved" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
        PUBLIC_IP=$reserved
        HOME_NET="$HOME_NET,$reserved"
      fi
    fi
  fi
}

render() {
  python3 "$SENSOR_DIR/render.py" \
    --destdir "${DESTDIR:-/}" \
    --bundle-root "$BUNDLE_ROOT" \
    --iface "$IFACE" \
    --public-ip "$PUBLIC_IP" \
    --home-net "$HOME_NET"
}

detect_network
if [[ -n "$DESTDIR" ]]; then
  render
  log "rendered configuration for $SENSOR_ID under $ETC"
  exit 0
fi

[[ $EUID -eq 0 ]] || die "must run as root"
export DEBIAN_FRONTEND=noninteractive
umask 022

# ---------------------------------------------------------------------------
# Packages
# ---------------------------------------------------------------------------

configure_apt() {
  # The cloud firewall and nftables allow outbound 443 only, and provider
  # images point apt at plain-HTTP mirrors (one of which has no HTTPS).
  rm -f /etc/apt/sources.list.d/*.sources.curtin.orig
  : >/etc/apt/sources.list
  cat >/etc/apt/sources.list.d/ubuntu.sources <<'EOF'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
  # cloud-init would otherwise put the provider mirror back on next boot.
  mkdir -p /etc/cloud/cloud.cfg.d
  printf 'apt:\n  preserve_sources_list: true\n' >/etc/cloud/cloud.cfg.d/99-deckhead-apt.cfg
}

apt_retry() {
  local attempt
  for attempt in 1 2 3 4 5; do
    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=3 "$@"; then
      return 0
    fi
    log "apt-get $1 failed (attempt $attempt), retrying"
    sleep $((attempt * 10))
  done
  die "apt-get $* failed"
}

install_packages() {
  apt_retry update -q
  apt_retry install -y -q --no-install-recommends \
    ca-certificates curl gnupg nftables openssl logrotate unattended-upgrades python3

  install -d -m 0755 /etc/apt/keyrings
  if [[ ! -s /etc/apt/keyrings/docker.asc ]]; then
    local tmp fpr
    tmp=$(mktemp)
    curl -fsS --proto '=https' --tlsv1.2 --retry 5 -o "$tmp" https://download.docker.com/linux/ubuntu/gpg
    fpr=$(gpg --show-keys --with-colons "$tmp" | awk -F: '$1 == "fpr" {print $10; exit}')
    [[ "$fpr" == "$DOCKER_KEY_FPR" ]] || die "Docker apt key fingerprint is $fpr, expected $DOCKER_KEY_FPR"
    install -m 0644 "$tmp" /etc/apt/keyrings/docker.asc
    rm -f "$tmp"
  fi
  cat >/etc/apt/sources.list.d/docker.sources <<'EOF'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF

  # Before the engine is installed, so that it never starts with defaults.
  install -d -m 0755 /etc/docker
  cat >/etc/docker/daemon.json <<'EOF'
{
  "icc": false,
  "ipv6": false,
  "live-restore": true,
  "no-new-privileges": true,
  "userland-proxy": false,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF

  apt_retry update -q
  apt_retry install -y -q --no-install-recommends \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  cat >/etc/apt/apt.conf.d/52deckhead-unattended <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
  systemctl enable --now unattended-upgrades.service >/dev/null
}

# ---------------------------------------------------------------------------
# Users and directories
# ---------------------------------------------------------------------------

ensure_user() {
  local name=$1 uid=$2 current
  if current=$(id -u "$name" 2>/dev/null); then
    [[ "$current" == "$uid" ]] || die "user $name exists with uid $current, expected $uid"
    return
  fi
  if getent passwd "$uid" >/dev/null; then
    die "uid $uid is taken by $(getent passwd "$uid" | cut -d: -f1), needed for $name"
  fi
  groupadd --system --gid "$uid" "$name"
  useradd --system --uid "$uid" --gid "$uid" --home-dir /nonexistent --no-create-home \
    --shell /usr/sbin/nologin "$name"
}

setup_accounts_and_dirs() {
  ensure_user deckhead-signer "$UID_SIGNER"
  ensure_user deckhead-vector "$UID_VECTOR"

  # No console or password login for root; this host is rebuilt, not repaired.
  passwd -l root >/dev/null

  chmod 0755 /etc/deckhead
  chmod 0600 /etc/deckhead/sensor.env /etc/deckhead/decoy.env

  # The signing helper is the only reader of the sensor key.
  chown -R deckhead-signer:deckhead-signer /etc/deckhead/pki
  chmod 0500 /etc/deckhead/pki
  chmod 0400 /etc/deckhead/pki/sensor.crt /etc/deckhead/pki/sensor.key

  # Each log directory belongs to its writer; Vector (another uid) reads.
  install -d -m 0755 /var/log/deckhead /var/lib/deckhead
  install -d -m 0755 -o "$UID_COWRIE" -g "$UID_COWRIE" /var/log/deckhead/cowrie /var/lib/deckhead/cowrie
  install -d -m 0755 -o "$UID_DECOY" -g "$UID_DECOY" /var/log/deckhead/decoy
  # Group root and group-writable: Suricata checks that its log directory is
  # writable while still root, before it switches user, and root in that
  # container has no CAP_DAC_OVERRIDE to write to another user's directory.
  install -d -m 0775 -o "$UID_SURICATA" -g 0 /var/log/deckhead/suricata
  install -d -m 0750 -o "$UID_VECTOR" -g "$UID_VECTOR" /var/lib/deckhead/vector
}

# ---------------------------------------------------------------------------
# Real sshd: moved and locked down, or gone
# ---------------------------------------------------------------------------

configure_sshd() {
  # Port 22 belongs to Cowrie, so the real sshd must be off it before the
  # stack starts. Ubuntu 24.04 socket-activates sshd; the socket is disabled
  # either way so that only sshd_config decides the port.
  systemctl disable --now ssh.socket >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/ssh.service.d/00-socket.conf /etc/systemd/system/ssh.socket.d/addresses.conf

  if [[ -z "$ADMIN_SSH_PORT" ]]; then
    systemctl disable --now ssh.service >/dev/null 2>&1 || true
    systemctl mask ssh.service ssh.socket >/dev/null 2>&1
    rm -f /etc/ssh/sshd_config.d/00-deckhead.conf
    systemctl daemon-reload
    log "sshd masked (no admin SSH configured)"
    return
  fi

  # 00- sorts first, and sshd keeps the first value it reads for each keyword.
  cat >/etc/ssh/sshd_config.d/00-deckhead.conf <<EOF
Port $ADMIN_SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers deckadmin
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
EOF
  chmod 0644 /etc/ssh/sshd_config.d/00-deckhead.conf
  install -d -m 0755 /run/sshd
  sshd -t || die "sshd configuration does not validate"
  systemctl unmask ssh.service >/dev/null 2>&1 || true
  systemctl daemon-reload
  systemctl enable ssh.service >/dev/null
  systemctl restart ssh.service
  log "sshd on port $ADMIN_SSH_PORT, keys only, user deckadmin"
}

# ---------------------------------------------------------------------------
# Host firewall
# ---------------------------------------------------------------------------

apply_firewall() {
  # Ubuntu's nftables.service loads /etc/nftables.conf, which begins with
  # `flush ruleset` and would wipe Docker's rules on a reload. Ours replaces
  # only its own table.
  systemctl disable --now nftables.service >/dev/null 2>&1 || true
  nft -c -f /etc/deckhead/deckhead.nft || die "deckhead.nft does not validate"
  install -m 0644 "$SENSOR_DIR/systemd/deckhead-nftables.service" /etc/systemd/system/deckhead-nftables.service
  systemctl daemon-reload
  systemctl enable deckhead-nftables.service >/dev/null
  systemctl restart deckhead-nftables.service
  nft list table inet deckhead >/dev/null || die "table inet deckhead is not loaded"
}

# ---------------------------------------------------------------------------
# AWS credentials for Vector
# ---------------------------------------------------------------------------

start_signer() {
  [[ -x /usr/local/bin/aws_signing_helper ]] || die "aws_signing_helper is missing (cloud-init installs it)"
  install -m 0644 "$SENSOR_DIR/systemd/deckhead-signer.service" /etc/systemd/system/deckhead-signer.service
  systemctl daemon-reload
  systemctl enable deckhead-signer.service >/dev/null
  systemctl restart deckhead-signer.service

  local attempt
  for attempt in $(seq 1 30); do
    if curl -fsS -o /dev/null --max-time 2 -X PUT \
      -H 'x-aws-ec2-metadata-token-ttl-seconds: 60' http://127.0.0.1:9911/latest/api/token; then
      return 0
    fi
    sleep 2
  done
  # Not fatal: the honeypots should still come up, and Vector buffers to disk
  # and retries. `journalctl -u deckhead-signer` says why.
  log "WARNING: signing helper is not answering on 127.0.0.1:9911 after $((attempt * 2))s"
}

# ---------------------------------------------------------------------------
# Decoy TLS certificate
# ---------------------------------------------------------------------------

make_decoy_cert() {
  # Keep the name in the persona's own domain (apps/decoy/app/personas.py),
  # so the certificate and the pages it protects tell the same story.
  local dir=/etc/deckhead/tls domain cn
  case "${PERSONA:-default}" in
    labs) domain=quillmere.internal ;;
    *) domain=farrowdale.internal ;;
  esac
  cn="app-prod-02.$domain"
  install -d -m 0750 -o root -g "$UID_DECOY" "$dir"
  if [[ ! -s "$dir/cert.pem" || ! -s "$dir/key.pem" ]]; then
    # Self-signed, made here, never leaves the host. An internal-looking
    # name with the public address as a SAN, as a forgotten box would have.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -days 730 -subj "/O=IT Operations/CN=$cn" \
      -addext "subjectAltName=DNS:$cn,DNS:app-prod-02,IP:$PUBLIC_IP" \
      -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=serverAuth" \
      -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
  fi
  chown "$UID_DECOY:$UID_DECOY" "$dir/cert.pem" "$dir/key.pem"
  chmod 0444 "$dir/cert.pem"
  chmod 0400 "$dir/key.pem"
}

# ---------------------------------------------------------------------------
# Container inputs that come out of the pinned images
# ---------------------------------------------------------------------------

prepare_suricata() {
  # Take suricata.yaml and the *.config files from the image itself, so the
  # defaults always belong to the engine version that reads them. They are
  # 0600 in the image; the engine starts as a root without DAC_OVERRIDE.
  local id dir=/etc/deckhead/suricata name
  id=$(docker create "$SURICATA_IMAGE")
  for name in suricata.yaml classification.config reference.config threshold.config; do
    docker cp "$id:/etc/suricata.dist/$name" "$dir/$name"
  done
  docker rm "$id" >/dev/null
  chown -R root:root "$dir"
  chmod -R u=rwX,go=rX "$dir"
}

prepare_cowrie() {
  # Build Cowrie's filesystem pickle inside the Cowrie image: no network, no
  # capabilities, and the pickle is never loaded by a host interpreter.
  local etc=/etc/deckhead/cowrie work
  work=$(mktemp -d /var/tmp/deckhead-cowrie.XXXXXX)
  chown "$UID_COWRIE:$UID_COWRIE" "$work"
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --user "$UID_COWRIE:$UID_COWRIE" \
    --memory 256m --pids-limit 64 \
    -v "$SENSOR_DIR/cowrie/build_fs.py:/build_fs.py:ro" \
    -v /etc/deckhead/cowrie-honeyfs:/honeyfs:ro \
    -v "$work:/out" \
    "$COWRIE_IMAGE" /build_fs.py /cowrie/cowrie-git/src/cowrie/data/fs.pickle /honeyfs /out/fs.pickle
  install -m 0644 -o root -g root "$work/fs.pickle" "$etc/fs.pickle"
  rm -rf "$work"
  chown -R root:root "$etc"
  chmod -R u=rwX,go=rX "$etc"
}

# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------

install_housekeeping() {
  # Nothing on the host rotates a log Vector reads. Suricata starts a new EVE
  # file every hour and deckhead-watchdog removes the old ones; the decoy
  # rotates its own log; Cowrie renames cowrie.json daily and old days are
  # removed below. The rule removed here used copytruncate, which Vector does
  # not follow.
  rm -f /etc/logrotate.d/deckhead
  cat >/etc/tmpfiles.d/deckhead.conf <<'EOF'
# Already shipped to S3; keep a few days for local debugging.
e /var/log/deckhead/cowrie - - - 3d
e /var/lib/deckhead/cowrie/tty - - - 3d
e /var/lib/deckhead/cowrie/downloads - - - 3d
EOF

  # Restarts unhealthy containers and a Vector that has stopped reading.
  install -m 0644 "$SENSOR_DIR/systemd/deckhead-watchdog.service" /etc/systemd/system/deckhead-watchdog.service
  install -m 0644 "$SENSOR_DIR/systemd/deckhead-watchdog.timer" /etc/systemd/system/deckhead-watchdog.timer
  systemctl daemon-reload
  systemctl enable --now deckhead-watchdog.timer >/dev/null
}

start_fingerprint() {
  # Last, on purpose: the first report becomes the baseline that later ones
  # are compared with, so everything has to be in its final state.
  install -m 0644 "$SENSOR_DIR/systemd/deckhead-fingerprint.service" /etc/systemd/system/deckhead-fingerprint.service
  install -m 0644 "$SENSOR_DIR/systemd/deckhead-fingerprint.timer" /etc/systemd/system/deckhead-fingerprint.timer
  systemctl daemon-reload
  systemctl enable --now deckhead-fingerprint.timer >/dev/null
}

# ---------------------------------------------------------------------------
# Stack
# ---------------------------------------------------------------------------

compose() {
  docker compose --project-name deckhead --env-file /etc/deckhead/compose.env \
    --file "$SENSOR_DIR/compose.yaml" "$@"
}

start_stack() {
  systemctl enable --now docker.service >/dev/null
  compose pull --quiet cowrie suricata vector
  prepare_suricata
  prepare_cowrie
  # The context is the bundle root; see the build section of compose.yaml.
  compose build --quiet decoy
  compose up --detach --remove-orphans
}

main() {
  log "starting for $SENSOR_ID ($SENSOR_PROVIDER), interface $IFACE, address $PUBLIC_IP"
  # The bundle may have been unpacked under a restrictive umask. Containers
  # running as unprivileged users read files from it (the Cowrie filesystem
  # builder, the decoy image's application code), so make it world-readable.
  chmod -R u=rwX,go=rX "$BUNDLE_ROOT"
  configure_apt
  install_packages
  render
  setup_accounts_and_dirs
  configure_sshd
  apply_firewall
  start_signer
  make_decoy_cert
  install_housekeeping
  start_stack
  start_fingerprint
  log "done; containers: $(compose ps --format '{{.Service}}={{.State}}' | paste -sd' ' -)"
}

main
