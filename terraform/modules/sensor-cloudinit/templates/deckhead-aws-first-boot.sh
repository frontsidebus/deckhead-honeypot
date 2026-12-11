#!/bin/bash
# First boot on EC2 only. Runs deckhead-fetch as every sensor does, after two
# things that are particular to EC2. Both are here, and not in bootstrap.sh,
# so that the bundle every provider shares did not have to change.
set -euo pipefail

# An EC2 instance does not see its public address: the interface has the
# private one and the internet gateway translates. bootstrap.sh takes "the
# address attackers reach" from the interface, and the decoys put it in the
# canary URLs and the certificate. So the public address is asked of the
# metadata service (version 2: a session token from a PUT) and put on the
# interface for as long as bootstrap.sh runs, then taken off again. It is a
# /32 that nothing routes through; traffic keeps arriving for the private
# address.
md=http://169.254.169.254/latest
imds() { curl -fsS --max-time 3 --retry 5 --retry-delay 2 --retry-connrefused "$@"; }
token=$(imds -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' "$md/api/token")
address=$(imds -H "X-aws-ec2-metadata-token: $token" "$md/meta-data/public-ipv4")
[[ $address =~ ^[0-9]+(\.[0-9]+){3}$ ]] || {
  echo "deckhead-aws-first-boot: the metadata service gave no public IPv4 address" >&2
  exit 1
}
iface=$(ip -4 -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
[[ -n $iface ]] || {
  echo "deckhead-aws-first-boot: no IPv4 default route" >&2
  exit 1
}
ip -4 addr add "$address/32" dev "$iface"
trap 'ip -4 addr del "$address/32" dev "$iface" 2>/dev/null || true' EXIT

# Ubuntu's EC2 image ships the SSM agent. A sensor has no instance profile,
# so the agent has nothing to register with, unless the account has Default
# Host Management Configuration turned on, in which case it would give the
# account a shell on the sensor. Nobody administers a sensor: it is rebuilt.
systemctl disable --now snap.amazon-ssm-agent.amazon-ssm-agent.service >/dev/null 2>&1 || true
systemctl mask snap.amazon-ssm-agent.amazon-ssm-agent.service >/dev/null 2>&1 || true

/usr/local/sbin/deckhead-fetch
