#!/bin/bash
# shellcheck disable=SC2154  # helper_version, helper_sha256, sign_in_after_seconds: Terraform templatefile()
# First-boot fetch. Fails closed: nothing from the bundle runs unless the
# helper and the bundle both match their pinned sha256.
set -euo pipefail
umask 077
# shellcheck disable=SC1091
. /etc/deckhead/sensor.env
pki=/etc/deckhead/pki
helper=/usr/local/bin/aws_signing_helper
work=$(mktemp -d /var/tmp/deckhead.XXXXXX)
trap 'rm -rf "$work"' EXIT
fetch() { curl -fsS --proto '=https' --tlsv1.2 --retry 8 --retry-all-errors --retry-delay 5 --max-time 300 "$@"; }

fetch -o "$work/helper" "https://rolesanywhere.amazonaws.com/releases/${helper_version}/X86_64/Linux/Amzn2023/aws_signing_helper"
echo "${helper_sha256}  $work/helper" | sha256sum -c --quiet -
install -o root -g root -m 0755 "$work/helper" "$helper"

# No sign-in until the host has been up for a while. The apply that created
# this sensor adds its address to the origin tripwire only after the instance
# exists, and a sign-in that gets there first is reported as a stolen
# certificate. Counted from boot, so a slow download uses the time up.
while (( $(cut -d. -f1 /proc/uptime) < ${sign_in_after_seconds} )); do sleep 5; done

# Temporary credentials go from the helper to curl through pipes, never argv.
"$helper" credential-process --certificate "$pki/sensor.crt" --private-key "$pki/sensor.key" \
  --trust-anchor-arn "$TRUST_ANCHOR_ARN" --profile-arn "$PROFILE_ARN" --role-arn "$ROLE_ARN" --region "$AWS_REGION" |
  python3 -c 'import json,sys
d=json.load(sys.stdin)
print("user = \"%s:%s\"" % (d["AccessKeyId"], d["SecretAccessKey"]))
print("header = \"x-amz-security-token: %s\"" % d["SessionToken"])' |
  fetch -K - --aws-sigv4 "aws:amz:$AWS_REGION:s3" \
    -H "x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
    -o "$work/bundle.zip" "https://$ARTIFACTS_BUCKET.s3.$AWS_REGION.amazonaws.com/$BUNDLE_KEY"
echo "$BUNDLE_SHA256  $work/bundle.zip" | sha256sum -c --quiet -

rm -rf /opt/deckhead.new
python3 -m zipfile -e "$work/bundle.zip" /opt/deckhead.new
rm -rf /opt/deckhead
mv /opt/deckhead.new /opt/deckhead
chown -R root:root /opt/deckhead
# Extracted under umask 077, so everything is root-only. The bundle holds no
# secrets, and containers that run as other users read parts of it.
chmod -R u=rwX,go=rX /opt/deckhead
exec /bin/bash /opt/deckhead/sensor/bootstrap.sh
