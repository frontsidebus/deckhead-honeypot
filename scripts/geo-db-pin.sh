#!/usr/bin/env bash
# Pin the DB-IP Lite geolocation databases (IP to Country, IP to ASN) that mgmt/deploy.sh
# installs for the console's traffic map: download one month's two .mmdb.gz files, compute
# their sha256 and rewrite GEO_DB_MONTH, GEO_COUNTRY_SHA256 and GEO_ASN_SHA256 in
# mgmt/deploy.sh. Review the diff, commit, and the next mgmt deploy installs that month.
#
#   scripts/geo-db-pin.sh [YYYY-MM] [--dir DIR] [--check]
#
#   YYYY-MM   the month to pin (default: the current UTC month)
#   --dir DIR use dbip-{country,asn}-lite-YYYY-MM.mmdb.gz from DIR instead of downloading
#   --check   change nothing; exit 1 if the files do not match what deploy.sh pins
#
# DB-IP publishes a new build at the start of each month and keeps only the current and the
# previous month online, so a pin stops being downloadable after about two months. A node
# that already has a database keeps it; a new data volume would get none until the pin is
# bumped. Licence: CC BY 4.0 (https://db-ip.com/db/download/ip-to-country-lite); the console shows the attribution.
# The files are not committed. Needs curl, gzip, sha256sum, python3.
# Exit codes: 0 pinned (or --check matched), 1 failed, 2 usage.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=${GEO_DB_PIN_FILE:-$HERE/../mgmt/deploy.sh}
URL=https://download.db-ip.com/free
month="" dir="" check=0
while (($#)); do
  case $1 in
    --dir) [[ -n ${2:-} ]] || { echo "--dir needs a value" >&2; exit 2; }; dir=$2; shift ;;
    --check) check=1 ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) [[ -z $month ]] || { echo "one month only" >&2; exit 2; }; month=$1 ;;
  esac
  shift
done
: "${month:=$(date -u +%Y-%m)}"
[[ $month =~ ^20[0-9]{2}-(0[1-9]|1[0-2])$ ]] || { echo "month must be YYYY-MM" >&2; exit 2; }
[[ -f $DEPLOY ]] || { echo "no deploy.sh at $DEPLOY" >&2; exit 1; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
declare -A sha=()
for kind in country asn; do
  name=dbip-$kind-lite-$month.mmdb.gz
  if [[ -n $dir ]]; then
    [[ -f $dir/$name ]] || { echo "$dir/$name not found" >&2; exit 1; }
    cp "$dir/$name" "$work/$name"
  else
    echo "download $URL/$name" >&2
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 --max-filesize 134217728 -o "$work/$name" "$URL/$name" ||
      { echo "download failed: $URL/$name (DB-IP keeps only the current and the previous month)" >&2; exit 1; }
  fi
  # It must be what it says: a gzip of a MaxMind DB whose type is DB-IP's for this kind.
  gzip -dc "$work/$name" >"$work/$kind.mmdb" 2>/dev/null || { echo "$name is not a gzip file" >&2; exit 1; }
  python3 -I - "$work/$kind.mmdb" "$kind" <<'PY' || { echo "$name is not a DB-IP $kind Lite MMDB" >&2; exit 1; }
import sys
tail = open(sys.argv[1], "rb").read()[-131072:]
at = tail.rfind(b"\xab\xcd\xefMaxMind.com")
sys.exit(0 if at >= 0 and (b"DBIP-%s-Lite" % sys.argv[2].encode()).lower() in tail[at:].lower() else 1)
PY
  sha[$kind]=$(sha256sum "$work/$name" | cut -d' ' -f1)
  echo "  $name  sha256 ${sha[$kind]}  ($(stat -c %s "$work/$kind.mmdb") bytes unpacked)" >&2
done

want=$(printf 'GEO_DB_MONTH=%s\nGEO_COUNTRY_SHA256=%s\nGEO_ASN_SHA256=%s\n' "$month" "${sha[country]}" "${sha[asn]}")
have=$(grep -E '^(GEO_DB_MONTH|GEO_COUNTRY_SHA256|GEO_ASN_SHA256)=' "$DEPLOY" || true)
[[ $(wc -l <<<"$have") -eq 3 ]] || { echo "$DEPLOY: expected one line each for GEO_DB_MONTH, GEO_COUNTRY_SHA256, GEO_ASN_SHA256" >&2; exit 1; }
if [[ $have == "$want" ]]; then echo "already pinned: $month" >&2; exit 0; fi
if ((check)); then echo "deploy.sh pins something else than these $month files" >&2; exit 1; fi
sed -E -i \
  -e "s/^GEO_DB_MONTH=.*/GEO_DB_MONTH=$month/" \
  -e "s/^GEO_COUNTRY_SHA256=.*/GEO_COUNTRY_SHA256=${sha[country]}/" \
  -e "s/^GEO_ASN_SHA256=.*/GEO_ASN_SHA256=${sha[asn]}/" "$DEPLOY"
echo "pinned $month in ${DEPLOY#"$HERE"/../}: review with git diff, run the mgmt tests, commit" >&2
