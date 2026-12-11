#!/usr/bin/env bash
# Run gitleaks over the files of one commit, or over a directory. Nothing is
# sent anywhere and no image is pulled.
#
#   scripts/secrets-scan.sh [--ref REF]    the files of a commit (default HEAD),
#                                          never the work tree: untracked files
#                                          such as terraform.tfvars are yours
#   scripts/secrets-scan.sh --dir DIR      a directory as it is
#
# gitleaks is taken from PATH (GITLEAKS names another binary). Without one,
# the pinned container image is used if docker already has it; get it with
#   docker pull "$GITLEAKS_IMAGE"          (the default is below)
# The rules are the scanned tree's own .gitleaks.toml when it has one.
# Findings are reported with the matched text redacted.
#
# Exit codes: 0 clean, 1 finding(s) or the scan failed, 2 bad invocation,
# 3 gitleaks is not available (callers decide whether that is a failure).
set -euo pipefail

# The release the CI action runs, by digest.
GITLEAKS_IMAGE=${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks:v8.24.3@sha256:e1b35e12a8c6fa8901f060459cfb6b2fc4c484d3afbe3b029733a3bbfab07055}
GITLEAKS=${GITLEAKS:-gitleaks}

usage() {
  echo "usage: $0 [--ref REF | --dir DIR]" >&2
  exit 2
}

ref=HEAD dir=""
while (($#)); do
  case $1 in
    --ref) [[ $# -ge 2 ]] || usage; ref=$2; shift ;;
    --dir) [[ $# -ge 2 ]] || usage; dir=$2; shift ;;
    -h | --help) sed -n '2,/^set -euo pipefail/{/^set -euo pipefail/!p}' "$0"; exit 0 ;;
    *) usage ;;
  esac
  shift
done

work=""
cleanup() { [[ -z $work ]] || rm -rf "$work"; }
trap cleanup EXIT

if [[ -z $dir ]]; then
  root=$(git -C "$(dirname "${BASH_SOURCE[0]}")/.." rev-parse --show-toplevel 2>/dev/null) ||
    { echo "secrets-scan: not inside a git work tree" >&2; exit 2; }
  commit=$(git -C "$root" rev-parse --verify --quiet "$ref^{commit}") ||
    { echo "secrets-scan: $ref is not a commit" >&2; exit 2; }
  work=$(mktemp -d)
  dir=$work/tree
  mkdir "$dir"
  git -C "$root" archive --format=tar "$commit" | tar -x -C "$dir"
fi
[[ -d $dir ]] || { echo "secrets-scan: $dir is not a directory" >&2; exit 2; }
dir=$(cd "$dir" && pwd -P)

args=(dir --no-banner --redact)
if command -v "$GITLEAKS" >/dev/null 2>&1; then
  [[ ! -f $dir/.gitleaks.toml ]] || args+=(--config "$dir/.gitleaks.toml")
  "$GITLEAKS" "${args[@]}" "$dir" && rc=0 || rc=$?
elif command -v docker >/dev/null 2>&1 && docker image inspect "$GITLEAKS_IMAGE" >/dev/null 2>&1; then
  [[ ! -f $dir/.gitleaks.toml ]] || args+=(--config /scan/.gitleaks.toml)
  docker run --rm --network none -v "$dir:/scan:ro" "$GITLEAKS_IMAGE" "${args[@]}" /scan && rc=0 || rc=$?
else
  echo "secrets-scan: gitleaks is not installed and docker does not have $GITLEAKS_IMAGE" >&2
  exit 3
fi

if [[ $rc -ne 0 ]]; then
  echo "secrets-scan: gitleaks reported findings or failed (exit $rc)" >&2
  exit 1
fi
echo "secrets-scan: OK"
