#!/usr/bin/env bash
# Render templates with envsubst and an EXPLICIT variable list, so that anything else that
# looks like a variable (nginx $host, Prometheus {{ $labels.x }}, Grafana $__interval) survives.
#
#   render.sh --vars "NAME NAME ..." [--optional "NAME ..."] SRC DST
#
#   SRC is a file: rendered to the file DST.
#   SRC is a dir:  every *.tmpl below it is rendered to the same relative path under DST with
#                  the suffix removed; other files are copied verbatim.
#
# Every --vars variable must be set and non-empty in the environment; --optional ones are
# substituted too but may be empty. A rendered file that still contains ${UPPER_CASE} fails
# the run: it means a variable is missing from the list.
# Lives in mgmt/ because the mgmt bundle ships without scripts/; scripts/render.sh is a shim.
set -euo pipefail

vars="" optional=""
while (($#)); do
  case $1 in
    --vars) [[ $# -ge 2 ]] || { echo "render: --vars needs a value" >&2; exit 2; }; vars=$2; shift ;;
    --optional) [[ $# -ge 2 ]] || { echo "render: --optional needs a value" >&2; exit 2; }; optional=$2; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    --) shift; break ;;
    -*) echo "render: unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
[[ $# -eq 2 && -n $vars ]] || { echo "usage: render.sh --vars \"NAME ...\" [--optional \"NAME ...\"] SRC DST" >&2; exit 2; }
src=$1 dst=$2
command -v envsubst >/dev/null || { echo "render: envsubst missing (apt-get install gettext-base)" >&2; exit 2; }

list=""
for v in $vars; do
  [[ $v =~ ^[A-Z_][A-Z0-9_]*$ ]] || { echo "render: bad variable name: $v" >&2; exit 2; }
  [[ -n ${!v:-} ]] || { echo "render: $v is empty or unset" >&2; exit 1; }
  list+="\${$v} "
done
for v in $optional; do
  [[ $v =~ ^[A-Z_][A-Z0-9_]*$ ]] || { echo "render: bad variable name: $v" >&2; exit 2; }
  export "$v=${!v:-}"
  list+="\${$v} "
done

render_one() {   # TEMPLATE OUT
  mkdir -p "$(dirname "$2")"
  envsubst "$list" <"$1" >"$2"
  if grep -nE '\$\{[A-Z_][A-Z0-9_]*\}' "$2" >&2; then
    echo "render: unrendered variable(s) left in $1 (lines above)" >&2
    return 1
  fi
}

if [[ -f $src ]]; then
  render_one "$src" "$dst"
elif [[ -d $src ]]; then
  while IFS= read -r -d '' f; do
    rel=${f#"$src"/}
    if [[ $f == *.tmpl ]]; then
      render_one "$f" "$dst/${rel%.tmpl}"
    else
      mkdir -p "$(dirname "$dst/$rel")"
      cp "$f" "$dst/$rel"
    fi
  done < <(find "$src" -type f -not -path '*/__pycache__/*' -print0 | sort -z)
else
  echo "render: no such file or directory: $src" >&2; exit 2
fi
