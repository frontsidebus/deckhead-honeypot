#!/usr/bin/env bash
# Create or update the Deckhead indexes and their SQS file sources over Quickwit's REST API.
# Called by deploy.sh; safe to run by hand on the mgmt node.
#
#   apply.sh --configs DIR --state DIR [--url http://127.0.0.1:7280] [--wait SECONDS] [--no-sources]
#
#   DIR/indexes/<index_id>.yaml          one per index
#   DIR/sources/sqs-<log_type>.yaml      source for index deckhead-<log_type>
#
# Idempotent:
#   index absent            -> created
#   index present, config   -> PUT (replaces the whole config; old splits keep their old
#     differs from the         mapping, nothing is reindexed; Quickwit refuses an update it
#     last one applied         cannot apply and the index then stays as it was)
#   source absent           -> created (Quickwit checks the queue with the instance role)
#   source present, config  -> NOT updated: changing params can drop the source's
#     differs                  checkpoints, and objects would be indexed twice. Reported.
# "Last applied" is a sha256 per config under the state dir.
#
# Exit codes: 0 everything applied or unchanged, 3 at least one problem (each on stderr), 2 usage.
set -euo pipefail

URL=http://127.0.0.1:7280 CONFIGS="" STATE="" WAIT=180 SOURCES=1
while (($#)); do
  case $1 in
    --url) URL=${2:?}; shift ;;
    --configs) CONFIGS=${2:?}; shift ;;
    --state) STATE=${2:?}; shift ;;
    --wait) WAIT=${2:?}; shift ;;
    --no-sources) SOURCES=0 ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "apply: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ -d $CONFIGS/indexes && -n $STATE ]] || { echo "usage: apply.sh --configs DIR --state DIR [--url URL]" >&2; exit 2; }
mkdir -p "$STATE"
OUT=$(mktemp); trap 'rm -f "$OUT"' EXIT

problems=0
info() { printf '    %s\n' "$*"; }
problem() { problems=$((problems + 1)); printf '!!  %s\n' "$*" >&2; }

qw() {   # METHOD PATH [YAML_FILE] -> http code on stdout, body in $OUT
  local args=(-sS -o "$OUT" -w '%{http_code}' --max-time 60 -X "$1")
  [[ -n ${3:-} ]] && args+=(-H 'content-type: application/yaml' --data-binary "@$3")
  curl "${args[@]}" "$URL$2" 2>/dev/null || true
}
qw_error() { head -c 400 "$OUT" 2>/dev/null | tr '\n' ' '; }
sum_of() { sha256sum "$1" | cut -d' ' -f1; }
applied() { cat "$STATE/$1.sha256" 2>/dev/null || true; }
mark() { sum_of "$2" >"$STATE/$1.sha256"; }

for ((i = 0; i < WAIT; i += 2)); do
  [[ $(qw GET /health/readyz) == 200 ]] && break
  sleep 2
done
[[ $(qw GET /health/readyz) == 200 ]] || { problem "Quickwit is not ready on $URL after $WAIT s; nothing applied"; exit 3; }

for cfg in "$CONFIGS"/indexes/*.yaml; do
  id=$(basename "$cfg" .yaml)
  grep -qx "index_id: $id" "$cfg" || { problem "$cfg: index_id does not match the file name"; continue; }
  code=$(qw GET "/api/v1/indexes/$id")
  if [[ $code == 404 ]]; then
    code=$(qw POST /api/v1/indexes "$cfg")
    if [[ $code == 200 ]]; then info "created index $id"; mark "$id" "$cfg"
    else problem "index $id: create failed (HTTP $code): $(qw_error)"; continue; fi
  elif [[ $code != 200 ]]; then
    problem "index $id: lookup failed (HTTP $code): $(qw_error)"; continue
  elif [[ $(applied "$id") == "$(sum_of "$cfg")" ]]; then
    info "index $id unchanged"
  else
    code=$(qw PUT "/api/v1/indexes/$id" "$cfg")
    if [[ $code == 200 ]]; then info "updated index $id"; mark "$id" "$cfg"
    else problem "index $id: config changed but Quickwit refused the update (HTTP $code): $(qw_error)"; fi
  fi

  ((SOURCES)) || continue
  sid=sqs-${id#deckhead-}
  cfg=$CONFIGS/sources/$sid.yaml
  [[ -f $cfg ]] || { problem "index $id: no source config $cfg"; continue; }
  [[ $(qw GET "/api/v1/indexes/$id") == 200 ]] || { problem "index $id: cannot list its sources"; continue; }
  if grep -Eq "\"source_id\"[[:space:]]*:[[:space:]]*\"$sid\"" "$OUT"; then
    if [[ $(applied "$id.$sid") == "$(sum_of "$cfg")" ]]; then info "source $id/$sid unchanged"
    else
      problem "source $id/$sid exists and its config differs from $cfg; NOT updated (it can lose checkpoints). After review: curl -XPUT $URL/api/v1/indexes/$id/sources/$sid -H 'content-type: application/yaml' --data-binary @$cfg && sha256sum $cfg | cut -d' ' -f1 > $STATE/$id.$sid.sha256"
    fi
  else
    code=$(qw POST "/api/v1/indexes/$id/sources" "$cfg")
    if [[ $code == 200 ]]; then info "created source $id/$sid"; mark "$id.$sid" "$cfg"
    else problem "source $id/$sid: create failed (HTTP $code): $(qw_error)"; fi
  fi
done

((problems == 0)) || exit 3
