#!/usr/bin/env bash
# Wait until no run of the deploy workflow is at work. Read-only: GET only.
#
#   GITHUB_TOKEN=... GITHUB_REPOSITORY=your-org/deckhead scripts/wait-for-deploy.sh
#
# The fleet audit must not look while a deploy is replacing sensors: for a
# minute a sensor then has two instances, or (with a reserved address) none.
# The audit used to stay out of the way by sharing the deploy workflow's
# concurrency group. That had a cost: GitHub keeps one pending run per group
# and cancels the older pending one, so the daily audit queuing behind a
# running deploy cancelled a second deploy that was waiting its turn, and
# that push was never applied. The audit has its own group now and asks
# instead.
#
# Only runs with status in_progress count. A run that waits for the
# production approval has status `waiting`: it changes nothing until someone
# approves it, and the audit should not wait hours for that. Pull-request
# runs only plan and are left out.
#
# Exit 0 when nothing is deploying (straight away or after waiting). Exit 2
# when GitHub could not be asked, or a deploy is still running after
# DEPLOY_WAIT_SECONDS (default 1200): the audit then has not looked, and that
# has to show as a failed run, not as a pass.
#
# The token goes to curl on stdin and is never printed. It needs
# `actions: read` and nothing else.
set -uo pipefail

api=${GITHUB_API_URL:-https://api.github.com}
repo=${GITHUB_REPOSITORY:-}
workflow=${DEPLOY_WORKFLOW:-deploy.yml}
limit=${DEPLOY_WAIT_SECONDS:-1200}
every=${DEPLOY_POLL_SECONDS:-30}

die() { echo "wait-for-deploy: $*" >&2; exit 2; }

for t in curl jq; do command -v "$t" >/dev/null || die "$t is not installed"; done
[[ -n ${GITHUB_TOKEN:-} ]] || die "GITHUB_TOKEN is not set"
# Both become part of a URL.
[[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "GITHUB_REPOSITORY is not OWNER/REPO"
[[ $workflow =~ ^[A-Za-z0-9_.-]+$ ]] || die "DEPLOY_WORKFLOW is not a workflow file name"
[[ $limit =~ ^[0-9]+$ && $every =~ ^[1-9][0-9]*$ ]] || die "DEPLOY_WAIT_SECONDS and DEPLOY_POLL_SECONDS must be whole numbers"

# How many deploy runs are at work right now.
running() {
  local reply
  reply=$(printf 'header = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN" |
    curl -sS -m 30 -K - -H "Accept: application/vnd.github+json" -w '\n%{http_code}' \
      "$api/repos/$repo/actions/workflows/$workflow/runs?status=in_progress&per_page=100") || return 1
  [[ ${reply##*$'\n'} == 200 ]] || { echo "wait-for-deploy: GitHub answered HTTP ${reply##*$'\n'}" >&2; return 1; }
  jq -e '[.workflow_runs[] | select(.event != "pull_request")] | length' <<<"${reply%$'\n'*}" 2>/dev/null
}

waited=0
while :; do
  n=$(running) || die "could not ask GitHub whether a deploy is running"
  if [[ $n == 0 ]]; then
    [[ $waited == 0 ]] || echo "wait-for-deploy: the deploy finished after ${waited}s"
    exit 0
  fi
  [[ $waited -lt $limit ]] || die "a deploy is still running after ${waited}s; the audit did not look"
  [[ $waited != 0 ]] || echo "wait-for-deploy: $n deploy run(s) in progress; waiting up to ${limit}s"
  sleep "$every"
  waited=$((waited + every))
done
