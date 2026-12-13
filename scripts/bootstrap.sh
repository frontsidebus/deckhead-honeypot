#!/usr/bin/env bash
# One-time account setup: apply terraform/bootstrap, move its state into the
# bucket it creates, and write backend.hcl for the other stacks.
#
#   scripts/bootstrap.sh <command> [options]
#
# Run `scripts/bootstrap.sh help` for the commands. Every step looks at what
# already exists, so `up` can be re-run after a failure.
set -euo pipefail

ROOT=${DECKHEAD_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
BOOT="$ROOT/terraform/bootstrap"
STACKS=(core fleet zone)
PREFIX_RE='^repo:[A-Za-z0-9_.@-]+/[A-Za-z0-9_.@-]+$'
OIDC_HOST=token.actions.githubusercontent.com

YES=0 FORCE=0 BANNER=1 REPO="" REGION=""

# ------------------------------------------------------------------ output

if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  C_RESET=$'\e[0m' C_DIM=$'\e[2m' C_BOLD=$'\e[1m'
  C_CYAN=$'\e[38;5;51m' C_MAG=$'\e[38;5;201m' C_RED=$'\e[38;5;203m' C_YEL=$'\e[38;5;221m' C_GRN=$'\e[38;5;84m'
  GRADIENT=($'\e[38;5;51m' $'\e[38;5;45m' $'\e[38;5;75m' $'\e[38;5;135m' $'\e[38;5;201m')
else
  C_RESET="" C_DIM="" C_BOLD="" C_CYAN="" C_MAG="" C_RED="" C_YEL="" C_GRN=""
  GRADIENT=("" "" "" "" "")
fi

banner() {
  [[ $BANNER -eq 1 ]] || return 0
  local rows=(
    '█████▄  ██████  ▄█████  ██  ██  ██  ██  ██████  ▄████▄  █████▄ '
    '██  ██  ██      ██      ██ ██   ██  ██  ██      ██  ██  ██  ██ '
    '██  ██  ████    ██      ████    ██████  ████    ██████  ██  ██ '
    '██  ██  ██      ██      ██ ██   ██  ██  ██      ██  ██  ██  ██ '
    '█████▀  ██████  ▀█████  ██  ██  ██  ██  ██████  ██  ██  █████▀ '
  )
  local i
  echo
  for i in "${!rows[@]}"; do
    printf '  %s%s%s\n' "${GRADIENT[$i]}" "${rows[$i]}" "$C_RESET"
  done
  printf '  %s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_MAG" "$C_RESET"
  printf '  %shoneypot fleet for AI-agent attack signals%s  %s::%s  %sbootstrap%s\n\n' \
    "$C_DIM" "$C_RESET" "$C_MAG" "$C_RESET" "$C_CYAN" "$C_RESET"
}

step() { printf '%s▸%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$C_BOLD" "$*" "$C_RESET"; }
ok() { printf '  %s✔%s %s\n' "$C_GRN" "$C_RESET" "$*"; }
info() { printf '  %s·%s %s\n' "$C_DIM" "$C_RESET" "$*"; }
warn() { printf '  %s!%s %s\n' "$C_YEL" "$C_RESET" "$*" >&2; }
die() {
  printf '  %s✘%s %s\n' "$C_RED" "$C_RESET" "$*" >&2
  exit 1
}

usage() {
  cat <<EOF
usage: scripts/bootstrap.sh <command> [options]

commands:
  up         check, apply, migrate and backends, in that order
  check      verify tools, AWS identity and GitHub access; change nothing
  plan       write terraform.tfvars if missing and show the plan
  apply      plan, ask, then apply
  migrate    move the bootstrap stack's own state into the new bucket
  backends   write backend.hcl for the core, fleet and zone stacks
  github     set the repo variables and secret CI needs (turns on the
             deploy workflow; do this at first-deploy step 7, not before)
  status     show how far the bootstrap has got
  help       this text

options:
  -y, --yes          do not ask before applying or migrating
      --repo O/R     GitHub repository (default: the one this checkout tracks)
      --region R     AWS region for a new terraform.tfvars (default us-east-1)
      --profile P    AWS profile to use
      --force        overwrite existing backend.hcl files
      --no-banner    skip the banner
  -h, --help         this text

Uses your current AWS credentials, which need admin rights in the lab
account. Nothing is applied without showing the plan and the account first.
EOF
}

confirm() {
  local prompt=$1 answer
  [[ $YES -eq 1 ]] && return 0
  [[ -t 0 ]] || die "$prompt needs confirmation: re-run in a terminal or pass --yes"
  printf '  %s?%s %s Type %syes%s to continue: ' "$C_MAG" "$C_RESET" "$prompt" "$C_BOLD" "$C_RESET"
  read -r answer
  [[ $answer == yes ]] || die "stopped; nothing was changed by this step"
}

# --------------------------------------------------------------- terraform

tf() { terraform -chdir="$BOOT" "$@"; }

migrated() { [[ -f $BOOT/backend.tf ]]; }

# backend.tf says the state is in a bucket and backend.hcl says which one, so
# one without the other cannot be used. It happens in two ways that need
# opposite answers, and nothing in the checkout tells them apart: a second
# checkout of a repository that was bootstrapped (backend.hcl is git-ignored
# and has to be written again), and a clone that carries the backend.tf of
# somebody else's deployment into an account that has no bucket yet. Guessing
# wrong would plan a second copy of everything, so this stops and says both.
require_backend_hcl() {
  migrated || return 0
  [[ -f $BOOT/backend.hcl ]] && return 0
  warn "terraform/bootstrap/backend.tf exists but backend.hcl does not, so the state bucket is not known"
  warn "- account already bootstrapped (this is a second checkout): copy"
  warn "  terraform/bootstrap/backend.hcl.example to backend.hcl and fill it in"
  warn "- first bootstrap of this account: the backend.tf came with the clone and belongs to"
  warn "  another deployment. Delete terraform/bootstrap/backend.tf and run this again;"
  warn "  the migrate step writes it back"
  die "nothing was changed"
}

tf_init() {
  local log
  require_backend_hcl
  log=$(mktemp)
  if migrated; then
    tf init -input=false -backend-config=backend.hcl >"$log" 2>&1 || { cat "$log" >&2; rm -f "$log"; die "terraform init failed"; }
  else
    tf init -input=false >"$log" 2>&1 || { cat "$log" >&2; rm -f "$log"; die "terraform init failed"; }
  fi
  rm -f "$log"
}

outputs_json() { tf output -json 2>/dev/null || echo '{}'; }

out() { jq -er --arg k "$1" '.[$k].value' <<<"$OUTPUTS"; }

load_outputs() {
  OUTPUTS=$(outputs_json)
  jq -e '.state_bucket_name.value and .state_kms_key_arn.value' <<<"$OUTPUTS" >/dev/null 2>&1 ||
    die "the bootstrap stack has no outputs yet; run: scripts/bootstrap.sh apply"
}

state_count() { tf state list 2>/dev/null | grep -c . || true; }

# ------------------------------------------------------------------- steps

ACCOUNT="" CALLER=""

cmd_check() {
  step "Checking tools and access"
  local t v
  for t in terraform aws gh jq; do
    command -v "$t" >/dev/null || die "$t is not installed"
  done
  v=$(terraform version -json | jq -r .terraform_version)
  [[ $(printf '%s\n1.9.0\n' "$v" | sort -V | head -n1) == 1.9.0 ]] || die "terraform $v is too old; 1.9 or newer is needed"
  ok "terraform $v, aws, gh, jq"

  local ident
  ident=$(aws sts get-caller-identity --output json 2>/dev/null) ||
    die "no usable AWS credentials; sign in (for example: aws sso login) or pass --profile"
  ACCOUNT=$(jq -r .Account <<<"$ident")
  CALLER=$(jq -r .Arn <<<"$ident")
  ok "AWS account $ACCOUNT as $CALLER"

  gh auth status >/dev/null 2>&1 || die "gh is not signed in; run: gh auth login"
  if [[ -z $REPO ]]; then
    REPO=$(cd "$ROOT" && gh repo view --json nameWithOwner --jq .nameWithOwner 2>/dev/null) ||
      die "cannot tell which GitHub repository this is; pass --repo OWNER/REPO"
  fi
  ok "GitHub repository $REPO"
}

write_tfvars() {
  local file="$BOOT/terraform.tfvars" prefix create=true region=${REGION:-us-east-1}
  if [[ -f $file ]]; then
    info "terraform.tfvars exists; leaving it as it is"
    [[ -z $REGION ]] || warn "--region ignored: edit terraform.tfvars to change the region"
    return 0
  fi
  step "Writing terraform.tfvars"
  prefix=$(gh api "repos/$REPO/actions/oidc/customization/sub" --jq .sub_claim_prefix) ||
    die "could not read the OIDC subject prefix for $REPO"
  [[ $prefix =~ $PREFIX_RE ]] || die "unexpected OIDC subject prefix from GitHub: '$prefix'"
  [[ $prefix == *@* ]] || warn "the prefix has no numeric ids; the repo is not using GitHub's immutable subject format"

  # An account can hold one provider per URL. Reuse one that is already
  # there, unless it is the one this stack created on an earlier run.
  if aws iam list-open-id-connect-providers --query 'OpenIDConnectProviderList[].Arn' --output text | grep -q "$OIDC_HOST" &&
    ! tf state list 2>/dev/null | grep -q aws_iam_openid_connect_provider; then
    create=false
    info "the account already has a GitHub OIDC provider; it will be reused"
  fi

  umask 077
  cat >"$file" <<EOF
# Written by scripts/bootstrap.sh. Git-ignored.
github_sub_claim_prefix = "$prefix"
region                  = "$region"
create_oidc_provider    = $create
EOF
  ok "terraform.tfvars (region $region, create_oidc_provider = $create)"
}

PLAN_RC=0

cmd_plan() {
  # Before terraform.tfvars is written, so that a refusal leaves no file behind.
  require_backend_hcl
  cmd_check
  write_tfvars
  step "Planning the bootstrap stack"
  tf_init
  PLAN_RC=0
  tf plan -input=false -detailed-exitcode -out tfplan || PLAN_RC=$?
  case $PLAN_RC in
    0) ok "nothing to change" ;;
    2) ok "plan saved" ;;
    *) die "terraform plan failed" ;;
  esac
}

show_outputs() {
  load_outputs
  info "state bucket   $(out state_bucket_name)"
  info "state key      $(out state_kms_key_arn)"
  info "plan role      $(out plan_role_arn)"
  info "apply role     $(out apply_role_arn)"
}

cmd_apply() {
  cmd_plan
  if [[ $PLAN_RC -eq 2 ]]; then
    confirm "Apply this plan to AWS account $ACCOUNT?"
    step "Applying"
    tf apply -input=false tfplan
    ok "applied"
  fi
  rm -f "$BOOT/tfplan"
  show_outputs
}

write_backend_hcl() {
  local file=$1 key=$2
  umask 077
  cat >"$file" <<EOF
# Written by scripts/bootstrap.sh from the bootstrap stack's outputs. Git-ignored.
bucket       = "$(out state_bucket_name)"
key          = "$key"
region       = "$(jq -er '.backend_config.value.region' <<<"$OUTPUTS")"
encrypt      = true
use_lockfile = true
kms_key_id   = "$(out state_kms_key_arn)"
EOF
}

cmd_migrate() {
  step "Moving the bootstrap state into the bucket"
  require_backend_hcl
  if migrated; then
    ok "already done (backend.tf exists)"
    return 0
  fi
  tf_init
  load_outputs
  local before after
  before=$(state_count)
  [[ $before -gt 0 ]] || die "local state is empty; run: scripts/bootstrap.sh apply"
  confirm "Move $before resources of state to s3://$(out state_bucket_name)/bootstrap/terraform.tfstate?"

  write_backend_hcl "$BOOT/backend.hcl" bootstrap/terraform.tfstate
  cp "$BOOT/backend.tf.example" "$BOOT/backend.tf"
  if ! tf init -input=false -migrate-state -force-copy -backend-config=backend.hcl >/dev/null; then
    rm -f "$BOOT/backend.tf"
    tf init -input=false -reconfigure >/dev/null 2>&1 || true
    die "migration failed; the local state file is untouched"
  fi

  after=$(state_count)
  [[ $after -eq $before ]] ||
    die "the bucket holds $after resources but local state had $before; local state files were kept, check before deleting them"
  rm -f "$BOOT/terraform.tfstate" "$BOOT/terraform.tfstate.backup"
  ok "$after resources now in the bucket; local state files removed"
  info "commit terraform/bootstrap/backend.tf so the next checkout uses the bucket"
}

cmd_backends() {
  step "Writing backend.hcl for the other stacks"
  migrated && tf_init
  load_outputs
  local s file
  for s in "${STACKS[@]}"; do
    file="$ROOT/terraform/stacks/$s/backend.hcl"
    if [[ -f $file && $FORCE -eq 0 ]]; then
      info "$s: exists, kept (use --force to overwrite)"
      continue
    fi
    write_backend_hcl "$file" "$s/terraform.tfstate"
    ok "$s: terraform/stacks/$s/backend.hcl"
  done
}

cmd_github() {
  cmd_check
  step "Configuring GitHub Actions for $REPO"
  migrated && tf_init
  load_outputs
  warn "setting AWS_PLAN_ROLE_ARN turns on the deploy workflow, which fails until"
  warn "the other values in docs/runbooks/first-deploy.md step 7 are set (make ci-preflight lists them)"
  # The workflows default to us-east-1; the variable is set either way so
  # that it always says where this bootstrap was applied.
  local region
  region=$(jq -er '.backend_config.value.region' <<<"$OUTPUTS") || die "the bootstrap stack's outputs do not name its region"
  confirm "Set 4 variables and 1 secret on $REPO?"
  gh variable set AWS_PLAN_ROLE_ARN -R "$REPO" --body "$(out plan_role_arn)" >/dev/null
  gh variable set AWS_APPLY_ROLE_ARN -R "$REPO" --body "$(out apply_role_arn)" >/dev/null
  gh variable set TF_STATE_BUCKET -R "$REPO" --body "$(out state_bucket_name)" >/dev/null
  gh variable set DECKHEAD_AWS_REGION -R "$REPO" --body "$region" >/dev/null
  out state_kms_key_arn | gh secret set TF_STATE_KMS_KEY_ARN -R "$REPO" >/dev/null
  ok "AWS_PLAN_ROLE_ARN, AWS_APPLY_ROLE_ARN, TF_STATE_BUCKET, DECKHEAD_AWS_REGION ($region), TF_STATE_KMS_KEY_ARN"
  info "the site values are not set by this command; list what is missing with: make ci-preflight"
}

cmd_status() {
  step "Bootstrap status"
  local s
  if [[ -f $BOOT/terraform.tfvars ]]; then ok "terraform.tfvars written"; else info "terraform.tfvars not written yet"; fi
  if migrated && [[ ! -f $BOOT/backend.hcl ]]; then
    warn "backend.tf exists but backend.hcl does not: 'plan' explains the two ways out"
  elif migrated; then
    ok "state is in the bucket"
  elif [[ -s $BOOT/terraform.tfstate ]]; then
    warn "applied, but state is still a local file: run 'migrate'"
  else
    info "not applied yet"
  fi
  for s in "${STACKS[@]}"; do
    if [[ -f $ROOT/terraform/stacks/$s/backend.hcl ]]; then ok "$s backend.hcl"; else info "$s backend.hcl missing"; fi
  done

  command -v gh >/dev/null && gh auth status >/dev/null 2>&1 || return 0
  [[ -n $REPO ]] || REPO=$(cd "$ROOT" && gh repo view --json nameWithOwner --jq .nameWithOwner 2>/dev/null) || return 0
  if gh variable list -R "$REPO" --json name --jq '.[].name' 2>/dev/null | grep -qx AWS_PLAN_ROLE_ARN; then
    ok "GitHub: deploy workflow is switched on"
  else
    info "GitHub: deploy workflow is off (AWS_PLAN_ROLE_ARN not set)"
  fi
  local rules
  if rules=$(gh api "repos/$REPO/environments/production" --jq '[.protection_rules[].type] | join(",")' 2>/dev/null); then
    if [[ $rules == *required_reviewers* ]]; then
      ok "GitHub: 'production' environment requires a reviewer"
    else
      warn "GitHub: 'production' environment has no required reviewer; applies would run unapproved"
    fi
  else
    info "GitHub: 'production' environment does not exist yet"
  fi
}

cmd_up() {
  cmd_apply
  cmd_migrate
  cmd_backends
  echo
  step "Done"
  info "next: docs/runbooks/dns-migration.md, or first-deploy.md step 2"
}

# -------------------------------------------------------------------- main

command=""
while [[ $# -gt 0 ]]; do
  case $1 in
    -y | --yes) YES=1 ;;
    --force) FORCE=1 ;;
    --no-banner) BANNER=0 ;;
    --repo | --region | --profile)
      [[ $# -ge 2 ]] || { echo "$1 needs a value" >&2; exit 2; }
      case $1 in
        --repo) REPO=$2 ;;
        --region) REGION=$2 ;;
        --profile) export AWS_PROFILE=$2 ;;
      esac
      shift
      ;;
    -h | --help) command=help ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      [[ -z $command ]] || { echo "unexpected argument: $1" >&2; exit 2; }
      command=$1
      ;;
  esac
  shift
done

case ${command:-help} in
  help) banner; usage ;;
  up | check | plan | apply | migrate | backends | github | status)
    banner
    "cmd_$command"
    ;;
  *) echo "unknown command: $command" >&2; usage >&2; exit 2 ;;
esac
