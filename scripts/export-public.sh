#!/usr/bin/env bash
# Write a copy of one commit that is safe to publish, or refuse.
#
#   scripts/export-public.sh [--ref REF] [--replace] [--require-gitleaks] TARGET
#   scripts/export-public.sh [--ref REF] [--require-gitleaks] --check
#
# The copy is made with `git archive`, so it holds the committed files of REF
# (default HEAD) and nothing else: no untracked or ignored file, no work-tree
# edit, no .git directory and so no history, author names or old commits.
#
# Before anything is written to TARGET the copy must pass, in a scratch
# directory:
#   1. no file that the tree's own .gitignore says must never be committed
#      (terraform.tfvars, state, keys, .env ...), and no symlink that points
#      outside the tree;
#   2. scripts/check-sanitized.sh --all with the site patterns. They are
#      required here: without .sanitize-patterns or DECKHEAD_FORBIDDEN_REGEX
#      this script stops, because the generic checks alone do not know the
#      real zone or the operator's names;
#   3. gitleaks, when it is available (scripts/secrets-scan.sh). With
#      --require-gitleaks its absence is a failure too.
# If any of them fails, TARGET is left exactly as it was.
#
# TARGET must not exist or must be empty. With --replace it may instead be a
# git checkout (it has a .git): everything in it except .git is replaced by
# the copy, so that `git status` there shows what the publication would
# change. --check runs the checks and writes nothing.
#
# This script never commits, pushes or talks to a network. Publishing the
# result is a separate, deliberate step by a person.
#
# Exit codes: 0 exported (or, with --check, would be), 1 a check failed,
# 2 bad invocation, no site patterns, or an unusable TARGET.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

die2() { echo "export-public: $*" >&2; exit 2; }
fail() { echo "export-public: $*" >&2; echo "export-public: nothing was exported" >&2; exit 1; }
usage() { die2 "usage: export-public.sh [--ref REF] [--replace] [--require-gitleaks] <TARGET | --check>"; }

ref=HEAD replace=0 require_gitleaks=0 check_only=0 target=""
while (($#)); do
  case $1 in
    --ref) [[ $# -ge 2 ]] || usage; ref=$2; shift ;;
    --replace) replace=1 ;;
    --require-gitleaks) require_gitleaks=1 ;;
    --check) check_only=1 ;;
    -h | --help) sed -n '2,/^set -euo pipefail/{/^set -euo pipefail/!p}' "$0"; exit 0 ;;
    -*) usage ;;
    *) [[ -z $target ]] || usage; target=$1 ;;
  esac
  shift
done
if ((check_only)); then
  [[ -z $target && $replace -eq 0 ]] || usage
else
  [[ -n $target ]] || usage
fi

root=$(git -C "$here/.." rev-parse --show-toplevel 2>/dev/null) || die2 "not inside a git work tree"
commit=$(git -C "$root" rev-parse --verify --quiet "$ref^{commit}") || die2 "$ref is not a commit"

patterns=${DECKHEAD_SANITIZE_PATTERNS:-$root/.sanitize-patterns}
if [[ ! -s $patterns && -z ${DECKHEAD_FORBIDDEN_REGEX:-} ]]; then
  die2 "no site patterns: create $root/.sanitize-patterns (see scripts/sanitize-patterns.example) or set DECKHEAD_FORBIDDEN_REGEX. An export is never checked with the generic rules alone"
fi

if ((!check_only)); then
  target=$(realpath -m -- "$target")
  real_root=$(realpath -- "$root")
  case $target/ in
    "$real_root"/*) die2 "TARGET is this repository or inside it" ;;
  esac
  case $real_root/ in
    "$target"/*) die2 "TARGET contains this repository" ;;
  esac
  if [[ -e $target ]]; then
    [[ -d $target ]] || die2 "TARGET exists and is not a directory"
    if [[ -n $(find "$target" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
      ((replace)) || die2 "TARGET is not empty (use --replace for a checkout of the public repository)"
      [[ -e $target/.git ]] || die2 "--replace needs a git checkout: TARGET has no .git, so nothing in it will be deleted"
    fi
  fi
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage=$work/export
mkdir "$stage"
git -C "$root" archive --format=tar "$commit" | tar -x -C "$stage"

# A scratch index over the copy, kept outside it, so that git can answer
# questions about the copy without a .git ever being written into it.
export GIT_DIR=$work/git GIT_WORK_TREE=$stage
git init -q
(cd "$stage" && git add -A -f .)

ignored=$(cd "$stage" && git ls-files -ci --exclude-standard)
if [[ -n $ignored ]]; then
  echo "$ignored" | sed 's/^/  /' >&2
  fail "the commit contains file(s) that .gitignore lists as never to be committed"
fi
while IFS= read -r -d '' link; do
  dest=$(readlink -- "$link")
  resolved=$(realpath -m -- "$(dirname "$link")/$dest")
  if [[ $dest == /* || $resolved/ != "$stage"/* ]]; then
    fail "symlink ${link#"$stage"/} points outside the tree"
  fi
done < <(find "$stage" -type l -print0)

(cd "$stage" && DECKHEAD_SANITIZE_PATTERNS=$patterns bash "$here/check-sanitized.sh" --all) && rc=0 || rc=$?
[[ $rc -eq 0 ]] || fail "check-sanitized did not pass (exit $rc)"
unset GIT_DIR GIT_WORK_TREE

"$here/secrets-scan.sh" --dir "$stage" && rc=0 || rc=$?
case $rc in
  0) ;;
  3)
    ((!require_gitleaks)) || fail "gitleaks is not available and --require-gitleaks was given"
    echo "export-public: NOTE gitleaks was not run (not installed); the export was checked by check-sanitized only" >&2
    ;;
  *) fail "the secrets scan did not pass" ;;
esac

files=$(find "$stage" -type f | wc -l)
if ((check_only)); then
  echo "export-public: OK, ${commit:0:12} would export $files files (nothing written)"
  exit 0
fi

mkdir -p "$target"
if ((replace)); then
  find "$target" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf -- {} +
fi
cp -a "$stage/." "$target/"
echo "export-public: exported $files files of ${commit:0:12} to $target"
echo "export-public: nothing was committed or pushed. Review it, then publish it yourself."
