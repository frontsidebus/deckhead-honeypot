#!/usr/bin/env bash
# Fail if a site-specific value or a secret-looking string is about to be committed.
#
# The forbidden site values (the real DNS zone, account id, operator names, ...) must never
# be in this repo themselves, so they are read at run time from:
#   <repo>/.sanitize-patterns   untracked; one Python regex per line, case-insensitive,
#                               # comments (see scripts/sanitize-patterns.example). The check
#                               refuses to run if git tracks this file.
#   DECKHEAD_SANITIZE_PATTERNS  path of a patterns file to use instead of the one in the repo
#                               (scripts/export-public.sh checks an export that must not
#                               contain the file)
#   DECKHEAD_FORBIDDEN_REGEX    one regex (join several with |); in CI it comes from a secret
# Both are used when both exist. A hit is reported as path:line and the pattern's number;
# neither the pattern nor the matched text is ever printed.
#
# Built-in generic checks (always on):
#   aws-account-id   a 12-digit account id in an ARN, an SQS URL, an ECR or sign-in host, a
#                    deckhead-<purpose>-<account> bucket name or next to the words "account id",
#                    that is not an obvious placeholder (000000000000, 123456789012, ...)
#   aws-access-key   AKIA/ASIA + 16 characters, outside bait code and tests
#   private-key      a PEM private key block, or a PGP one
#   token            GitHub and Slack token shapes
#   public-ipv4      a globally routable IPv4 address (private, loopback, link-local and the
#                    documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 are
#                    fine), outside vendored rules and tests
#   home-path        /home/<name> or /Users/<name> for a name that is not a generic one
#   email            an address that is not at an example domain
# Bait code (apps/decoy/, lib/deckhead_bait/, sensor/suricata/rules/) is exempt from
# aws-access-key, public-ipv4, home-path and email: fake credentials and addresses are its
# job. Directories named tests/ are exempt from the same four.
# One line can be excused with a comment containing "sanitize: allow <check>".
#
# Usage: scripts/check-sanitized.sh [--all | --staged] [--regex-only]
#   (default)      staged, modified and untracked files (working-tree contents)
#   --staged       staged files only, as staged (index contents): for a pre-commit hook
#   --all          every tracked file plus untracked files that are not ignored
#   --regex-only   generic checks only; without it, having no site patterns is an error
#
# Exit codes: 0 clean, 1 finding(s), 2 no site patterns found (a patterns file with only
# comments counts as none), .sanitize-patterns is tracked, or a bad invocation. Check the exit code; do not pipe this into head or tail.
set -euo pipefail

die2() { echo "check-sanitized: $*" >&2; exit 2; }

mode=default regex_only=0
while (($#)); do
  case $1 in
    --all) mode=all ;;
    --staged) mode=staged ;;
    --regex-only) regex_only=1 ;;
    -h|--help) sed -n '2,/^set -euo pipefail/{/^set -euo pipefail/!p}' "$0"; exit 0 ;;
    *) die2 "unknown argument: $1 (usage: check-sanitized.sh [--all|--staged] [--regex-only])" ;;
  esac
  shift
done
command -v python3 >/dev/null || die2 "python3 not found"
root=$(git rev-parse --show-toplevel 2>/dev/null) || die2 "not inside a git work tree"
cd "$root"

patterns=${DECKHEAD_SANITIZE_PATTERNS:-$root/.sanitize-patterns}
if git ls-files --error-unmatch .sanitize-patterns >/dev/null 2>&1; then
  die2 ".sanitize-patterns is tracked by git: it holds the real values. git rm --cached it and add it to .gitignore"
fi
if ((regex_only)); then
  patterns=""
  unset DECKHEAD_FORBIDDEN_REGEX
elif [[ ! -s $patterns && -z ${DECKHEAD_FORBIDDEN_REGEX:-} ]]; then
  die2 "no site patterns: create $patterns (see scripts/sanitize-patterns.example) or set DECKHEAD_FORBIDDEN_REGEX; --regex-only runs the generic checks alone"
fi
[[ -s ${patterns:-/nonexistent} ]] || patterns=""

list=$(mktemp); trap 'rm -f "$list"' EXIT
case $mode in
  all)     git ls-files -z --cached --others --exclude-standard >"$list" ;;
  staged)  git diff --cached --name-only -z --diff-filter=ACMR >"$list" ;;
  default) { git diff --cached --name-only -z --diff-filter=ACMR
             git ls-files -z --modified --others --exclude-standard; } >"$list" ;;
esac

# Not exec: the trap above has to run to remove the list.
SANITIZE_MODE=$mode SANITIZE_REGEX_ONLY=$regex_only SANITIZE_PATTERNS=$patterns SANITIZE_LIST=$list python3 -c '
import ipaddress, os, re, subprocess, sys

mode = os.environ["SANITIZE_MODE"]
BAIT = ("apps/decoy/", "lib/deckhead_bait/", "sensor/suricata/rules/")
PLACEHOLDER_ACCOUNTS = {"000000000000", "123456789012", "111122223333", "444455556666", "999999999999", "111111111111"}
GENERIC_HOMES = {"user", "username", "ubuntu", "admin", "operator", "example", "runner", "app", "node", "cowrie",
                 "deckhead", "ec2-user", "debian", "root", "ssm-user", "you", "me", "name"}
EXAMPLE_DOMAIN = re.compile(r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost|local)$", re.I)
OK_EMAILS = {"git@github.com", "git@gitlab.com", "noreply@anthropic.com", "noreply@github.com"}

ACCOUNT = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12})(?!\d)|amazonaws\.com/(\d{12})/"
                     r"|\b(\d{12})\.(?:dkr\.ecr|signin\.aws)\.|\bdeckhead-[a-z-]+-(\d{12})(?!\d)"
                     r"|account[_ -]?id\W{0,6}(\d{12})(?!\d)", re.I)
ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
TOKEN = re.compile(r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}")
IPV4 = re.compile(r"(?<![0-9A-Za-z.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9.]*[0-9A-Za-z])")
HOME = re.compile(r"(?:/home|/Users)/([A-Za-z_][A-Za-z0-9_.-]*)")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
ALLOW = re.compile(r"sanitize:\s*allow\s+([a-z0-9-]+)")

site = []
pf = os.environ.get("SANITIZE_PATTERNS")
if pf:
    for n, raw in enumerate(open(pf, encoding="utf-8", errors="replace"), 1):
        line = raw.strip()
        if line and not line.startswith("#"):
            site.append(("site-pattern #%d" % n, line))
if os.environ.get("DECKHEAD_FORBIDDEN_REGEX"):
    site.append(("site-pattern (DECKHEAD_FORBIDDEN_REGEX)", os.environ["DECKHEAD_FORBIDDEN_REGEX"]))
compiled = []
for label, rx in site:
    try:
        compiled.append((label, re.compile(rx, re.I)))
    except re.error:
        print("check-sanitized: %s is not a valid regular expression" % label, file=sys.stderr)
        sys.exit(2)
# A patterns file that holds only comments would otherwise pass as a full check.
if not compiled and os.environ.get("SANITIZE_REGEX_ONLY") != "1":
    print("check-sanitized: the site patterns are empty: nothing but comments and blank lines", file=sys.stderr)
    sys.exit(2)


def exempt(path):
    return path.startswith(BAIT) or "/tests/" in "/" + path


def public_ip(text, before, after):
    # version strings: Chrome/130.0.0.0, v1.2.3.4, nginx-1.24.0.2, 1.24.0.2-ubuntu.
    # A single "=" is not in the list: host=<address> is how an address is usually written
    # down. "==" is a pinned requirement.
    if before[-1:] in ("v", "V") or (before[-1:] in ("/", "-") and before[-2:-1].isalpha()) or before[-2:] == "==":
        return False
    if after[:1] in ("-", "+", "~") and after[1:2].isalnum():
        return False
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    # Multicast groups (224.0.0.0/4) are global to Python and identify nobody.
    return ip.is_global and not ip.is_multicast and not text.endswith(".0.0.0")


def scan(path, data):
    out = []
    if b"\0" in data[:8192]:
        return out
    skip = exempt(path)
    for n, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        allowed = set(ALLOW.findall(line))

        def hit(check):
            if check not in allowed:
                out.append((n, check))
        for label, rx in compiled:
            if rx.search(line):
                out.append((n, label))
        for m in ACCOUNT.finditer(line):
            if next(g for g in m.groups() if g) not in PLACEHOLDER_ACCOUNTS:
                hit("aws-account-id")
        if PRIVATE_KEY.search(line):
            hit("private-key")
        if TOKEN.search(line):
            hit("token")
        if skip:
            continue
        for m in ACCESS_KEY.finditer(line):
            if "EXAMPLE" not in m.group(0):
                hit("aws-access-key")
        for m in IPV4.finditer(line):
            if public_ip(m.group(1), line[:m.start(1)], line[m.end(1):]):
                hit("public-ipv4")
        for m in HOME.finditer(line):
            if m.group(1).lower() not in GENERIC_HOMES and not m.group(1).startswith("<"):
                hit("home-path")
        for m in EMAIL.finditer(line):
            if m.group(0).lower() not in OK_EMAILS and not EXAMPLE_DOMAIN.search(m.group(1)) \
                    and not m.group(1).lower().endswith("users.noreply.github.com"):
                hit("email")
    return out


paths = [p for p in open(os.environ["SANITIZE_LIST"], "rb").read().decode("utf-8", "surrogateescape").split("\0") if p]
seen, findings, checked = set(), 0, 0
for path in paths:
    if path in seen or path == ".sanitize-patterns":
        continue
    seen.add(path)
    try:
        if mode == "staged":
            data = subprocess.run(["git", "show", ":" + path], capture_output=True, check=True).stdout
        else:
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if os.path.getsize(path) > 5 * 1024 * 1024:
                continue
            with open(path, "rb") as f:
                data = f.read()
    except (OSError, subprocess.CalledProcessError):
        continue
    checked += 1
    for n, check in scan(path, data):
        findings += 1
        print("%s:%d: %s" % (path, n, check))
what = "generic checks only; site patterns NOT checked" if not compiled else "%d site pattern(s) + generic checks" % len(compiled)
if findings:
    print("check-sanitized: %d finding(s) in %d file(s) checked (%s)" % (findings, checked, what), file=sys.stderr)
    sys.exit(1)
print("check-sanitized: OK (%d files, %s)" % (checked, what))
'
