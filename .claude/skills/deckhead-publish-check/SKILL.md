---
name: deckhead-publish-check
description: Runs Deckhead's sanitisation check, secret scan and export check and reports whether the tree is safe to make public. Use before committing, before opening a pull request, before refreshing a public copy of the repository, or whenever the user asks whether something sensitive is in the tree.
---

# Check that nothing private is about to be published

Deckhead is run against real attackers. A committed domain, address or
account id tells them which hosts are honeypots and where the operator's real
systems are, and git history cannot be taken back once public. The rule is in
`CONVENTIONS.md`, "Sanitisation", and `CONTRIBUTING.md`; the tools are
`scripts/check-sanitized.sh`, `scripts/secrets-scan.sh` and
`scripts/export-public.sh`. Read each script's header before using it.

## Rules for this skill

- **Never read `.sanitize-patterns`.** Do not `cat`, print, grep, copy or
  quote it, and do not echo `DECKHEAD_FORBIDDEN_REGEX`. The checks report a
  hit as `path:line` and a pattern number on purpose.
- **Do not repeat a finding's text.** When a check points at a line, do not
  paste the real value into the conversation summary, a commit message or a
  pull request. Say `path:line` and what kind of value it is.
- **A failed check is a stop.** Fix the file or report it. Do not add
  `sanitize: allow`, a `.gitleaks.toml` exemption or `--regex-only` to get a
  pass. An allow comment is for a false positive only, with the reason next
  to it, and the user agrees to each one.
- **"Skipped" and "not run" are not "passed".** Report them as not run.
- This skill never commits, pushes or publishes. It answers one question.

## 1. See what would be published

```
git status --short
git ls-files -ci --exclude-standard     # must print nothing: no tracked file is git-ignored
```

None of these may be staged or tracked: `terraform.tfvars`, `*.auto.tfvars`,
`backend.hcl`, `*.tfstate*`, `tfplan`, `.sanitize-patterns`, `.env*`, keys
or certificates, `terraform/stacks/zone/imports.tf`. If one is, stop and tell
the user; a value that was ever committed also needs to leave the history,
and that is their decision.

## 2. Sanitisation check

```
bash scripts/check-sanitized.sh --all; echo "exit $?"
```

Check the exit code; do not pipe the command into `head` or `tail`.

| Exit | Means | Do |
|---|---|---|
| 0 | Clean: every tracked and untracked, not-ignored file passed the generic checks and the site patterns. | Go on. |
| 1 | Findings, listed as `path:line` with the check or pattern number. | Fix each (below), run again. |
| 2 | No site patterns were found (a patterns file with only comments counts as none), `.sanitize-patterns` is tracked, or a bad invocation. | Stop. See below. |

On exit 2 for missing patterns: an operator's machine has
`.sanitize-patterns` (format: `scripts/sanitize-patterns.example`); the user
creates it, not you. A contributor with no deployment has no site values, and
for them `make sanitized` runs the generic checks alone and says so. That is
enough for a contributor's pull request and is **not** enough to publish an
operator's tree: say which of the two was run.

Fixing a finding means replacing the value with a placeholder:

| Kind | Use |
|---|---|
| Domain or host | `example.test`, `example.com` |
| IPv4 address | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| AWS account id | `123456789012` |
| Bucket name | `deckhead-<purpose>-123456789012` |
| GitHub owner | `your-org` |
| Email address | an address at `example.test` |
| Home directory path | a generic one, or a relative path |
| Token, key, certificate | remove it; tell the user it must be rotated if it was real |

## 3. Secret scan

```
make gitleaks
```

It scans the committed files of `HEAD`, not the work tree, with the pinned
gitleaks and the repository's `.gitleaks.toml`. `SKIPPED gitleaks` means it
did not run (no binary and the pinned image is not in docker): report that
and give the user the pull command from the header of
`scripts/secrets-scan.sh`; do not pull an image yourself without asking. To
scan uncommitted work, copy the publishable files to a scratch directory
outside the repository and run `scripts/secrets-scan.sh --dir <that directory>`.

Any finding of a real secret means the secret is compromised whether or not
it is published: the user rotates it.

## 4. Before a pull request

```
make check
```

This is everything CI checks: lint (which includes the sanitisation check),
workflow lint, all tests, tflint, trivy, gitleaks and the two end-to-end runs.
It needs docker for some parts and prints `SKIPPED ...` for a missing tool.
List what was skipped in your report.

Also read the diff yourself (`git diff main...HEAD`) for what no tool knows:
a person's name in a comment, a screenshot or log excerpt with real attacker
data, a hostname in a test fixture, real findings in documentation. Pull
request titles, descriptions and commit messages are published too and are
not scanned: check them by eye.

Say in the pull request description if the change replaces every sensor
(anything under `sensor/`, `apps/decoy/`, `lib/` or the sensors' cloud-init)
or needs a hand-applied bootstrap (`terraform/bootstrap/`).

## 5. Before refreshing a public copy

The working repository is never made public, and none of its branches is
ever pushed to a public remote: its history is not covered by any check
above, and every commit carries an author name and email address that would
identify the operator. Do not suggest flipping the repository's visibility,
adding the public repository as a remote here, or pushing a branch to it.
If the user asks for one of those, say why not and stop. The public copy is
an export of one commit with no history, into a separate checkout:

```
make export-check                              # would HEAD pass? writes nothing
make export-public DEST=<directory> REPLACE=1  # only when the user asks
```

`export-check` works on the commit, so commit first; uncommitted edits are
not in it. It needs site patterns and exits 2 without them. Exit 1 means a
check failed and nothing would be exported. It runs gitleaks when available;
to make its absence a failure use
`scripts/export-public.sh --require-gitleaks --check`.

`DEST` must be outside this repository, and either new, empty, or (with
`REPLACE=1`) a git checkout whose contents are replaced so that `git status`
there shows what the publication would change. The script never commits or
pushes, and neither do you: the user reviews that diff and publishes.
Remind them to commit there with a neutral author identity (for example the
publishing account's `users.noreply.github.com` address). You may show the
identity that checkout would use with `git -C <directory> config user.email`
only if they ask; do not copy it anywhere.

## 6. Report

State, in this order:

1. The verdict: safe to publish, or not, in one sentence.
2. Each check: run or not run, exit code, number of findings.
3. Whether the site patterns were used or only the generic checks.
4. Findings as `path:line` and kind, without the value.
5. What a person still has to look at: history, pull request text, images.
   Say every time that the checks do not cover git history or commit
   authors, and that publication is by `make export-public` only.
