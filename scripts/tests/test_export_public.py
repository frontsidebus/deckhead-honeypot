"""scripts/export-public.sh and scripts/secrets-scan.sh in throwaway git repos, with a fake
gitleaks. Every string a check would flag is built at run time, so this file passes the
check itself. A wrapper around git records every call: none of them may write to the source
repository or reach a remote."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
ZONE = "fakezone-" + "alpha.invalid"
ARN = "arn:aws:iam::" + "4" * 5 + "1234567" + ":role/x"

GIT_WRAPPER = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$GIT_LOG"
exec "$REAL_GIT" "$@"
"""
# Exits with FAKE_GITLEAKS_RC and records what it was asked to scan.
FAKE_GITLEAKS = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$GITLEAKS_LOG"
exit "${FAKE_GITLEAKS_RC:-0}"
"""


@pytest.fixture
def env(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("git", GIT_WRAPPER), ("fake-gitleaks", FAKE_GITLEAKS)):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    return {"PATH": "%s:%s" % (bindir, os.environ["PATH"]), "REAL_GIT": shutil.which("git"), "HOME": str(tmp_path),
            "TMPDIR": str(scratch), "LC_ALL": "C", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test", "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.test", "GIT_LOG": str(tmp_path / "git.log"),
            "GITLEAKS_LOG": str(tmp_path / "gitleaks.log"), "GITLEAKS": str(bindir / "fake-gitleaks")}


def git(repo, env, *args):
    subprocess.run([env["REAL_GIT"], "-C", str(repo), *args], check=True, env=env, capture_output=True)


@pytest.fixture
def repo(tmp_path, env):
    r = tmp_path / "repo"
    (r / "scripts").mkdir(parents=True)
    for name in ("export-public.sh", "check-sanitized.sh", "secrets-scan.sh"):
        shutil.copy2(SCRIPTS / name, r / "scripts" / name)
    (r / ".gitignore").write_text(".sanitize-patterns\nterraform.tfvars\n*.pem\n")
    (r / ".gitleaks.toml").write_text("[extend]\nuseDefault = true\n")
    (r / "README.md").write_text("Zone: example.test, 203.0.113.9\n")
    (r / "docs").mkdir()
    (r / "docs/guide.md").write_text("committed text\n")
    git(tmp_path, env, "init", "-q", str(r))
    git(r, env, "add", "-A")
    git(r, env, "commit", "-qm", "init")
    (r / ".sanitize-patterns").write_text("# the zone\n" + ZONE.replace(".", r"\.") + "\n")
    return r


def export(repo, env, *args, **extra):
    return subprocess.run(["bash", str(repo / "scripts/export-public.sh"), *args], cwd=repo, capture_output=True,
                          text=True, env=dict(env, **extra), timeout=60)


def commit(repo, env, path, text):
    (repo / path).parent.mkdir(parents=True, exist_ok=True)
    (repo / path).write_text(text)
    git(repo, env, "add", "-f", path)
    git(repo, env, "commit", "-qm", "change")


def files(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_exports_the_committed_files_and_nothing_else(repo, env, tmp_path):
    (repo / "terraform.tfvars").write_text('zone = "%s"\n' % ZONE)          # ignored
    (repo / "notes.txt").write_text("untracked scratch about %s\n" % ZONE)   # untracked
    (repo / "docs/guide.md").write_text("an edit that was never committed\n")
    out = tmp_path / "out"
    r = export(repo, env, str(out))
    assert r.returncode == 0, r.stdout + r.stderr
    assert files(out) == [".gitignore", ".gitleaks.toml", "README.md", "docs/guide.md", "scripts/check-sanitized.sh",
                          "scripts/export-public.sh", "scripts/secrets-scan.sh"]
    assert (out / "docs/guide.md").read_text() == "committed text\n"
    assert not (out / ".git").exists() and not (out / ".sanitize-patterns").exists()
    assert os.access(out / "scripts/export-public.sh", os.X_OK)
    assert "exported 7 files" in r.stdout and "nothing was committed or pushed" in r.stdout
    assert os.listdir(env["TMPDIR"]) == [], "the scratch copy is removed"


def test_a_file_marked_export_ignore_stays_out_of_the_copy(repo, env, tmp_path):
    # The deployment's own bootstrap backend.tf is tracked but must not be published:
    # scripts/bootstrap.sh would take it to mean the reader's account is already set up.
    commit(repo, env, "terraform/bootstrap/backend.tf.example", 'terraform {\n  backend "s3" {}\n}\n')
    commit(repo, env, "terraform/bootstrap/backend.tf", 'terraform {\n  backend "s3" {}\n}\n')
    line = next(l for l in (SCRIPTS.parent / ".gitattributes").read_text().splitlines() if l.startswith("terraform/"))
    assert line == "terraform/bootstrap/backend.tf export-ignore"
    commit(repo, env, ".gitattributes", line + "\n")
    out = tmp_path / "out"
    r = export(repo, env, str(out))
    assert r.returncode == 0, r.stdout + r.stderr
    assert (out / "terraform/bootstrap/backend.tf.example").exists()
    assert not (out / "terraform/bootstrap/backend.tf").exists()
    assert scan(repo, env).returncode == 0


def test_it_only_reads_the_repository_and_reaches_no_remote(repo, env, tmp_path):
    before = subprocess.run([env["REAL_GIT"], "-C", str(repo), "status", "--porcelain=v2", "--branch"],
                            capture_output=True, text=True, env=env).stdout
    assert export(repo, env, str(tmp_path / "out")).returncode == 0
    calls = Path(env["GIT_LOG"]).read_text().splitlines()
    verbs = {(c.split()[2:] if c.startswith("-C ") else c.split())[0] for c in calls}
    assert verbs == {"rev-parse", "archive", "init", "add", "ls-files"}, calls
    # init and add work on the scratch index: neither is ever pointed at the repository.
    assert not [c for c in calls if c.startswith("-C") and c.split()[2] in ("init", "add")]
    after = subprocess.run([env["REAL_GIT"], "-C", str(repo), "status", "--porcelain=v2", "--branch"],
                           capture_output=True, text=True, env=env).stdout
    assert after == before


def test_without_site_patterns_it_refuses(repo, env, tmp_path):
    (repo / ".sanitize-patterns").unlink()
    out = tmp_path / "out"
    r = export(repo, env, str(out))
    assert r.returncode == 2 and "no site patterns" in r.stderr and not out.exists()
    assert export(repo, env, str(out), "--regex-only").returncode == 2 and not out.exists()
    (repo / ".sanitize-patterns").write_text("# nothing but a comment\n")
    r = export(repo, env, str(out))
    assert r.returncode == 1 and "nothing was exported" in r.stderr and not out.exists()
    assert export(repo, env, str(out), DECKHEAD_FORBIDDEN_REGEX="nomatch-zzz").returncode == 0


def test_a_site_value_in_the_commit_stops_the_export_without_printing_it(repo, env, tmp_path):
    commit(repo, env, "docs/guide.md", "see https://console.%s/\n" % ZONE)
    (repo / "docs/guide.md").write_text("fixed in the work tree only\n")
    out = tmp_path / "out"
    r = export(repo, env, str(out))
    assert r.returncode == 1 and "docs/guide.md:1: site-pattern #2" in r.stdout
    assert "nothing was exported" in r.stderr and not out.exists()
    assert ZONE not in r.stdout + r.stderr
    git(repo, env, "commit", "-qam", "fix")
    assert export(repo, env, str(out)).returncode == 0


def test_a_generic_finding_stops_the_export(repo, env, tmp_path):
    commit(repo, env, "main.tf", "role = %s\n" % ARN)
    r = export(repo, env, str(tmp_path / "out"))
    assert r.returncode == 1 and "main.tf:1: aws-account-id" in r.stdout and not (tmp_path / "out").exists()


def test_an_earlier_commit_can_be_exported_by_name(repo, env, tmp_path):
    commit(repo, env, "docs/guide.md", "host a.%s\n" % ZONE)
    assert export(repo, env, str(tmp_path / "out")).returncode == 1
    r = export(repo, env, "--ref", "HEAD~1", str(tmp_path / "out"))
    assert r.returncode == 0 and (tmp_path / "out/docs/guide.md").read_text() == "committed text\n"
    assert export(repo, env, "--ref", "no-such-ref", str(tmp_path / "other")).returncode == 2


@pytest.mark.parametrize("path", ["terraform.tfvars", "pki/sensor.pem", ".sanitize-patterns"])
def test_a_force_added_ignored_file_stops_the_export(repo, env, tmp_path, path):
    patterns = tmp_path / "patterns"
    shutil.copy2(repo / ".sanitize-patterns", patterns)
    commit(repo, env, path, "harmless-looking\n")
    r = export(repo, env, str(tmp_path / "out"), DECKHEAD_SANITIZE_PATTERNS=str(patterns))
    assert r.returncode == 1 and path in r.stderr and "never to be committed" in r.stderr
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("dest,ok", [("guide.md", True), ("../README.md", True), ("/etc/hostname", False),
                                     ("../../outside", False)])
def test_symlinks_may_not_leave_the_tree(repo, env, tmp_path, dest, ok):
    os.symlink(dest, repo / "docs/link")
    git(repo, env, "add", "docs/link")
    git(repo, env, "commit", "-qm", "link")
    r = export(repo, env, str(tmp_path / "out"))
    assert (r.returncode == 0) == ok, r.stdout + r.stderr
    assert ok or ("docs/link points outside the tree" in r.stderr and not (tmp_path / "out").exists())


def test_gitleaks_runs_on_the_copy_and_its_findings_stop_the_export(repo, env, tmp_path):
    out = tmp_path / "out"
    assert export(repo, env, str(out)).returncode == 0
    call = Path(env["GITLEAKS_LOG"]).read_text().splitlines()[-1].split()
    assert call[0] == "dir" and "--redact" in call
    assert call[-1].startswith(env["TMPDIR"]) and call[-1] != str(repo)
    assert call[call.index("--config") + 1] == call[-1] + "/.gitleaks.toml"
    shutil.rmtree(out)
    r = export(repo, env, str(out), FAKE_GITLEAKS_RC="1")
    assert r.returncode == 1 and "secrets scan did not pass" in r.stderr and not out.exists()


def test_without_gitleaks_it_says_so_and_can_be_told_to_fail(repo, env, tmp_path):
    # No binary by that name, and an image docker cannot have: gitleaks is unavailable.
    missing = {"GITLEAKS": str(tmp_path / "no-such-gitleaks"), "GITLEAKS_IMAGE": "example.invalid/none:0"}
    r = export(repo, env, str(tmp_path / "out"), **missing)
    assert r.returncode == 0 and "gitleaks was not run" in r.stderr
    r = export(repo, env, "--require-gitleaks", str(tmp_path / "strict"), **missing)
    assert r.returncode == 1 and "--require-gitleaks" in r.stderr and not (tmp_path / "strict").exists()


def test_check_writes_nothing(repo, env, tmp_path):
    r = export(repo, env, "--check")
    assert r.returncode == 0 and "would export 7 files" in r.stdout
    commit(repo, env, "docs/guide.md", "host a.%s\n" % ZONE)
    assert export(repo, env, "--check").returncode == 1
    assert os.listdir(env["TMPDIR"]) == []
    assert export(repo, env, "--check", str(tmp_path / "out")).returncode == 2


def test_the_target_must_be_new_or_empty(repo, env, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    assert export(repo, env, str(out)).returncode == 0                      # empty is fine
    r = export(repo, env, str(out))
    assert r.returncode == 2 and "not empty" in r.stderr
    (tmp_path / "file").write_text("x")
    for bad in (repo, repo / "sub/dir", tmp_path, tmp_path / "file"):
        r = export(repo, env, str(bad))
        assert r.returncode == 2, bad
    assert not (repo / "sub").exists()
    for args in ([], ["a", "b"], ["--nope", "a"], ["--ref"]):
        assert export(repo, env, *args).returncode == 2, args


def test_replace_refreshes_a_checkout_and_keeps_its_git_directory(repo, env, tmp_path):
    out = tmp_path / "public"
    (out / ".git").mkdir(parents=True)
    (out / ".git/HEAD").write_text("ref: refs/heads/main\n")
    (out / "removed-upstream.md").write_text("stale\n")
    (out / "docs").mkdir()
    (out / "docs/old.md").write_text("stale\n")
    assert export(repo, env, str(out)).returncode == 2
    r = export(repo, env, "--replace", str(out))
    assert r.returncode == 0, r.stderr
    assert (out / ".git/HEAD").read_text() == "ref: refs/heads/main\n"
    assert not (out / "removed-upstream.md").exists() and not (out / "docs/old.md").exists()
    assert (out / "docs/guide.md").read_text() == "committed text\n"


def test_replace_deletes_nothing_unless_the_target_is_a_checkout_and_the_checks_pass(repo, env, tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "keep.txt").write_text("mine\n")
    r = export(repo, env, "--replace", str(plain))
    assert r.returncode == 2 and "has no .git" in r.stderr and files(plain) == ["keep.txt"]
    (plain / ".git").mkdir()
    commit(repo, env, "docs/guide.md", "host a.%s\n" % ZONE)
    assert export(repo, env, "--replace", str(plain)).returncode == 1
    assert files(plain) == ["keep.txt"]


def scan(repo, env, *args, **extra):
    return subprocess.run(["bash", str(repo / "scripts/secrets-scan.sh"), *args], cwd=repo, capture_output=True,
                          text=True, env=dict(env, **extra), timeout=60)


def test_secrets_scan_looks_at_the_commit_not_the_work_tree(repo, env):
    (repo / "terraform.tfvars").write_text("untracked and ignored\n")
    r = scan(repo, env)
    assert r.returncode == 0 and "secrets-scan: OK" in r.stdout
    scanned = Path(env["GITLEAKS_LOG"]).read_text().splitlines()[-1].split()[-1]
    assert scanned.startswith(env["TMPDIR"]) and os.listdir(env["TMPDIR"]) == []
    assert scan(repo, env, FAKE_GITLEAKS_RC="1").returncode == 1
    assert scan(repo, env, "--ref", "no-such-ref").returncode == 2
    assert scan(repo, env, "--dir", str(repo / "missing")).returncode == 2
    assert scan(repo, env, "--nope").returncode == 2


def test_secrets_scan_reports_a_missing_gitleaks_with_its_own_exit_code(repo, env, tmp_path):
    r = scan(repo, env, "--dir", str(repo / "docs"), GITLEAKS=str(tmp_path / "none"), GITLEAKS_IMAGE="example.invalid/none:0")
    assert r.returncode == 3 and "not installed" in r.stderr
    r = scan(repo, env, "--dir", str(repo / "docs"))
    assert r.returncode == 0 and "--config" not in Path(env["GITLEAKS_LOG"]).read_text().splitlines()[-1]
