"""scripts/check-sanitized.sh in throwaway git repos. Every string a check would flag is built
at run time, so this file passes the check itself."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "check-sanitized.sh"
ZONE = "fakezone-" + "alpha.invalid"
KEY = "AKIA" + "Q" * 16
PEM = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
PUBLIC_IP = ".".join(["8", "8", "4", "4"])
HOME = "/home/" + "fakeoperator" + "/src"
MAIL = "someone" + "@" + "fakecorp.io"
ACCOUNT = "4" * 5 + "1234567"
ARN = "arn:aws:iam::" + ACCOUNT + ":role/x"
PGP = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"


@pytest.fixture
def env(tmp_path):
    return {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "LC_ALL": "C", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test"}


@pytest.fixture
def repo(tmp_path, env):
    r = tmp_path / "repo"
    (r / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, r / "scripts/check-sanitized.sh")
    (r / ".gitignore").write_text(".sanitize-patterns\n")
    (r / "README.md").write_text("Zone: example.test, admin@example.test, 203.0.113.9, 10.0.0.5, /home/ubuntu\n"
                                 "arn:aws:iam::000000000000:role/x  Chrome/130.0.0.0  image@sha256:abc\n")
    subprocess.run(["git", "init", "-q", str(r)], check=True, env=env)
    subprocess.run(["git", "-C", str(r), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(r), "commit", "-qm", "init"], check=True, env=env)
    (r / ".sanitize-patterns").write_text("# the zone\n" + ZONE.replace(".", r"\.") + "\n")
    return r


def run(repo, env, *args, **extra):
    return subprocess.run(["bash", str(repo / "scripts/check-sanitized.sh"), *args], cwd=repo, capture_output=True,
                          text=True, env=dict(env, **extra), timeout=60)


def test_clean_repo_passes(repo, env):
    for args in ([], ["--all"], ["--staged"], ["--all", "--regex-only"]):
        r = run(repo, env, *args)
        assert r.returncode == 0, (args, r.stdout, r.stderr)
    assert "1 site pattern(s)" in run(repo, env, "--all").stdout
    assert "site patterns NOT checked" in run(repo, env, "--all", "--regex-only").stdout


def test_it_leaves_no_temporary_file_behind(repo, env, tmp_path):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (repo / "notes.md").write_text("host a.%s\n" % ZONE)
    assert run(repo, env, "--all", TMPDIR=str(scratch)).returncode == 1
    assert run(repo, env, "--all", "--regex-only", TMPDIR=str(scratch)).returncode == 0
    assert list(scratch.iterdir()) == []


def test_no_pattern_source_is_an_error_unless_regex_only(repo, env):
    (repo / ".sanitize-patterns").unlink()
    r = run(repo, env, "--all")
    assert r.returncode == 2 and "no site patterns" in r.stderr
    assert run(repo, env, "--all", "--regex-only").returncode == 0
    assert run(repo, env, "--all", DECKHEAD_FORBIDDEN_REGEX="nomatch-zzz").returncode == 0


def test_site_pattern_hit_never_prints_the_value(repo, env):
    (repo / "notes.md").write_text("ok\nsee https://console.%s/x\n" % ZONE.upper())
    r = run(repo, env)                                    # untracked file, default mode
    assert r.returncode == 1 and "notes.md:2: site-pattern #2" in r.stdout
    assert ZONE not in (r.stdout + r.stderr).lower()
    assert run(repo, env, "--staged").returncode == 0     # not staged yet
    assert run(repo, env, "--all").returncode == 1


def test_a_patterns_file_with_only_comments_is_not_a_full_check(repo, env):
    (repo / ".sanitize-patterns").write_text("# nothing yet\n\n")
    r = run(repo, env, "--all")
    assert r.returncode == 2 and "site patterns are empty" in r.stderr
    assert run(repo, env, "--all", "--regex-only").returncode == 0


def test_the_patterns_file_can_live_outside_the_repo(repo, env, tmp_path):
    elsewhere = tmp_path / "patterns"
    (repo / ".sanitize-patterns").rename(elsewhere)
    (repo / "notes.md").write_text("host a.%s\n" % ZONE)
    assert run(repo, env, "--all").returncode == 2
    r = run(repo, env, "--all", DECKHEAD_SANITIZE_PATTERNS=str(elsewhere))
    assert r.returncode == 1 and "notes.md:1: site-pattern #2" in r.stdout
    assert run(repo, env, "--all", DECKHEAD_SANITIZE_PATTERNS=str(tmp_path / "missing")).returncode == 2


def test_env_regex_is_used_too(repo, env):
    (repo / "x.txt").write_text("the operator is zz-fakename-zz\n")
    assert run(repo, env).returncode == 0
    r = run(repo, env, DECKHEAD_FORBIDDEN_REGEX="zz-fakename-zz|other")
    assert r.returncode == 1 and "x.txt:1: site-pattern (DECKHEAD_FORBIDDEN_REGEX)" in r.stdout
    assert "zz-fakename-zz" not in r.stdout + r.stderr
    assert run(repo, env, DECKHEAD_FORBIDDEN_REGEX="(unclosed").returncode == 2


def test_staged_mode_reads_the_index_not_the_work_tree(repo, env):
    f = repo / "conf.txt"
    f.write_text("host: a.%s\n" % ZONE)
    subprocess.run(["git", "-C", str(repo), "add", "conf.txt"], check=True, env=env)
    f.write_text("host: a.example.test\n")               # fixed in the work tree only
    r = run(repo, env, "--staged")
    assert r.returncode == 1 and "conf.txt:1: site-pattern" in r.stdout


def test_tracked_patterns_file_is_refused(repo, env):
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".sanitize-patterns"], check=True, env=env)
    r = run(repo, env, "--all")
    assert r.returncode == 2 and "tracked by git" in r.stderr


@pytest.mark.parametrize("check,text", [("aws-account-id", ARN), ("aws-access-key", "key = " + KEY),
                                        ("private-key", PEM), ("public-ipv4", "dns " + PUBLIC_IP + " ok"),
                                        ("home-path", "cd " + HOME), ("email", "mail " + MAIL),
                                        ("aws-account-id", "https://sqs.us-east-1.amazonaws.com/" + "5" * 4 + "12345678/q"),
                                        ("token", "t=" + "ghp_" + "a" * 36),
                                        ("aws-account-id", "arn:aws:sts::" + ACCOUNT),
                                        ("aws-account-id", "bucket = deckhead-raw-" + ACCOUNT),
                                        ("aws-account-id", 'account_id = "' + ACCOUNT + '"'),
                                        ("aws-account-id", "https://" + ACCOUNT + ".signin.aws.amazon.com/console"),
                                        ("private-key", PGP), ("public-ipv4", "SENSOR_IP=" + PUBLIC_IP),
                                        ("public-ipv4", "allow " + PUBLIC_IP + "/32;"),
                                        ("public-ipv4", "curl http://" + PUBLIC_IP + ":8080/x")])
def test_generic_checks(repo, env, check, text):
    (repo / "terraform").mkdir(exist_ok=True)
    (repo / "terraform/main.tf").write_text("# header\n" + text + "\n")
    r = run(repo, env, "--all", "--regex-only")
    assert r.returncode == 1 and "terraform/main.tf:2: %s" % check in r.stdout, r.stdout
    assert text not in r.stdout
    (repo / "terraform/main.tf").write_text("# header\n" + text + "  # sanitize: allow " + check + "\n")
    assert run(repo, env, "--all", "--regex-only").returncode == 0


def test_bait_and_test_paths_are_exempt_from_the_shape_checks_only(repo, env):
    body = "\n".join([KEY, PUBLIC_IP, HOME, MAIL]) + "\n"
    for d in ("apps/decoy/personas", "lib/deckhead_bait", "sensor/suricata/rules", "apps/console/tests"):
        (repo / d).mkdir(parents=True)
        (repo / d / "data.txt").write_text(body)
    assert run(repo, env, "--all").returncode == 0
    (repo / "apps/decoy/personas/data.txt").write_text(body + "x." + ZONE + "\n" + PEM + "\n" + ARN + "\n")
    r = run(repo, env, "--all")
    assert r.returncode == 1
    assert sorted(l.split(": ")[1] for l in r.stdout.splitlines()) == ["aws-account-id", "private-key", "site-pattern #2"]
    (repo / "sensor/vector").mkdir(parents=True)
    (repo / "sensor/vector/x.toml").write_text(KEY + "\n")
    assert "sensor/vector/x.toml:1: aws-access-key" in run(repo, env, "--all").stdout


def test_documentation_values_are_not_flagged(repo, env):
    (repo / "ok.md").write_text("\n".join([
        "198.51.100.7 192.0.2.1 203.0.113.44 10.1.2.3 172.16.0.1 192.168.1.1 127.0.0.1 169.254.169.254 0.0.0.0",
        "version 1.24.0.2-ubuntu, Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36, v2.16.0.1",
        "ops@example.com a@b.example.test git@github.com:org/repo.git actions/checkout@v4 img:1.2.3@sha256:ab",
        "/home/ubuntu/.ssh /home/user/x /Users/username arn:aws:s3:::bucket/key arn:aws:iam::123456789012:root",
        "AKIAIOSFODNN7EXAMPLE deckhead-raw-123456789012 account_id = 123456789012 order 555512345678",
        "100.64.0.1 198.18.0.1 224.0.0.1 255.255.255.255 203.0.113.0/24 host=192.0.2.7 fastapi==0.115.0.1 nginx-1.24.0.2",
        "-----BEGIN CERTIFICATE----- -----BEGIN PUBLIC KEY-----"]) + "\n")
    r = run(repo, env, "--all")
    assert r.returncode == 0, r.stdout


def test_binary_files_and_bad_arguments(repo, env):
    (repo / "blob.bin").write_bytes(b"\0\1\2" + KEY.encode())
    assert run(repo, env, "--all").returncode == 0
    assert run(repo, env, "--nope").returncode == 2


def test_this_repo_passes_the_generic_checks(env):
    top = SCRIPT.parents[1]
    if not (top / ".git").exists():
        pytest.skip("not a git checkout")
    r = subprocess.run(["bash", str(SCRIPT), "--all", "--regex-only"], cwd=top, capture_output=True, text=True,
                       env=dict(env, HOME=os.environ.get("HOME", "/")), timeout=120)
    mine = [l for l in r.stdout.splitlines() if l.startswith(("mgmt/", "scripts/"))]
    assert mine == []
