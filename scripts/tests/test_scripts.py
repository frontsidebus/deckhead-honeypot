"""scripts/put-secret.sh and scripts/mgmt-sync.sh with a fake `aws` on PATH: no AWS call is made."""
import json
import os
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
SECRET = "fixture-value-not-a-real-secret"

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_AWS_STATE"]
args = sys.argv[1:]
with open(os.path.join(state, "argv.log"), "a") as f:
    f.write(json.dumps(args) + "\n")
if "put-parameter" in args:
    assert args[args.index("--cli-input-json") + 1] == "file:///dev/stdin"
    sys.stdin.seek(0)                      # fails on a pipe, like the real CLI
    open(os.path.join(state, "request.json"), "w").write(sys.stdin.read())
    print("7")
elif "describe-instances" in args:
    print(os.environ.get("FAKE_INSTANCES", "i-0123456789abcdef0"))
elif "send-command" in args:
    print("11111111-2222-3333-4444-555555555555")
elif "get-command-invocation" in args:
    q = args[args.index("--query") + 1]
    print({"Status": os.environ.get("FAKE_STATUS", "Success"), "ResponseCode": os.environ.get("FAKE_RC", "0"),
           "StandardOutputContent": "deckhead-sync: done", "StandardErrorContent": ""}[q])
'''


@pytest.fixture
def env(tmp_path):
    bindir, state = tmp_path / "bin", tmp_path / "state"
    bindir.mkdir()
    state.mkdir()
    (bindir / "aws").write_text(FAKE_AWS)
    (bindir / "aws").chmod(0o755)
    return {"PATH": "%s:%s" % (bindir, os.environ["PATH"]), "FAKE_AWS_STATE": str(state), "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path), "MGMT_SYNC_POLL_SECONDS": "0"}


def run(script, env, *args, stdin=None, **extra):
    return subprocess.run(["bash", str(SCRIPTS / script), *args], capture_output=True, text=True, input=stdin,
                          env=dict(env, **extra), timeout=60)


def calls(env):
    p = Path(env["FAKE_AWS_STATE"]) / "argv.log"
    return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


def test_put_secret_sends_the_value_on_stdin_only(env):
    r = run("put-secret.sh", env, "oauth2/console/client-secret", stdin=SECRET + "\n")
    assert r.returncode == 0, r.stderr
    assert SECRET not in r.stdout + r.stderr and SECRET not in json.dumps(calls(env))
    body = json.loads((Path(env["FAKE_AWS_STATE"]) / "request.json").read_text())
    assert body == {"Name": "/deckhead/oauth2/console/client-secret", "Value": SECRET, "Type": "SecureString",
                    "Overwrite": True}
    assert "wrote /deckhead/oauth2/console/client-secret (version 7)" in r.stdout
    assert not list(Path(env["TMPDIR"]).glob("put-secret.*")) and not list(Path("/dev/shm").glob("put-secret.*"))


def test_put_secret_refuses_bad_input(env):
    assert run("put-secret.sh", env, "/other/thing", stdin="x\n").returncode == 0     # becomes /deckhead/other/thing
    assert json.loads((Path(env["FAKE_AWS_STATE"]) / "request.json").read_text())["Name"] == "/deckhead/other/thing"
    for args, stdin in [(["bait seed"], "x\n"), (["../x"], "x\n"), (["bait-seed"], ""), (["bait-seed"], "a\nb\n"),
                        ([], "x\n"), (["bait-seed", "--region", "nope"], "x\n")]:
        n = len(calls(env))
        assert run("put-secret.sh", env, *args, stdin=stdin).returncode != 0, args
        assert len(calls(env)) == n
    r = run("put-secret.sh", env, "bait-seed", "--dry-run", stdin=SECRET)
    assert r.returncode == 0 and SECRET not in r.stdout and "would write /deckhead/bait-seed" in r.stdout


def test_mgmt_sync_finds_the_instance_by_tags_and_starts_the_unit(env):
    r = run("mgmt-sync.sh", env)
    assert r.returncode == 0, r.stderr
    describe, send = calls(env)[0], calls(env)[1]
    assert "Name=tag:Name,Values=deckhead-mgmt" in describe and "Name=tag:Project,Values=deckhead" in describe
    assert "Name=instance-state-name,Values=running" in describe
    assert send[send.index("--document-name") + 1] == "AWS-RunShellScript"
    assert send[send.index("--instance-ids") + 1] == "i-0123456789abcdef0"
    params = json.loads(send[send.index("--parameters") + 1])
    assert params["commands"][0].startswith("systemctl start deckhead-sync.service;")
    assert "journalctl -u deckhead-sync.service" in params["commands"][0]
    assert "deckhead-sync: done" in r.stdout and "status Success" in r.stdout


def test_mgmt_sync_failure_modes(env):
    assert run("mgmt-sync.sh", env, FAKE_STATUS="Failed", FAKE_RC="1").returncode == 1
    r = run("mgmt-sync.sh", env, FAKE_INSTANCES="i-0123456789abcdef0\ti-0fedcba9876543210")
    assert r.returncode == 1 and "found 2" in r.stderr
    r = run("mgmt-sync.sh", env, FAKE_INSTANCES="")
    assert r.returncode == 1 and "found 0" in r.stderr
    assert run("mgmt-sync.sh", env, "--instance-id", "i-zzz; rm -rf /").returncode == 2
    n = len(calls(env))
    r = run("mgmt-sync.sh", env, "--instance-id", "i-0123456789abcdef0", "--dry-run")
    assert r.returncode == 0 and "would run" in r.stdout and len(calls(env)) == n
