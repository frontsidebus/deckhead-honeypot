"""mgmt/pocketid/bootstrap.py against a fake Pocket ID (a local HTTP server) and a fake `aws`
on PATH that records its arguments and stdin. Nothing leaves the machine."""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "pocketid/bootstrap.py"
API_KEY = "fixture-api-key-not-real"

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_AWS_STATE"]
args = sys.argv[1:]
with open(os.path.join(state, "argv.log"), "a") as f:
    f.write(json.dumps(args) + "\n")
store = os.path.join(state, "params.json")
params = json.load(open(store)) if os.path.exists(store) else {}
if "get-parameter" in args:
    name = args[args.index("--name") + 1]
    if name not in params:
        sys.stderr.write("An error occurred (ParameterNotFound) when calling the GetParameter operation\n")
        sys.exit(254)
    print(json.dumps(name))
elif "put-parameter" in args:
    assert args[args.index("--cli-input-json") + 1] == "file:///dev/stdin"
    sys.stdin.seek(0)                      # the real CLI needs a seekable stdin
    body = json.load(sys.stdin)
    params[body["Name"]] = body
    json.dump(params, open(store, "w"))
    print(json.dumps({"Version": 1}))
'''


class PocketID(BaseHTTPRequestHandler):
    groups, clients, calls, secrets = {}, {}, [], 0

    def log_message(self, *a):
        pass

    def reply(self, code, body=None):
        raw = json.dumps(body if body is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_any(self):
        cls = PocketID
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        path = self.path.split("?")[0]
        cls.calls.append((self.command, path))
        if self.headers.get("X-API-KEY") != API_KEY:
            return self.reply(401, {"error": "unauthorized"})
        parts = path.strip("/").split("/")
        if path == "/api/user-groups" and self.command == "GET":
            return self.reply(200, {"data": list(cls.groups.values())})
        if path == "/api/user-groups" and self.command == "POST":
            g = {"id": "gid-" + body["name"], "name": body["name"]}
            cls.groups[body["name"]] = g
            return self.reply(201, g)
        if path == "/api/oidc/clients" and self.command == "POST":
            cls.clients[body["id"]] = dict(body, allowedUserGroups=[])
            return self.reply(201, cls.clients[body["id"]])
        if parts[:3] == ["api", "oidc", "clients"] and len(parts) >= 4:
            c = cls.clients.get(parts[3])
            if c is None:
                return self.reply(404, {"error": "OIDC client not found"})
            if len(parts) == 4 and self.command == "GET":
                return self.reply(200, c)
            if parts[4:] == ["allowed-user-groups"] and self.command == "PUT":
                c["allowedUserGroups"] = [{"id": i} for i in body["userGroupIds"]]
                return self.reply(200, c)
            held = c.setdefault("_secrets", [])
            if parts[4:] == ["secrets"] and self.command == "POST":
                cls.secrets += 1
                held.append("sid-%d" % cls.secrets)
                return self.reply(201, {"id": held[-1], "prefix": "gene", "isActive": True,
                                        "secret": "generated-secret-%s-%d" % (parts[3], cls.secrets)})
            if parts[4:] == ["secrets"] and self.command == "GET":
                return self.reply(200, [{"id": i, "isActive": True} for i in held])
            if parts[4:5] == ["secrets"] and len(parts) == 6 and self.command == "DELETE" and parts[5] in held:
                held.remove(parts[5])
                return self.reply(204)
        return self.reply(404, {"error": "API endpoint not found"})

    do_GET = do_POST = do_PUT = do_DELETE = handle_any


@pytest.fixture
def world(tmp_path):
    PocketID.groups, PocketID.clients, PocketID.calls, PocketID.secrets = {}, {}, [], 0
    srv = HTTPServer(("127.0.0.1", 0), PocketID)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    bindir, state = tmp_path / "bin", tmp_path / "state"
    bindir.mkdir()
    state.mkdir()
    (bindir / "aws").write_text(FAKE_AWS)
    (bindir / "aws").chmod(0o755)
    env = {"PATH": "%s:%s" % (bindir, os.environ["PATH"]), "FAKE_AWS_STATE": str(state), "HOME": str(tmp_path),
           "POCKETID_API_KEY": API_KEY}
    yield {"url": "http://127.0.0.1:%d" % srv.server_port, "env": env, "state": state}
    srv.shutdown()


def run(world, *extra, env=None, stdin=None):
    return subprocess.run([sys.executable, str(SCRIPT), "--id-host", "id.example.test", "--id-url", world["url"],
                           "--console-host", "console.example.test", "--grafana-host", "grafana.example.test", *extra],
                          capture_output=True, text=True, env=env or world["env"], input=stdin, timeout=60)


def params(world):
    return json.loads((world["state"] / "params.json").read_text())


def test_creates_groups_clients_and_parameters(world):
    r = run(world)
    assert r.returncode == 0, r.stderr
    assert set(PocketID.groups) == {"deckhead-console", "deckhead-grafana"}
    for app in ("console", "grafana"):
        c = PocketID.clients["deckhead-" + app]
        assert c["callbackURLs"] == ["https://%s.example.test/oauth2/callback" % app]
        assert c["isPublic"] is False and c["pkceEnabled"] is True
        assert c["allowedUserGroups"] == [{"id": "gid-deckhead-" + app}]
    p = params(world)
    assert set(p) == {"/deckhead/oauth2/%s/%s" % (a, k) for a in ("console", "grafana") for k in ("client-id", "client-secret")}
    assert p["/deckhead/oauth2/console/client-id"]["Value"] == "deckhead-console"
    assert p["/deckhead/oauth2/grafana/client-secret"]["Value"].startswith("generated-secret-deckhead-grafana-")
    for v in p.values():
        assert v["Type"] == "SecureString" and v["Overwrite"] is True and "KeyId" not in v   # default aws/ssm key
    assert "verified" in r.stderr


def test_secrets_never_reach_argv_or_output(world):
    r = run(world)
    argv = (world["state"] / "argv.log").read_text()
    for needle in ("generated-secret", API_KEY):
        assert needle not in argv and needle not in r.stdout and needle not in r.stderr
    assert "--with-decryption" not in argv


def test_second_run_keeps_everything(world):
    run(world)
    before, calls = params(world), len(PocketID.calls)
    r = run(world)
    assert r.returncode == 0, r.stderr
    assert PocketID.secrets == 2                       # no new secret: the stored one is still good
    assert params(world) == before
    assert not [c for c in PocketID.calls[calls:] if c[0] == "POST"]
    assert "keep    /deckhead/oauth2/console/client-secret" in r.stderr


def test_rotate_and_recreated_client_get_new_secrets(world):
    run(world)
    first = params(world)["/deckhead/oauth2/console/client-secret"]["Value"]
    run(world, "--rotate")
    second = params(world)["/deckhead/oauth2/console/client-secret"]["Value"]
    assert second != first
    assert len(PocketID.clients["deckhead-console"]["_secrets"]) == 1    # the old secret is gone
    assert len(PocketID.clients["deckhead-grafana"]["_secrets"]) == 1
    del PocketID.clients["deckhead-console"]           # deleted in the UI: the stored secret is stale
    run(world)
    assert params(world)["/deckhead/oauth2/console/client-secret"]["Value"] not in (first, second)


def test_print_only_makes_no_call(world):
    env = dict(world["env"])
    del env["POCKETID_API_KEY"]
    r = run(world, "--print-only", env=env)
    assert r.returncode == 0 and PocketID.calls == [] and not (world["state"] / "argv.log").exists()
    assert "would ensure OIDC client deckhead-console" in r.stderr
    assert "https://grafana.example.test/oauth2/callback" in r.stderr


def test_api_key_from_stdin_and_never_from_argv(world):
    env = dict(world["env"])
    del env["POCKETID_API_KEY"]
    assert run(world, env=env, stdin=API_KEY + "\n").returncode == 0
    assert run(world, env=env, stdin="").returncode != 0
    assert "--api-key" not in SCRIPT.read_text()


def test_bad_arguments(world):
    assert run(world, "--console-group", 'x"]').returncode != 0
    r = subprocess.run([sys.executable, str(SCRIPT), "--id-host", "id.example.test", "--console-host", "a.example.test",
                        "--grafana-host", "a.example.test", "--print-only"], capture_output=True, text=True)
    assert r.returncode != 0 and "must differ" in r.stderr


def test_run_interrupted_after_client_creation_is_finished_by_the_next(world):
    """The first real run died between creating the console client and its secret."""
    run(world)
    PocketID.clients["deckhead-console"]["_secrets"].clear()
    store = world["state"] / "params.json"
    kept = {k: v for k, v in params(world).items() if k != "/deckhead/oauth2/console/client-secret"}
    store.write_text(json.dumps(kept))
    r = run(world)
    assert r.returncode == 0, r.stderr
    assert "/deckhead/oauth2/console/client-secret" in params(world)
    assert len(PocketID.clients["deckhead-console"]["_secrets"]) == 1
    assert len(PocketID.clients["deckhead-grafana"]["_secrets"]) == 1      # untouched
