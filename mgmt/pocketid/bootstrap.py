#!/usr/bin/env python3
"""Deckhead Pocket ID bootstrap -- create the groups and OIDC clients for the console and
Grafana sites through the Pocket ID API, and put each client id and secret straight into SSM
Parameter Store, where mgmt/deploy.sh reads them.

Operator-run, from a workstation with AWS credentials that may write /deckhead/oauth2/*
(the mgmt node's instance role can read /deckhead/* but cannot write it, so this never
runs on the node). Parameters are SecureStrings under the account's default aws/ssm key,
which is the key the instance role can decrypt with.
Standard library only. Idempotent: whatever exists is left alone.

What it does:
  1. User groups --console-group and --grafana-group (created if absent).
  2. OIDC clients "deckhead-console" and "deckhead-grafana": confidential, PKCE on, callback
     https://<host>/oauth2/callback, launch URL https://<host>, allowed user groups = the
     one group. oauth2-proxy checks the group a second time (allowed_groups).
  3. For each client: the id goes to /deckhead/oauth2/<app>/client-id. If
     /deckhead/oauth2/<app>/client-secret does not exist yet (or with --rotate), a new client
     secret is generated in Pocket ID and written there as a SecureString, and the client's
     older secrets are deleted (Pocket ID keeps several per client; only the newest is stored).
  Then run deckhead-sync on the mgmt node (scripts/mgmt-sync.sh) so that it fetches them.

Secrets are never printed and never passed on a command line: the API key is read from the
environment or from stdin, and values reach `aws ssm put-parameter` as --cli-input-json on
an unnamed temporary file.

The API key: Pocket ID has no long-lived admin token by default. On the host that runs
Pocket ID, add STATIC_API_KEY=<random> to its environment file, restart it, run this script,
then remove the line and restart again. With Docker Compose, where <pocket-id.env> and
<compose.yaml> stand for that host's own files:

    K=$(openssl rand -hex 32)
    echo "STATIC_API_KEY=$K" | sudo tee -a <pocket-id.env> >/dev/null
    sudo docker compose -f <compose.yaml> up -d pocket-id
    #   ... run this script with that key (below) ...
    sudo sed -i '/^STATIC_API_KEY=/d' <pocket-id.env>        # ALWAYS remove it
    sudo docker compose -f <compose.yaml> up -d pocket-id; unset K

    read -rs POCKETID_API_KEY && export POCKETID_API_KEY     # paste the key; no echo
    python3 mgmt/pocketid/bootstrap.py --id-host id.example.test \\
        --console-host console.example.test --grafana-host grafana.example.test
    unset POCKETID_API_KEY

Without POCKETID_API_KEY in the environment the key is read from stdin (no echo on a tty).
--id-url overrides the API base, for running next to Pocket ID (http://<pocket-id-host>:1411)
instead of through the public edge. --print-only makes no API or AWS call at all and lists
what would be done.

API: Pocket ID v2 REST API with the X-API-KEY header. Client secrets use v2.16.0's
/api/oidc/clients/<id>/secrets (plural; checked against the v2.16.0 source); if a call fails
after an upgrade, compare with the instance's API reference before retrying.
"""
import argparse
import getpass
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

APPS = ("console", "grafana")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
GROUP_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
API_KEY = None
BASE = None


def log(msg):
    print("pocketid-bootstrap: " + msg, file=sys.stderr)


def die(msg):
    raise SystemExit("pocketid-bootstrap: " + msg)


def api(method, path, body=None, ok404=False):
    req = urllib.request.Request(BASE + path, method=method,
                                 headers={"X-API-KEY": API_KEY, "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if ok404 and e.code == 404:
                return None
            if e.code == 429 and attempt < 4:      # the edge rate-limits the id host
                time.sleep(5 * (attempt + 1))
                continue
            # Error bodies of these endpoints describe the request, never a secret.
            detail = e.read()[:300].decode(errors="replace")
            die("%s %s -> HTTP %s %s" % (method, path, e.code, detail))
        except (urllib.error.URLError, OSError) as e:
            die("%s %s failed: %s" % (method, path, e))
    return None


def retire_other_secrets(cid, keep_id):
    """A client can hold several secrets and a new one leaves the old ones valid. SSM holds
    only the newest, so delete the rest: nothing else knows them."""
    base = "/api/oidc/clients/%s/secrets" % urllib.parse.quote(cid, safe="")
    if not keep_id:
        log("WARNING: could not identify the new secret of %s; remove older ones in Pocket ID" % cid)
        return
    res = api("GET", base) or []
    old = [s["id"] for s in (res.get("data", []) if isinstance(res, dict) else res) if s.get("id") != keep_id]
    for sid in old:
        api("DELETE", "%s/%s" % (base, urllib.parse.quote(sid, safe="")))
    if old:
        log("retired %d older secret(s) of %s" % (len(old), cid))


def listing(path, search):
    q = urllib.parse.urlencode({"search": search, "pagination[limit]": 100})
    res = api("GET", path + "?" + q) or {}
    return res.get("data", res if isinstance(res, list) else [])


def ensure_group(name):
    for g in listing("/api/user-groups", name):
        if g.get("name") == name:
            log("keep    group %s" % name)
            return g["id"]
    g = api("POST", "/api/user-groups", {"name": name, "friendlyName": name})
    log("created group %s" % name)
    return g["id"]


def ensure_client(cid, name, host, group, group_id):
    path = "/api/oidc/clients/" + urllib.parse.quote(cid, safe="")
    created = False
    if api("GET", path, ok404=True):
        log("keep    OIDC client %s" % cid)
    else:
        created = True
        api("POST", "/api/oidc/clients", {
            "id": cid, "name": name,
            "callbackURLs": ["https://%s/oauth2/callback" % host],
            "logoutCallbackURLs": [], "launchURL": "https://%s" % host,
            "isPublic": False, "pkceEnabled": True, "isGroupRestricted": True})
        log("created OIDC client %s (confidential, PKCE, callback https://%s/oauth2/callback)" % (cid, host))
    api("PUT", path + "/allowed-user-groups", {"userGroupIds": [group_id]})
    # Read it back: a client that is not restricted would let every Pocket ID user reach
    # oauth2-proxy, which would then be the only gate.
    got = api("GET", path) or {}
    allowed = [g.get("id") for g in got.get("allowedUserGroups") or []]
    if allowed == [group_id]:
        log("set     %s allowed groups -> %s (verified)" % (cid, group))
    else:
        log("WARN    %s: could not confirm the group restriction from the API response; "
            "check OIDC Clients > %s > Allowed User Groups in the Pocket ID UI" % (cid, name))
    return created


def aws(args, region, stdin=None):
    cmd = ["aws", "--region", region, "--output", "json"] + args
    return subprocess.run(cmd, stdin=stdin, capture_output=True, text=True)


def ssm_exists(name, region):
    # No --with-decryption and only the name is queried: the value never leaves AWS.
    r = aws(["ssm", "get-parameter", "--name", name, "--query", "Parameter.Name"], region)
    if r.returncode == 0:
        return True
    if "ParameterNotFound" in r.stderr:
        return False
    die("aws ssm get-parameter %s failed: %s" % (name, r.stderr.strip()[:300]))
    return False


def ssm_put(name, value, region, description):
    body = {"Name": name, "Value": value, "Type": "SecureString", "Overwrite": True,
            "Description": description}
    # An unnamed temporary file as stdin: the value is in no argument list and in no
    # directory entry. (A pipe does not work: the CLI needs a seekable file.)
    with tempfile.TemporaryFile(mode="w+") as f:
        json.dump(body, f)
        f.flush()
        f.seek(0)
        r = aws(["ssm", "put-parameter", "--cli-input-json", "file:///dev/stdin"], region, stdin=f)
    if r.returncode != 0:
        # The CLI reports parameter names and error codes, not the request body.
        die("aws ssm put-parameter %s failed: %s" % (name, r.stderr.strip()[:300]))
    log("stored  %s (SecureString)" % name)


def read_api_key():
    key = os.environ.get("POCKETID_API_KEY", "")
    if not key:
        if sys.stdin.isatty():
            key = getpass.getpass("Pocket ID API key (temporary STATIC_API_KEY): ")
        else:
            key = sys.stdin.readline()
    key = key.strip()
    if not key:
        die("no API key (set POCKETID_API_KEY or provide it on stdin)")
    return key


def main(argv=None):
    global API_KEY, BASE
    p = argparse.ArgumentParser(description="Create the Deckhead groups and OIDC clients in Pocket ID "
                                            "and store client ids and secrets in SSM.")
    p.add_argument("--id-host", required=True, help="Pocket ID host name (the OIDC issuer)")
    p.add_argument("--id-url", help="API base URL if not https://<id-host> (e.g. http://<pocket-id-host>:1411)")
    p.add_argument("--console-host", required=True)
    p.add_argument("--grafana-host", required=True)
    p.add_argument("--console-group", default="deckhead-console")
    p.add_argument("--grafana-group", default="deckhead-grafana")
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.add_argument("--rotate", action="store_true",
                   help="generate new client secrets even if the SSM parameters exist")
    p.add_argument("--print-only", action="store_true", help="make no API or AWS call; list what would be done")
    a = p.parse_args(argv)

    for h in (a.id_host, a.console_host, a.grafana_host):
        if not HOST_RE.match(h):
            die("not a host name: %r" % h)
    for g in (a.console_group, a.grafana_group):
        if not GROUP_RE.match(g):
            die("unexpected group name: %r" % g)
    if a.console_host == a.grafana_host:
        die("--console-host and --grafana-host must differ (one client per site)")
    BASE = (a.id_url or "https://" + a.id_host).rstrip("/")
    if not re.match(r"^https?://[A-Za-z0-9.\-\[\]:]+$", BASE):
        die("--id-url must be http(s)://host[:port]")
    if BASE.startswith("http://") and not a.print_only:
        log("WARN    the API key travels unencrypted to %s; use this only on a private network" % BASE)

    plan = {"console": (a.console_host, a.console_group), "grafana": (a.grafana_host, a.grafana_group)}

    if a.print_only:
        log("print only: no API or AWS call is made")
        for app in APPS:
            host, group = plan[app]
            log("would ensure group %s" % group)
            log("would ensure OIDC client deckhead-%s: confidential, PKCE, callback "
                "https://%s/oauth2/callback, launch URL https://%s, allowed groups [%s]"
                % (app, host, host, group))
            log("would store  /deckhead/oauth2/%s/client-id (SecureString, %s)" % (app, a.region))
            log("would store  /deckhead/oauth2/%s/client-secret (SecureString) if absent%s"
                % (app, " or always (--rotate)" if a.rotate else ""))
        return 0

    API_KEY = read_api_key()
    for app in APPS:
        host, group = plan[app]
        cid = "deckhead-" + app
        gid = ensure_group(group)
        created = ensure_client(cid, "Deckhead " + app, host, group, gid)
        ssm_put("/deckhead/oauth2/%s/client-id" % app, cid, a.region,
                "Pocket ID OIDC client id for the Deckhead %s site" % app)
        secret_name = "/deckhead/oauth2/%s/client-secret" % app
        # A client that was just created has no secret yet: whatever SSM holds is stale.
        if not a.rotate and not created and ssm_exists(secret_name, a.region):
            log("keep    %s (exists; --rotate replaces it)" % secret_name)
            continue
        made = api("POST", "/api/oidc/clients/%s/secrets" % urllib.parse.quote(cid, safe=""))
        secret = made["secret"]
        ssm_put(secret_name, secret, a.region,
                "Pocket ID OIDC client secret for the Deckhead %s site" % app)
        del secret
        retire_other_secrets(cid, made.get("id"))
    log("done. Next: scripts/mgmt-sync.sh (the mgmt node fetches the parameters and starts oauth2-proxy), "
        "then add users to the groups in Pocket ID. Remove the temporary STATIC_API_KEY now.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
