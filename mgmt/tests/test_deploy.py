"""mgmt/deploy.sh, exercised with --destdir only.

--destdir installs every rendered file under a temp prefix and skips every host action (apt,
systemctl, docker, certbot, nginx, the Quickwit API), and DECKHEAD_SECRETS_DIR replaces SSM
with fixture files, so these tests are offline and never touch the host. Run:
    python3 -m pytest mgmt/tests scripts/tests -q -p no:cacheprovider
Needs pytest and pyyaml. mgmt/tests/quickwit_validate.py is the live counterpart for the
index configs (docker; not collected here).
"""
import gzip
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
MGMT = REPO / "mgmt"
FIXTURES = Path(__file__).parent / "fixtures"
ENV = FIXTURES / "mgmt.env"

# ARCHITECTURE.md 7: loopback ports
PORTS = {"quickwit": 7280, "console": 3300, "grafana": 3000, "prometheus": 9090, "node-exporter": 9100,
         "oauth2-console": 4180, "oauth2-grafana": 4181}
# Fields the console aggregates on; they must be explicit fast fields (not left to _dynamic).
COMMON_FAST = ["timestamp", "sensor", "log_type", "src_ip"]
REQUIRED_FAST = {
    "deckhead-decoy": COMMON_FAST + [
        "event.kind", "persona", "session.id", "session.gap_ms", "user_agent.original", "url.path",
        "http.request.method", "http.response.status_code", "bait.kind", "bait.used", "bait.served", "tags",
        "dst_port", "mcp.client_name", "mcp.tool", "llm.model"],
    "deckhead-cowrie": COMMON_FAST + ["eventid", "session", "username", "password", "version", "hassh", "duration_ms"],
    "deckhead-suricata": COMMON_FAST + [
        "event_type", "alert.signature", "alert.signature_id", "tls.ja4", "tls.ja3.hash", "tls.sni",
        "ssh.client.hassh.hash", "http.http_user_agent", "community_id", "dest_port", "app_proto"],
}
TOKENIZED = {"deckhead-decoy": ["http.request.body", "url.original"], "deckhead-cowrie": ["input"],
             "deckhead-suricata": ["http.url"]}


def deploy(root, *args, env_file=ENV, secrets=FIXTURES / "secrets", check=True, extra_env=None, script=MGMT / "deploy.sh"):
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "HOME": str(root)}
    if secrets:
        env["DECKHEAD_SECRETS_DIR"] = str(secrets)
    env.update(extra_env or {})
    r = subprocess.run(["bash", str(script), "--destdir", str(root), "--env", str(env_file), *args],
                       capture_output=True, text=True, timeout=120, env=env)
    if check:
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    return r


def fake_certs(root):
    for host in ("console.example.test", "grafana.example.test"):
        d = root / "var/lib/deckhead/letsencrypt/live" / host
        d.mkdir(parents=True)
        (d / "fullchain.pem").write_text("dummy\n")
        (d / "privkey.pem").write_text("dummy\n")


def snapshot(root):
    out = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if p.is_symlink():
            out[rel] = ("link", os.readlink(p))
        elif p.is_file():
            out[rel] = (oct(stat.S_IMODE(p.stat().st_mode)), hashlib.sha256(p.read_bytes()).hexdigest())
    return out


@pytest.fixture(scope="module")
def staged(tmp_path_factory):
    """Certs present: the full sites are linked."""
    root = tmp_path_factory.mktemp("stage")
    fake_certs(root)
    r = deploy(root, "--no-start")
    return root, r.stdout + r.stderr


@pytest.fixture(scope="module")
def root(staged):
    return staged[0]


@pytest.fixture(scope="module")
def compose(root):
    return yaml.safe_load((root / "srv/deckhead/compose.yaml").read_text())


def text_files(root):
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink() and "letsencrypt/live" not in str(p):
            try:
                yield p, p.read_text()
            except UnicodeDecodeError:
                continue


# ---- rendering -------------------------------------------------------------------------------

def test_no_unrendered_variables(root):
    for p, text in text_files(root):
        assert not re.search(r"\$\{[A-Z_][A-Z0-9_]*\}", text), p
        assert "CHANGEME" not in text, p


def test_expected_tree(root):
    for rel in ["etc/nginx/nginx.conf", "etc/nginx/conf.d/deckhead-http.conf", "etc/nginx/snippets/tls-common.conf",
                "etc/nginx/sites-available/00-default", "etc/nginx/sites-available/10-console",
                "etc/nginx/sites-available/20-grafana", "etc/nginx/sites-available/10-console-acme",
                "etc/systemd/system/oauth2-proxy@.service", "etc/systemd/system/deckhead-imds-guard.service",
                "etc/systemd/system/deckhead-health.service", "etc/systemd/system/deckhead-health.timer",
                "etc/deckhead/imds-guard.nft", "etc/oauth2-proxy/console/oauth2-proxy.cfg",
                "etc/oauth2-proxy/grafana/oauth2-proxy.cfg", "srv/deckhead/compose.yaml",
                "srv/deckhead/quickwit/quickwit.yaml", "srv/deckhead/prometheus/prometheus.yml",
                "srv/deckhead/prometheus/rules/deckhead-alerts.yml",
                "srv/deckhead/grafana/provisioning/datasources/datasources.yaml",
                "srv/deckhead/grafana/provisioning/dashboards/json/deckhead-overview.json",
                "srv/deckhead/quickwit/sources/sqs-decoy.yaml",
                "var/lib/deckhead/letsencrypt/renewal-hooks/deploy/reload-nginx.sh"]:
        assert (root / rel).is_file(), rel
    assert os.readlink(root / "etc/letsencrypt") == "/var/lib/deckhead/letsencrypt"


def test_second_run_changes_nothing(tmp_path):
    fake_certs(tmp_path)
    deploy(tmp_path, "--no-start")
    before = snapshot(tmp_path)
    r = deploy(tmp_path, "--no-start")
    assert snapshot(tmp_path) == before
    # (the two pinned downloads are announced on every staged run: there is no network here)
    assert not re.search(r"^\s+(install /\S+ \(|link |remove )", r.stdout, flags=re.M), r.stdout


def test_dry_run_writes_nothing(tmp_path):
    r = deploy(tmp_path, "--dry-run", secrets=None)
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []
    assert "dry run: nothing changed" in r.stdout
    assert "get-parameter --with-decryption --name /deckhead/bait-seed" in r.stdout


def test_bad_env_values_are_refused(tmp_path):
    for key, bad in [("CONSOLE_HOST", "console.example.test; return 200"), ("CONSOLE_GROUP", 'x"]\nprovider="github'),
                     ("SQS_URL_DECOY", "http://127.0.0.1/q"), ("SENSOR_IDS", "a,$(id)"),
                     ("GRAFANA_HOST", "console.example.test")]:
        env = tmp_path / ("bad-%s.env" % key)
        lines = [l for l in ENV.read_text().splitlines() if not l.startswith(key + "=")]
        env.write_text("\n".join(lines) + "\n%s='%s'\n" % (key, bad.replace("'", "")))
        r = deploy(tmp_path / "root", "--no-start", env_file=env, check=False)
        assert r.returncode == 1, (key, r.stdout[-500:])
        assert not (tmp_path / "root/etc/nginx").exists()


def test_empty_sensor_ids_is_allowed(tmp_path):
    env = tmp_path / "e.env"
    env.write_text(re.sub(r"^SENSOR_IDS=.*$", "SENSOR_IDS=", ENV.read_text(), flags=re.M))
    deploy(tmp_path / "root", "--no-start", env_file=env)
    c = yaml.safe_load((tmp_path / "root/srv/deckhead/compose.yaml").read_text())
    assert c["services"]["console"]["environment"]["SENSOR_IDS"] == ""


def test_retention_override(tmp_path):
    env = tmp_path / "e.env"
    env.write_text(ENV.read_text() + "RETENTION_DAYS=30\n")
    deploy(tmp_path / "root", "--no-start", env_file=env)
    for t in ("cowrie", "decoy", "suricata"):
        cfg = yaml.safe_load((tmp_path / "root/srv/deckhead/quickwit/indexes" / ("deckhead-%s.yaml" % t)).read_text())
        assert cfg["retention"]["period"] == "30 days"


def test_bundle_id_recreates_console(compose):
    # deckhead-sync swaps /opt/deckhead by rename: the console must be recreated per bundle
    assert "deckhead.bundle" in compose["services"]["console"]["labels"]


# ---- secrets ---------------------------------------------------------------------------------

SECRET_FILES = ["etc/oauth2-proxy/console/client-secret", "etc/oauth2-proxy/console/cookie-secret",
                "etc/oauth2-proxy/grafana/client-secret", "etc/oauth2-proxy/grafana/cookie-secret",
                "etc/deckhead/secrets/bait-seed", "etc/deckhead/secrets/console.env",
                "etc/deckhead/secrets/grafana-admin-password"]


def test_secret_files_are_private(root):
    for rel in SECRET_FILES:
        p = root / rel
        assert p.is_file() and p.stat().st_size > 0, rel
        assert stat.S_IMODE(p.stat().st_mode) & 0o077 == 0, rel
    for rel in SECRET_FILES[:5]:
        assert stat.S_IMODE((root / rel).stat().st_mode) == 0o600, rel
    assert stat.S_IMODE((root / "etc/deckhead/secrets").stat().st_mode) == 0o700


def test_ssm_values_land_only_in_secret_files(staged):
    root, output = staged
    values = [p.read_text() for p in (FIXTURES / "secrets").rglob("*") if p.is_file() and "client-id" not in p.name]
    values += [(root / rel).read_text() for rel in SECRET_FILES if "cookie" in rel or "grafana-admin" in rel]
    assert len(values) == 6
    for v in values:
        assert v not in output
    allowed = {root / rel for rel in SECRET_FILES}
    for p, text in text_files(root):
        if p in allowed:
            continue
        for v in values:
            assert v not in text, p
    assert (root / "etc/oauth2-proxy/console/client-secret").read_text() == "fixture-console-client-secret-not-real"
    assert (root / "etc/deckhead/secrets/console.env").read_text() == "BAIT_SEED='fixture-bait-seed-not-real'"


def test_generated_secrets_are_never_overwritten_and_ssm_ones_follow_ssm(tmp_path):
    root, sec = tmp_path / "root", tmp_path / "secrets"
    subprocess.run(["cp", "-r", str(FIXTURES / "secrets"), str(sec)], check=True)
    deploy(root, "--no-start", secrets=sec)
    cookie = (root / "etc/oauth2-proxy/console/cookie-secret").read_text()
    admin = (root / "etc/deckhead/secrets/grafana-admin-password").read_text()
    assert re.fullmatch(r"[A-Za-z0-9_=-]{44}", cookie)
    (sec / "deckhead/oauth2/console/client-secret").write_text("rotated-fixture-value")
    deploy(root, "--no-start", secrets=sec)
    assert (root / "etc/oauth2-proxy/console/cookie-secret").read_text() == cookie
    assert (root / "etc/deckhead/secrets/grafana-admin-password").read_text() == admin
    assert (root / "etc/oauth2-proxy/console/client-secret").read_text() == "rotated-fixture-value"


def test_missing_parameter_is_a_reported_problem_not_a_crash(tmp_path):
    sec = tmp_path / "secrets"
    subprocess.run(["cp", "-r", str(FIXTURES / "secrets"), str(sec)], check=True)
    (sec / "deckhead/oauth2/grafana/client-secret").unlink()
    r = deploy(tmp_path / "root", "--no-start", secrets=sec, check=False)
    assert r.returncode == 3
    assert "/deckhead/oauth2/grafana/client-secret not readable" in r.stderr
    assert "oauth2-proxy@grafana NOT started" in r.stderr
    assert (tmp_path / "root/etc/nginx/sites-available/20-grafana").is_file()


def test_analyst_parameters_reach_the_console_only_when_all_three_are_set(tmp_path):
    sec = tmp_path / "secrets"
    subprocess.run(["cp", "-r", str(FIXTURES / "secrets"), str(sec)], check=True)
    (sec / "deckhead/analyst").mkdir()
    (sec / "deckhead/analyst/url").write_text("https://llm.example.test/v1")
    (sec / "deckhead/analyst/model").write_text("coder")
    r = deploy(tmp_path / "root", "--no-start", secrets=sec, check=False)
    env = tmp_path / "root/etc/deckhead/secrets/console.env"
    assert r.returncode == 3 and "must all be set" in r.stderr and env.read_text() == "BAIT_SEED='fixture-bait-seed-not-real'"
    (sec / "deckhead/analyst/api-key").write_text("fixture-analyst-key-not-real")
    r = deploy(tmp_path / "root", "--no-start", secrets=sec)
    assert env.read_text().splitlines() == ["BAIT_SEED='fixture-bait-seed-not-real'", "ANALYST_URL='https://llm.example.test/v1'",
                                            "ANALYST_MODEL='coder'", "ANALYST_API_KEY='fixture-analyst-key-not-real'"]
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    assert "fixture-analyst-key-not-real" not in r.stdout + r.stderr and "llm.example.test" not in r.stdout + r.stderr
    for p, text in text_files(tmp_path / "root"):
        assert p == env or "fixture-analyst-key-not-real" not in text, p
    (sec / "deckhead/analyst/model").write_text("it's")
    r = deploy(tmp_path / "root", "--no-start", secrets=sec, check=False)
    assert r.returncode == 3 and "contains a quote" in r.stderr and "ANALYST" not in env.read_text()


# ---- nginx -----------------------------------------------------------------------------------

def server_blocks(text):
    """Top-level server { } blocks of a site file."""
    blocks, depth, start = [], 0, None
    for m in re.finditer(r"[{}]", text):
        if m.group() == "{":
            if depth == 0 and re.search(r"server\s*$", text[:m.start()]):
                start = m.start()
            depth += 1
        else:
            depth -= 1
            if depth == 0 and start is not None:
                blocks.append(text[start:m.end()])
                start = None
    return blocks


def locations(block):
    out, i = [], 0
    for m in re.finditer(r"^\s*location\s+([^{]+?)\s*\{", block, flags=re.M):
        depth, j = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(block[j], 0)
            j += 1
        out.append((m.group(1), block[m.end():j - 1]))
    return out


@pytest.mark.parametrize("site,host,app_port,o2p_port", [("10-console", "console.example.test", 3300, 4180),
                                                         ("20-grafana", "grafana.example.test", 3000, 4181)])
def test_site_is_fully_gated(root, site, host, app_port, o2p_port):
    text = (root / "etc/nginx/sites-available" / site).read_text()
    plain, tls = server_blocks(text)
    assert "listen 80;" in plain and "proxy_pass" not in plain and "return 301 https://$host$request_uri;" in plain
    assert "listen 443 ssl" in tls and "server_name %s;" % host in tls
    assert "/etc/letsencrypt/live/%s/fullchain.pem" % host in tls
    assert "include snippets/tls-common.conf;" in tls and "client_max_body_size 1m;" in tls
    locs = dict(locations(tls))
    assert {"/oauth2/", "= /oauth2/auth", "@oauth2_signin", "@api_unauthorized", "/api/", "/"} <= set(locs)
    assert "internal;" in locs["= /oauth2/auth"]
    assert "return 401" in locs["@api_unauthorized"]
    for name, body in locs.items():
        upstreams = re.findall(r"proxy_pass\s+(\S+);", body)
        if name in ("/oauth2/", "= /oauth2/auth", "@oauth2_signin"):
            assert upstreams == ["http://127.0.0.1:%d" % o2p_port], name
            assert "auth_request " not in body
            continue
        if name == "@api_unauthorized":
            assert upstreams == []
            continue
        # every application location: session required, identity headers only from the subrequest
        assert "auth_request /oauth2/auth;" in body, name
        assert upstreams == ["http://127.0.0.1:%d" % app_port], name
        assert "proxy_set_header X-Forwarded-User  $auth_user;" in body, name
        assert "proxy_set_header X-Forwarded-Email $auth_email;" in body, name
        assert 'proxy_set_header X-Auth-Request-User  "";' in body, name
        assert 'proxy_set_header X-Auth-Request-Email "";' in body, name
        assert "limit_req " in body, name
        assert ("error_page 401 = @api_unauthorized;" in body) == ("/api/" in name), name
        if site == "20-grafana":
            assert 'proxy_set_header Authorization "";' in body, name
    assert "limit_req_zone" in text and "limit_conn_zone" in text and "limit_conn " in tls
    if site == "10-console":
        # the requests that wait on a model outlast the console's own patience (two attempts of EVENT_TIMEOUT_S)
        slow = locs["~ ^/api/v1/(search/ask|events/analyse)$"]
        assert "proxy_read_timeout 300s;" in slow and "proxy_read_timeout 60s;" in locs["/api/"]
    if site == "20-grafana":
        assert "proxy_set_header Upgrade    $http_upgrade;" in locs["/api/live/"]


def test_nginx_never_proxies_to_quickwit_or_other_backends(root):
    allowed = {"http://127.0.0.1:3300", "http://127.0.0.1:3000", "http://127.0.0.1:4180", "http://127.0.0.1:4181"}
    for p in (root / "etc/nginx").rglob("*"):
        if p.is_file():
            text = re.sub(r"(?m)#.*$", "", p.read_text())
            assert "7280" not in text and "7281" not in text and "9090" not in text and "9100" not in text, p
            assert set(re.findall(r"proxy_pass\s+(\S+);", text)) <= allowed, p


def test_default_server_and_headers(root):
    default = (root / "etc/nginx/sites-available/00-default").read_text()
    assert default.count("default_server") == 4 and "return 444;" in default and "ssl_reject_handshake on;" in default
    assert "ssl_certificate" not in default
    tls = (root / "etc/nginx/snippets/tls-common.conf").read_text()
    for h in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
              "Content-Security-Policy"):
        assert re.search(r'add_header %s "[^"]+" always;' % h, tls), h
    conf = (root / "etc/nginx/nginx.conf").read_text()
    assert "server_tokens off;" in conf and "ssl_protocols TLSv1.2 TLSv1.3;" in conf
    # add_header in a location would drop the inherited security headers
    for site in ("10-console", "20-grafana"):
        assert "add_header" not in (root / "etc/nginx/sites-available" / site).read_text()
    # client IP is not appendable by the client
    assert "X-Forwarded-For   $remote_addr;" in (root / "etc/nginx/snippets/proxy-common.conf").read_text()


def test_sites_enabled_with_and_without_certs(root, tmp_path):
    en = root / "etc/nginx/sites-enabled"
    assert sorted(p.name for p in en.iterdir()) == ["00-default", "10-console", "20-grafana"]
    assert os.readlink(en / "10-console") == "/etc/nginx/sites-available/10-console"
    assert os.readlink(en / "20-grafana") == "/etc/nginx/sites-available/20-grafana"
    # no certs: ACME-only stubs, which have no 443 server and proxy nothing
    r = deploy(tmp_path, "--no-start")
    for s in ("10-console", "20-grafana"):
        assert os.readlink(tmp_path / "etc/nginx/sites-enabled" / s) == "/etc/nginx/sites-available/%s-acme" % s
        stub = re.sub(r"(?m)#.*$", "", (tmp_path / "etc/nginx/sites-available" / (s + "-acme")).read_text())
        assert "443" not in stub and "proxy_pass" not in stub and "/.well-known/acme-challenge/" in stub
    assert "certbot certonly --webroot -w /var/www/letsencrypt --cert-name console.example.test -d console.example.test --key-type ecdsa" in r.stdout
    assert "--cert-name grafana.example.test -d grafana.example.test --key-type ecdsa" in r.stdout
    # the cert appears: the next run links the full site
    fake_certs(tmp_path)
    deploy(tmp_path, "--no-start")
    assert os.readlink(tmp_path / "etc/nginx/sites-enabled/10-console") == "/etc/nginx/sites-available/10-console"


# ---- oauth2-proxy ----------------------------------------------------------------------------

@pytest.mark.parametrize("app,host,group,port", [("console", "console.example.test", "deckhead-console", 4180),
                                                 ("grafana", "grafana.example.test", "deckhead-grafana", 4181)])
def test_oauth2_proxy_config(root, app, host, group, port):
    p = root / "etc/oauth2-proxy" / app / "oauth2-proxy.cfg"
    assert stat.S_IMODE(p.stat().st_mode) == 0o640
    cfg = p.read_text()
    for line in ['http_address = "127.0.0.1:%d"' % port, 'provider = "oidc"', 'oidc_issuer_url = "https://id.example.test"',
                 'client_id = "fixture-%s-client-id"' % app, 'redirect_url = "https://%s/oauth2/callback"' % host,
                 'scope = "openid email profile groups"', 'code_challenge_method = "S256"', 'oidc_groups_claim = "groups"',
                 'allowed_groups = ["%s"]' % group, 'upstreams = ["static://202"]', "set_xauthrequest = true",
                 "skip_provider_button = true", "reverse_proxy = true", 'cookie_name = "__Host-deckhead_%s"' % app,
                 "cookie_secure = true", "cookie_httponly = true", 'cookie_samesite = "lax"', 'cookie_expire = "12h"',
                 "session_cookie_minimal = true"]:
        assert line in cfg.splitlines(), line
    assert "secret" not in re.sub(r"(?m)^#.*$", "", cfg).lower()


def test_oauth2_proxy_unit_is_hardened(root):
    unit = (root / "etc/systemd/system/oauth2-proxy@.service").read_text()
    for line in ["User=oauth2-proxy", "LoadCredential=client-secret:/etc/oauth2-proxy/%i/client-secret",
                 "LoadCredential=cookie-secret:/etc/oauth2-proxy/%i/cookie-secret", "NoNewPrivileges=yes",
                 "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
                 "CapabilityBoundingSet=", "MemoryDenyWriteExecute=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                 "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged", "UMask=0077", "MemoryMax=96M"]:
        assert line in unit.splitlines(), line
    exec_start = [l for l in unit.splitlines() if l.startswith("ExecStart=")][0]
    assert "--client-secret-file=%d/client-secret" in exec_start and "--cookie-secret-file=%d/cookie-secret" in exec_start
    assert "--client-secret=" not in unit and "--cookie-secret=" not in unit


def test_pinned_downloads_are_verified():
    sh = (MGMT / "deploy.sh").read_text()
    assert re.search(r"^OAUTH2_PROXY_VERSION=v\d+\.\d+\.\d+$", sh, flags=re.M)
    for var in ("OAUTH2_PROXY_TARBALL_SHA256", "OAUTH2_PROXY_BINARY_SHA256", "QW_PLUGIN_SHA256"):
        assert re.search(r"^%s=[0-9a-f]{64}$" % var, sh, flags=re.M), var
    assert "curl -fsSL --proto '=https'" in sh


def test_staged_download_rejects_a_wrong_checksum(tmp_path):
    dl = tmp_path / "dl"
    dl.mkdir()
    (dl / "oauth2-proxy-v7.15.6.linux-amd64.tar.gz").write_bytes(b"not the release")
    r = deploy(tmp_path / "root", "--no-start", check=False, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(dl)})
    assert r.returncode == 1 and "sha256 mismatch" in r.stderr
    assert not (tmp_path / "root/usr/local/bin/oauth2-proxy").exists()


# ---- geolocation databases (DB-IP Lite, optional) --------------------------------------------

GEO_MONTH = "2031-07"   # a month the fixtures are "published" for; nothing here is a real database
GEO_DIR = "var/lib/deckhead/geo"


def geo_gz(dl, kind, month=GEO_MONTH, body=b"fixture, not a real database"):
    """dbip-<kind>-lite-<month>.mmdb.gz in `dl`, shaped just enough like an MMDB for geo-db-pin.sh.
    Returns the unpacked bytes."""
    raw = body + bytes(32) + b"\xab\xcd\xefMaxMind.com" + b"database_type DBIP-%s-Lite" % {"country": b"Country", "asn": b"ASN"}[kind]
    dl.mkdir(exist_ok=True)
    (dl / ("dbip-%s-lite-%s.mmdb.gz" % (kind, month))).write_bytes(gzip.compress(raw, mtime=0))
    return raw


def geo_pin(*args, pin_file=None, check=True):
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}
    if pin_file:
        env["GEO_DB_PIN_FILE"] = str(pin_file)
    r = subprocess.run(["bash", str(REPO / "scripts/geo-db-pin.sh"), *args], capture_output=True, text=True, timeout=60, env=env)
    if check:
        assert r.returncode == 0, r.stdout + r.stderr
    return r


@pytest.fixture
def geo_tree(tmp_path):
    """A copy of mgmt/ whose deploy.sh pins two fixture files (made with the real pin script), and those files."""
    subprocess.run(["cp", "-r", str(MGMT), str(tmp_path / "mgmt")], check=True)
    dl = tmp_path / "dl"
    raw = {kind: geo_gz(dl, kind) for kind in ("country", "asn")}
    geo_pin(GEO_MONTH, "--dir", str(dl), pin_file=tmp_path / "mgmt/deploy.sh")
    return tmp_path / "mgmt/deploy.sh", dl, raw


def test_geo_databases_are_pinned_and_mounted_read_only(compose):
    sh = (MGMT / "deploy.sh").read_text()
    assert re.search(r"^GEO_DB_MONTH=20\d\d-(0[1-9]|1[0-2])$", sh, flags=re.M)
    for var in ("GEO_COUNTRY_SHA256", "GEO_ASN_SHA256"):
        assert re.search(r"^%s=[0-9a-f]{64}$" % var, sh, flags=re.M), var
    assert re.search(r"^GEO_DB_URL=https://download\.db-ip\.com/free$", sh, flags=re.M)
    c = compose["services"]["console"]
    assert "/var/lib/deckhead/geo:/opt/deckhead/geo:ro" in c["volumes"]
    assert c["environment"]["GEO_COUNTRY_DB"] == "/opt/deckhead/geo/dbip-country-lite.mmdb"
    assert c["environment"]["GEO_ASN_DB"] == "/opt/deckhead/geo/dbip-asn-lite.mmdb"
    assert all(v.endswith(":ro") for v in c["volumes"])   # the console writes nowhere but /tmp


def test_health_data_is_mounted_read_only_and_collected_on_the_host(compose, root):
    console = compose["services"]["console"]
    assert "/var/lib/deckhead/health:/opt/deckhead/health:ro" in console["volumes"]
    assert console["environment"]["HEALTH_FILE"] == "/opt/deckhead/health/health.json"
    assert (root / "var/lib/deckhead/health").is_dir()
    deploy = (MGMT / "deploy.sh").read_text()
    assert "systemctl enable --now deckhead-health.timer" in deploy
    # Only the host and Quickwit may use the instance role; the console must stay out.
    assert "meta skuid != { 0, 10002 }" in (root / "etc/deckhead/imds-guard.nft").read_text()
    assert console["user"] == "10001:10001"


def test_geo_databases_are_not_committed():
    tracked = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True).stdout.split()
    assert not [f for f in tracked if f.endswith((".mmdb", ".mmdb.gz"))]


def test_deploy_without_the_databases_still_converges(staged):
    root, output = staged
    assert (root / GEO_DIR).is_dir() and list((root / GEO_DIR).iterdir()) == []
    assert "(staged: database not downloaded" in output
    assert "no geolocation database in /var/lib/deckhead/geo: the console runs" in output   # and the exit code was 0


def test_geo_databases_are_verified_unpacked_and_installed_once(geo_tree, tmp_path):
    script, dl, raw = geo_tree
    root = tmp_path / "root"
    r = deploy(root, "--no-start", script=script, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(dl)})
    for kind in ("country", "asn"):
        p = root / GEO_DIR / ("dbip-%s-lite.mmdb" % kind)
        assert p.read_bytes() == raw[kind] and stat.S_IMODE(p.stat().st_mode) == 0o644
        gz = dl / ("dbip-%s-lite-%s.mmdb.gz" % (kind, GEO_MONTH))
        assert (root / GEO_DIR / (".dbip-%s-lite.sha256" % kind)).read_text().strip() == hashlib.sha256(gz.read_bytes()).hexdigest()
    assert sorted(p.name for p in (root / GEO_DIR).iterdir()) == [".dbip-asn-lite.sha256", ".dbip-country-lite.sha256",
                                                                 "dbip-asn-lite.mmdb", "dbip-country-lite.mmdb"]
    assert "no geolocation database" not in r.stdout + r.stderr
    before = snapshot(root)
    again = deploy(root, "--no-start", script=script, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(dl)})
    assert snapshot(root) == before and "install DB-IP" not in again.stdout
    # and without the download dir: what is installed matches the pin, nothing is fetched or announced
    assert "DB-IP" not in deploy(root, "--no-start", script=script).stdout


def test_geo_checksum_mismatch_warns_and_leaves_the_deploy_alone(geo_tree, tmp_path):
    script, dl, raw = geo_tree
    root = tmp_path / "root"
    (dl / ("dbip-asn-lite-%s.mmdb.gz" % GEO_MONTH)).write_bytes(gzip.compress(b"tampered"))
    r = deploy(root, "--no-start", script=script, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(dl)}, check=False)
    assert r.returncode == 0, r.stderr[-800:]                         # not 1 (stopped), not 3 (problems)
    assert "sha256 mismatch for dbip-asn-lite-%s.mmdb.gz: not installed (no database installed)" % GEO_MONTH in r.stderr
    assert (root / GEO_DIR / "dbip-country-lite.mmdb").read_bytes() == raw["country"]
    assert not (root / GEO_DIR / "dbip-asn-lite.mmdb").exists() and "problem(s)" not in r.stderr
    assert (root / "srv/deckhead/compose.yaml").is_file()             # the rest of the deploy happened


def test_geo_failed_update_keeps_the_installed_database(geo_tree, tmp_path):
    script, dl, raw = geo_tree
    root = tmp_path / "root"
    deploy(root, "--no-start", script=script, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(dl)})
    installed = snapshot(root / GEO_DIR)
    # the pin moves to a month whose files then arrive damaged, or not at all
    new = tmp_path / "new"
    for kind in ("country", "asn"):
        geo_gz(new, kind, month="2031-08", body=b"next month")
    geo_pin("2031-08", "--dir", str(new), pin_file=script)
    (new / "dbip-country-lite-2031-08.mmdb.gz").write_bytes(b"cut off in transit")
    (new / "dbip-asn-lite-2031-08.mmdb.gz").unlink()
    r = deploy(root, "--no-start", script=script, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(new)}, check=False)
    assert r.returncode == 0, r.stderr[-800:]
    assert "sha256 mismatch for dbip-country-lite-2031-08.mmdb.gz: not installed (keeping the installed one)" in r.stderr
    assert snapshot(root / GEO_DIR) == installed
    assert (root / GEO_DIR / "dbip-country-lite.mmdb").read_bytes() == raw["country"]
    assert not list((root / GEO_DIR).glob("*.new"))


def test_geo_file_that_matches_the_pin_but_is_not_gzip_is_not_installed(geo_tree, tmp_path):
    script, dl, _raw = geo_tree
    bad = dl / ("dbip-country-lite-%s.mmdb.gz" % GEO_MONTH)
    bad.write_bytes(b"pinned by mistake: not gzip")
    text = re.sub(r"(?m)^GEO_COUNTRY_SHA256=.*$", "GEO_COUNTRY_SHA256=" + hashlib.sha256(bad.read_bytes()).hexdigest(), script.read_text())
    script.write_text(text)
    r = deploy(tmp_path / "root", "--no-start", script=script, extra_env={"DECKHEAD_DOWNLOAD_DIR": str(dl)}, check=False)
    assert r.returncode == 0 and "could not be unpacked: not installed" in r.stderr
    assert not (tmp_path / "root" / GEO_DIR / "dbip-country-lite.mmdb").exists()
    assert (tmp_path / "root" / GEO_DIR / "dbip-asn-lite.mmdb").is_file()


def test_geo_dry_run_announces_the_download(tmp_path):
    r = deploy(tmp_path, "--dry-run", secrets=None)
    month = re.search(r"^GEO_DB_MONTH=(\S+)$", (MGMT / "deploy.sh").read_text(), flags=re.M).group(1)
    for kind in ("country", "asn"):
        assert "+ curl -fsSL https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz  (verify sha256" % (kind, month) in r.stdout


def test_geo_pin_script(tmp_path):
    target = tmp_path / "deploy.sh"
    target.write_text((MGMT / "deploy.sh").read_text())
    dl = tmp_path / "dl"
    for kind in ("country", "asn"):
        geo_gz(dl, kind)
    assert geo_pin(GEO_MONTH, "--dir", str(dl), "--check", pin_file=target, check=False).returncode == 1
    assert target.read_text() == (MGMT / "deploy.sh").read_text()             # --check changes nothing
    r = geo_pin(GEO_MONTH, "--dir", str(dl), pin_file=target)
    text = target.read_text()
    assert "GEO_DB_MONTH=%s\n" % GEO_MONTH in text and "pinned %s" % GEO_MONTH in r.stderr
    for kind in ("country", "asn"):
        digest = hashlib.sha256((dl / ("dbip-%s-lite-%s.mmdb.gz" % (kind, GEO_MONTH))).read_bytes()).hexdigest()
        assert "GEO_%s_SHA256=%s\n" % (kind.upper(), digest) in text
    # only the three pin lines moved
    old, new = (MGMT / "deploy.sh").read_text().splitlines(), text.splitlines()
    assert len(old) == len(new) and sum(a != b for a, b in zip(old, new)) == 3
    assert "already pinned" in geo_pin(GEO_MONTH, "--dir", str(dl), pin_file=target).stderr
    assert geo_pin(GEO_MONTH, "--dir", str(dl), "--check", pin_file=target).returncode == 0
    # refusals
    assert geo_pin("2031-13", "--dir", str(dl), pin_file=target, check=False).returncode == 2
    assert geo_pin("July", pin_file=target, check=False).returncode == 2
    assert geo_pin("2031-09", "--dir", str(dl), pin_file=target, check=False).returncode == 1      # no such files
    (dl / "dbip-asn-lite-2031-07.mmdb.gz").write_bytes(gzip.compress(b"some other file"))
    r = geo_pin(GEO_MONTH, "--dir", str(dl), pin_file=target, check=False)
    assert r.returncode == 1 and "not a DB-IP asn Lite MMDB" in r.stderr
    (dl / "dbip-country-lite-2031-07.mmdb.gz").write_bytes(b"not gzip")
    assert geo_pin(GEO_MONTH, "--dir", str(dl), pin_file=target, check=False).returncode == 1
    assert target.read_text() == text


# ---- compose ---------------------------------------------------------------------------------

def test_compose_services_and_pins(compose):
    svc = compose["services"]
    assert set(svc) == {"quickwit", "console", "grafana", "prometheus", "node-exporter"}
    for name, s in svc.items():
        if name == "console":
            assert s["image"] == "deckhead-console:local"
            assert s["build"] == {"context": "/opt/deckhead", "dockerfile": "apps/console/Dockerfile"}
            continue
        assert re.fullmatch(r"[a-z0-9./-]+:v?\d+\.\d+\.\d+@sha256:[0-9a-f]{64}", s["image"]), s["image"]
    assert svc["quickwit"]["image"].startswith("quickwit/quickwit:0.9.3@")


def test_compose_hardening(compose):
    for name, s in compose["services"].items():
        assert s["network_mode"] == "host", name
        assert "ports" not in s, name
        assert s["read_only"] is True, name
        assert s["cap_drop"] == ["ALL"], name
        assert s["security_opt"] == ["no-new-privileges:true"], name
        assert "privileged" not in s and "cap_add" not in s, name
        uid = str(s["user"]).split(":")[0]
        assert uid.isdigit() and int(uid) > 0, name
        assert s["mem_limit"] and s["cpus"] and s["pids_limit"], name
        assert s["logging"]["driver"] == "json-file" and s["logging"]["options"]["max-size"], name
        assert s["healthcheck"]["test"], name
        assert s["restart"] == "unless-stopped", name
        for v in s.get("volumes", []):
            assert "docker.sock" not in v, name
    assert compose["services"]["console"]["user"] == "10001:10001"


def test_compose_binds_loopback_only(compose, root):
    svc = compose["services"]
    q = svc["quickwit"]["environment"]
    # the image sets QW_LISTEN_ADDRESS=0.0.0.0, which would override quickwit.yaml
    assert q["QW_LISTEN_ADDRESS"] == "127.0.0.1" and q["AWS_REGION"] == "us-east-1"
    qw = yaml.safe_load((root / "srv/deckhead/quickwit/quickwit.yaml").read_text())
    assert qw["listen_address"] == "127.0.0.1" and qw["rest"]["listen_port"] == PORTS["quickwit"]
    assert qw["metastore_uri"] == "s3://deckhead-index-000000000000/metastore"
    assert qw["default_index_root_uri"] == "s3://deckhead-index-000000000000/indexes"
    assert qw["data_dir"] == "/quickwit/qwdata"
    assert "/var/lib/deckhead/quickwit:/quickwit/qwdata" in svc["quickwit"]["volumes"]
    c = svc["console"]["environment"]
    assert c["CONSOLE_BIND"] == "127.0.0.1:%d" % PORTS["console"]
    assert c["QUICKWIT_URL"] == "http://127.0.0.1:%d" % PORTS["quickwit"]
    assert c["HUNTS_DIR"] == "/opt/deckhead/detections/hunts" and c["SENSOR_IDS"] == "do-nyc3-01,li-us-east-01"
    assert "BAIT_SEED" not in c and svc["console"]["env_file"] == ["/etc/deckhead/secrets/console.env"]
    g = svc["grafana"]["environment"]
    assert g["GF_SERVER_HTTP_ADDR"] == "127.0.0.1" and g["GF_SERVER_HTTP_PORT"] == str(PORTS["grafana"])
    assert "--web.listen-address=127.0.0.1:%d" % PORTS["prometheus"] in svc["prometheus"]["command"]
    assert "--web.listen-address=127.0.0.1:%d" % PORTS["node-exporter"] in svc["node-exporter"]["command"]
    assert "0.0.0.0" not in re.sub(r"(?m)#.*$", "", (root / "srv/deckhead/compose.yaml").read_text())


def test_grafana_auth(compose):
    g = compose["services"]["grafana"]["environment"]
    assert g["GF_AUTH_PROXY_ENABLED"] == "true" and g["GF_AUTH_PROXY_WHITELIST"] == "127.0.0.1"
    # login = the OIDC subject; the (user-editable, unverified) email is display-only
    assert g["GF_AUTH_PROXY_HEADER_NAME"] == "X-Forwarded-User" and g["GF_AUTH_PROXY_HEADER_PROPERTY"] == "username"
    assert g["GF_AUTH_PROXY_HEADERS"] == "Name:X-Forwarded-Email"
    assert g["GF_AUTH_PROXY_AUTO_SIGN_UP"] == "true" and g["GF_USERS_AUTO_ASSIGN_ORG_ROLE"] == "Viewer"
    assert g["GF_AUTH_DISABLE_LOGIN_FORM"] == "true" and g["GF_AUTH_ANONYMOUS_ENABLED"] == "false"
    assert g["GF_SECURITY_ADMIN_PASSWORD__FILE"] == "/run/secrets/grafana-admin-password"
    assert g["GF_SERVER_ROOT_URL"] == "https://grafana.example.test/"
    assert g["GF_PLUGINS_PREINSTALL_DISABLED"] == "true"
    assert g["GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS"] == "quickwit-quickwit-datasource"
    assert "/var/lib/deckhead/grafana-plugins:/var/lib/grafana-plugins:ro" in compose["services"]["grafana"]["volumes"]
    assert "/var/lib/deckhead/grafana:/var/lib/grafana" in compose["services"]["grafana"]["volumes"]


def test_port_invariants(root, compose):
    """One owner per contract port, and the consumers point at the right one."""
    prom = yaml.safe_load((root / "srv/deckhead/prometheus/prometheus.yml").read_text())
    targets = {j["job_name"]: j["static_configs"][0]["targets"] for j in prom["scrape_configs"]}
    assert targets == {"prometheus": ["127.0.0.1:9090"], "node": ["127.0.0.1:9100"], "quickwit": ["127.0.0.1:7280"],
                       "grafana": ["127.0.0.1:3000"]}
    ds = yaml.safe_load((root / "srv/deckhead/grafana/provisioning/datasources/datasources.yaml").read_text())
    urls = {d["uid"]: d["url"] for d in ds["datasources"]}
    assert urls["prometheus"] == "http://127.0.0.1:9090"
    assert {urls[k] for k in urls if k.startswith("quickwit-")} == {"http://127.0.0.1:7280/api/v1"}
    assert {d["jsonData"]["index"] for d in ds["datasources"] if d["type"] == "quickwit-quickwit-datasource"} == \
        {"deckhead-cowrie", "deckhead-decoy", "deckhead-suricata"}
    assert [d["uid"] for d in ds["datasources"] if d.get("isDefault")] == ["prometheus"]
    assert len(set(PORTS.values())) == len(PORTS)
    nft = (root / "etc/deckhead/imds-guard.nft").read_text()
    assert "169.254.169.254 meta skuid != { 0, 10002 }" in nft
    assert compose["services"]["quickwit"]["user"] == "10002:10002"


def test_prometheus_rules(root):
    rules = yaml.safe_load((root / "srv/deckhead/prometheus/rules/deckhead-alerts.yml").read_text())
    alerts = {r["alert"]: r for g in rules["groups"] for r in g["rules"]}
    assert {"QuickwitDown", "NoIngest", "DiskSpaceHigh", "DiskFillingFast"} <= set(alerts)
    assert "[60m]" in alerts["NoIngest"]["expr"] and "by (index)" in alerts["NoIngest"]["expr"]
    assert "/var/lib/deckhead" in alerts["DiskSpaceHigh"]["expr"]


def test_dashboard_is_generated_and_valid(root):
    r = subprocess.run(["python3", str(MGMT / "grafana/build_overview.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    d = json.loads((root / "srv/deckhead/grafana/provisioning/dashboards/json/deckhead-overview.json").read_text())
    assert d["title"] == "Deckhead overview" and d["uid"] == "deckhead-overview"
    uids = {p["datasource"]["uid"] for p in d["panels"] if p["type"] != "row"}
    assert uids == {"prometheus", "quickwit-decoy", "quickwit-cowrie", "quickwit-suricata"}
    ids = [p["id"] for p in d["panels"]]
    assert len(ids) == len(set(ids))


# ---- Quickwit --------------------------------------------------------------------------------

def flatten(mappings, prefix=""):
    out = {}
    for m in mappings:
        name = prefix + m["name"]
        if m["type"] == "object":
            out.update(flatten(m["field_mappings"], name + "."))
        else:
            out[name] = m
    return out


@pytest.mark.parametrize("index", sorted(REQUIRED_FAST))
def test_index_config(root, index):
    staged = root / "srv/deckhead/quickwit/indexes" / (index + ".yaml")
    assert staged.read_text() == (MGMT / "quickwit/indexes" / (index + ".yaml")).read_text()   # default retention
    cfg = yaml.safe_load(staged.read_text())
    assert str(cfg["version"]) == "0.7" and cfg["index_id"] == index
    dm = cfg["doc_mapping"]
    assert dm["mode"] == "dynamic" and dm["timestamp_field"] == "timestamp" and dm["tag_fields"] == ["sensor"]
    assert dm["index_field_presence"] is True
    assert cfg["retention"] == {"period": "180 days", "schedule": "daily"}
    fields = flatten(dm["field_mappings"])
    ts = fields["timestamp"]
    assert ts["type"] == "datetime" and ts["input_formats"] == ["rfc3339"] and ts["fast"] is True
    assert ts["fast_precision"] == "milliseconds"
    for f in ("sensor", "log_type", "src_ip"):
        assert fields[f]["type"] == "text" and fields[f]["tokenizer"] == "raw" and fields[f]["fast"] is True, f
    for f in REQUIRED_FAST[index]:
        assert f in fields, f
        assert fields[f].get("fast"), f                     # True, or {normalizer: raw}
        if isinstance(fields[f]["fast"], dict):
            assert fields[f]["fast"] == {"normalizer": "raw"}, f
    for f in TOKENIZED[index]:
        assert fields[f]["type"] == "text" and fields[f]["tokenizer"] == "default" and fields[f]["record"] == "position", f
    assert fields.get("session.gap_ms", {"type": "f64"})["type"] in ("i64", "f64")
    for f in cfg["search_settings"]["default_search_fields"]:
        assert f in fields, f
    assert "ip" not in {m["type"] for m in fields.values()}   # terms aggregations do not take ip fields


@pytest.mark.parametrize("log_type", ["cowrie", "decoy", "suricata"])
def test_sqs_source_config(root, log_type):
    cfg = yaml.safe_load((root / "srv/deckhead/quickwit/sources" / ("sqs-%s.yaml" % log_type)).read_text())
    assert cfg["source_id"] == "sqs-" + log_type and cfg["source_type"] == "file" and cfg["input_format"] == "json"
    assert cfg["params"] == {"notifications": [{
        "type": "sqs", "message_type": "s3_notification",
        "queue_url": "https://sqs.us-east-1.amazonaws.com/000000000000/deckhead-raw-" + log_type}]}


def test_validate_script_checks_the_same_fast_fields():
    text = (MGMT / "tests/quickwit_validate.py").read_text()
    for index, fields in REQUIRED_FAST.items():
        for f in fields:
            if f not in ("timestamp", "session.gap_ms", "duration_ms"):   # these are checked numerically there
                assert re.search(r"[\" ]%s[\" ]" % re.escape(f), text), (index, f)


# ---- shell hygiene ---------------------------------------------------------------------------

def test_scripts_are_strict_and_never_trace():
    for p in [MGMT / "deploy.sh", MGMT / "lib/render.sh", MGMT / "scripts/certs.sh", MGMT / "quickwit/apply.sh",
              REPO / "scripts/geo-db-pin.sh"]:
        text = p.read_text()
        assert "set -euo pipefail" in text, p
        assert not re.search(r"^\s*set -[a-z]*x", text, flags=re.M), p
        assert os.access(p, os.X_OK), p


def test_render_requires_listed_variables(tmp_path):
    t = tmp_path / "x.tmpl"
    t.write_text("a=${ALPHA} b=${BETA} keep=$host ${lower}\n")
    env = {"PATH": os.environ["PATH"], "ALPHA": "1", "BETA": "2"}
    run = lambda *a: subprocess.run(["bash", str(REPO / "scripts/render.sh"), *a], capture_output=True, text=True, env=env)
    assert run("--vars", "ALPHA BETA", str(t), str(tmp_path / "x")).returncode == 0
    assert (tmp_path / "x").read_text() == "a=1 b=2 keep=$host ${lower}\n"
    r = run("--vars", "ALPHA", str(t), str(tmp_path / "y"))
    assert r.returncode == 1 and "unrendered" in r.stderr
    r = run("--vars", "ALPHA BETA GAMMA", str(t), str(tmp_path / "z"))
    assert r.returncode == 1 and "GAMMA is empty or unset" in r.stderr
