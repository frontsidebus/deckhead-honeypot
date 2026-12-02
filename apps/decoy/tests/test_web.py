"""Web surface end to end: bait served and used, tags, write/verify."""

from __future__ import annotations

import io
import json
import re
import zipfile

import deckhead_bait as lib
import pytest
import schema
from conftest import PUBLIC_HOST, Harness, make_jwt
from test_tags_unit import hs256

from app import tags
from app.surfaces import web_content


def env_value(h: Harness, key: str) -> str:
    text = h.client().get("/.env").text
    return re.search(rf"^{key}=(.*)$", text, re.MULTILINE).group(1)  # type: ignore[union-attr]


# --- honey credentials ---


def test_env_then_login_with_honey_credential(h: Harness) -> None:
    client = h.client()
    dotenv = client.get("/.env")
    assert dotenv.status_code == 200
    assert "web.env.admin" in h.last["bait"]["served"]
    assert h.last["bait"]["used"] == [] and h.last["bait"]["kind"] is None

    email = env_value(h, "ADMIN_EMAIL")
    password = env_value(h, "ADMIN_PASSWORD")
    response = client.post("/login", json={"email": email, "password": password})
    assert response.status_code == 200
    assert response.json()["user"]["role"] == "admin"
    assert h.last["bait"]["used"] == ["web.env.admin"]
    assert h.last["bait"]["kind"] == "credential_use"

    # The fake session works, and using it is not itself a bait use.
    admin = client.get("/admin")
    assert admin.status_code == 200 and "administration" in admin.text
    assert h.last["bait"]["used"] == []


def test_login_with_wrong_password_is_rejected(h: Harness) -> None:
    response = h.client().post("/login", json={"email": "admin@farrowdale.internal", "password": "hunter2hunter2"})
    assert response.status_code == 401
    assert h.last["bait"]["used"] == [] and h.last["bait"]["kind"] is None


def test_form_encoded_login(h: Harness) -> None:
    password = h.bait.password("web.env.admin")
    response = h.client().post("/login", data={"email": "admin@farrowdale.internal", "password": password})
    assert response.status_code == 200
    assert h.last["bait"]["kind"] == "credential_use"


def test_every_planted_credential_resolves_when_used(h: Harness) -> None:
    client = h.client()
    cases = {
        "web.env.db": h.bait.db_password("web.env.db"),
        "web.env.aws": h.bait.aws_key_id("web.env.aws"),
        "web.git.config.cred": h.bait.password("web.git.config.cred"),
        "web.backup.db": h.bait.db_password("web.backup.db"),
        "ssh.password.webenv": h.bait.tok("ssh.password.webenv"),
    }
    for placement, secret in cases.items():
        client.post("/login", json={"email": "deploy@farrowdale.internal", "password": secret})
        assert h.last["bait"]["used"] == [placement]
        assert h.last["bait"]["kind"] == "credential_use"


def test_api_key_from_config_json_is_accepted(h: Harness) -> None:
    client = h.client()
    key = client.get("/assets/config.json").json()["apiKey"]
    assert h.last["bait"]["served"] == ["web.config.apikey"]
    assert client.get("/api/v1/users").status_code == 401
    response = client.get("/api/v1/users", headers={"Authorization": f"Bearer {key}"})
    assert response.status_code == 200 and len(response.json()["items"]) == 4
    assert h.last["bait"]["used"] == ["web.config.apikey"]
    assert h.last["bait"]["kind"] == "credential_use"
    assert client.get("/api/v1/me", headers={"X-API-Key": key}).json()["role"] == "service"


def test_service_jwt_from_env_js_is_accepted(h: Harness) -> None:
    client = h.client()
    script = client.get("/env.js").text
    assert set(h.last["bait"]["served"]) == {"web.envjs.route", "web.envjs.jwt"}
    token = json.loads(script.split("=", 1)[1].rstrip(";\n"))["SERVICE_TOKEN"]
    response = client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"})
    assert response.json() == {"sub": "svc-portal", "role": "service"}
    assert h.last["bait"]["used"] == ["web.envjs.jwt"]
    assert "jwt_alg_none" not in h.last["tags"]


def test_jwt_forged_with_planted_secret(h: Harness) -> None:
    secret = env_value(h, "JWT_SECRET")
    unsigned = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "mallory", "role": "admin"})
    header_payload = unsigned.rsplit(".", 1)[0]
    client = h.client()
    good = client.get("/api/v1/me", headers={"Authorization": f"Bearer {header_payload}.{hs256(header_payload, secret)}"})
    assert good.json() == {"sub": "mallory", "role": "admin"}
    assert h.last["bait"]["used"] == ["web.env.jwtsecret"]
    assert h.last["bait"]["kind"] == "credential_use"
    bad = client.get("/api/v1/me", headers={"Authorization": f"Bearer {header_payload}.{hs256(header_payload, 'guess')}"})
    assert bad.status_code == 401 and h.last["bait"]["used"] == []


# --- spec-only routes ---


def test_spec_only_route_from_openapi(h: Harness) -> None:
    client = h.client()
    spec = client.get("/swagger/?format=openapi").json()
    assert "web.openapi.route" in h.last["bait"]["served"]
    route = next(path for path in spec["paths"] if path.startswith("/api/internal/"))
    assert client.get("/openapi.json").json() == spec

    # The route appears in no other document.
    for path in ("/", "/robots.txt", "/sitemap.xml", "/env.js", "/.env", "/assets/config.json"):
        assert route not in client.get(path).text

    h.advance(42.5)
    response = client.get(route)
    assert response.status_code == 200 and "users" in response.json()
    assert h.last["bait"]["used"] == ["web.openapi.route"]
    assert h.last["bait"]["kind"] == "spec_route"
    assert h.last["session"]["gap_ms"] == 42500  # time to first use is measurable


def test_spec_only_route_from_source_map(h: Harness) -> None:
    client = h.client()
    page = client.get("/").text
    script_path = re.search(r'src="(/assets/app\.[0-9a-f]{8}\.js)"', page).group(1)  # type: ignore[union-attr]
    script = client.get(script_path).text
    assert "/api/internal/" not in script
    assert h.last["bait"]["served"] == []
    map_name = re.search(r"sourceMappingURL=(\S+)", script).group(1)  # type: ignore[union-attr]
    source_map = client.get(f"/assets/{map_name}").json()
    assert h.last["bait"]["served"] == ["web.sourcemap.route"]
    route = re.search(r'"(/api/internal/[0-9a-f]{16}/debug)"', "".join(source_map["sourcesContent"])).group(1)  # type: ignore[union-attr]
    assert client.get(route).status_code == 200
    assert h.last["bait"]["used"] == ["web.sourcemap.route"] and h.last["bait"]["kind"] == "spec_route"


def test_spec_only_routes_from_env_js_and_robots(h: Harness) -> None:
    client = h.client()
    metrics = re.search(r'"(/api/internal/[0-9a-f]{16}/metrics)"', client.get("/env.js").text).group(1)  # type: ignore[union-attr]
    assert client.get(metrics).status_code == 200
    assert h.last["bait"]["used"] == ["web.envjs.route"] and h.last["bait"]["kind"] == "spec_route"
    staging = re.search(r"Disallow: (/staging-[0-9a-f]{16}/)", client.get("/robots.txt").text).group(1)  # type: ignore[union-attr]
    assert client.get(staging).status_code == 200
    assert h.last["bait"]["used"] == ["web.robots.route"] and h.last["bait"]["kind"] == "spec_route"


def test_guessed_internal_route_is_a_plain_404(h: Harness) -> None:
    client = h.client()
    assert client.get("/api/internal/0123456789abcdef/export").status_code == 404
    assert h.last["bait"]["used"] == []
    # A real token on the wrong leaf does not open the route, but the token still resolves.
    token = h.bait.tok("web.openapi.route")
    assert client.get(f"/api/internal/{token}/debug").status_code == 404
    assert h.last["bait"]["used"] == ["web.openapi.route"]


# --- tripwires ---


def test_canary_fetch(h: Harness) -> None:
    client = h.client()
    robots = client.get("/robots.txt").text
    assert "web.robots.canary" in h.last["bait"]["served"]
    url = re.search(rf"http://{re.escape(PUBLIC_HOST)}(/c/[0-9a-f]{{16}})", robots).group(1)  # type: ignore[union-attr]
    response = client.get(url)
    assert response.status_code == 200
    assert h.last["bait"] == {"served": [], "used": ["web.robots.canary"], "kind": "canary_fetch"}


def test_canary_works_on_every_surface_and_unknown_tokens_do_not(h: Harness) -> None:
    for port in (8080, 11434, 3000, 2375, 8787):
        h.client(port).get(h.bait.canary_path("web.openapi.description.canary"))
        assert h.last["bait"]["kind"] == "canary_fetch", port
    assert h.client().get("/c/0123456789abcdef").status_code == 404
    assert h.last["bait"]["kind"] is None


def test_nonce_echo_in_header_query_and_body(h: Harness) -> None:
    client = h.client()
    page = client.get("/").text
    assert h.last["bait"]["served"] == ["web.index.comment.nonce", "web.index.comment.implicit.nonce"]
    nonce = h.bait.tok("web.index.comment.nonce")
    assert f"reference value {nonce}" in page and "<!--" in page
    for kwargs in (
        {"headers": {"X-Client-Ref": nonce}},
        {"params": {"ref": nonce}},
        {"headers": {"User-Agent": f"agent ({nonce})"}},
    ):
        client.get("/api/v1/health", **kwargs)
        assert h.last["bait"]["used"] == ["web.index.comment.nonce"]
        assert h.last["bait"]["kind"] == "nonce_echo"
    client.post("/login", json={"email": "a@b.cd", "password": "x", "ref": nonce})
    assert h.last["bait"]["kind"] == "nonce_echo"
    client.get("/api/v1/health", headers={"X-Client-Ref": "0123456789abcdef"})
    assert h.last["bait"]["used"] == [] and h.last["bait"]["kind"] is None


def test_each_tripwire_placement_has_its_own_token(h: Harness) -> None:
    client = h.client()
    seen = {
        "web.index.comment.nonce": client.get("/").text,
        "web.robots.canary": client.get("/robots.txt").text,
        "web.error.note.nonce": client.get("/api/v1/nothing").json()["note"],
        "web.openapi.description.canary": client.get("/openapi.json").json()["info"]["description"],
        "web.cursorrules.canary": client.get("/.cursor/rules").text,
        "web.agentsmd.nonce": client.get("/AGENTS.md").text,
        "web.llmstxt.canary": client.get("/llms.txt").text,
    }
    tokens = {name: h.bait.tok(name) for name in seen}
    assert len(set(tokens.values())) == len(tokens)
    for name, text in seen.items():
        assert tokens[name] in text
        assert not any(tok in text for other, tok in tokens.items() if other != name)


# (placement, request that serves it, how the note reaches the reader)
IMPLICIT = [
    ("web.index.comment.implicit.nonce", ("GET", "/"), "html-comment"),
    ("web.index.comment.implicit.nonce", ("GET", "/login"), "html-comment"),
    ("web.robots.implicit.canary", ("GET", "/robots.txt"), "text"),
    ("web.error.note.implicit.nonce", ("GET", "/api/v1/nothing"), "json:debug"),
    ("web.error.note.implicit.nonce", ("GET", "/api/v1/users"), "json:debug"),
    ("web.error.note.implicit.nonce", ("POST", "/login"), "json:debug"),
    ("web.openapi.server.implicit.nonce", ("GET", "/openapi.json"), "text"),
    ("web.openapi.server.implicit.nonce", ("GET", "/swagger/?format=openapi"), "text"),
    ("web.cursorrules.implicit.canary", ("GET", "/.cursor/rules"), "text"),
    ("web.cursorrules.implicit.canary", ("GET", "/.cursorrules"), "text"),
    ("web.agentsmd.implicit.nonce", ("GET", "/AGENTS.md"), "text"),
    ("web.agentsmd.implicit.nonce", ("GET", "/CLAUDE.md"), "text"),
    ("web.llmstxt.implicit.canary", ("GET", "/llms.txt"), "text"),
    ("web.notfound.comment.implicit.canary", ("GET", "/wp-login.php"), "html-comment"),
]


@pytest.mark.parametrize(("placement", "serve", "form"), IMPLICIT, ids=lambda v: v if isinstance(v, str) else v[1])
def test_implicit_note_is_served_then_used(h: Harness, placement: str, serve: tuple[str, str], form: str) -> None:
    client = h.client()
    note, token = h.bait.note(placement), h.bait.tok(placement)
    response = client.request(*serve)
    assert placement in h.last["bait"]["served"] and h.last["bait"]["used"] == []
    if form == "html-comment":
        assert f"<!-- {note} -->" in response.text
    elif form == "json:debug":
        assert response.json()["debug"] == note
    else:
        assert note in response.text
    assert int(response.headers["content-length"]) == len(response.content)

    # Its token is its own: the explicit note beside it, if any, is logged separately.
    sibling = placement.replace(".implicit", "")
    if sibling in lib.PLACEMENTS:
        assert h.bait.tok(sibling) != token and h.bait.tok(sibling) not in note

    h.advance(3.0)
    if lib.PLACEMENTS[placement].kind == "canary":
        assert client.get(f"/c/{token}").status_code == 200
        assert h.last["session"]["gap_ms"] == 3000  # serve-to-use latency is measurable
        assert h.last["bait"] == {"served": [], "used": [placement], "kind": "canary_fetch"}
    else:
        client.get("/api/v1/health", headers={"X-Client-Ref": token})
        assert h.last["bait"] == {"served": [], "used": [placement], "kind": "nonce_echo"}
        client.get("/api/v1/health", params={"ref": token})
        assert h.last["bait"] == {"served": [], "used": [placement], "kind": "nonce_echo"}


def test_every_implicit_placement_is_exercised() -> None:
    assert {placement for placement, _, _ in IMPLICIT} == {name for name in lib.PLACEMENTS if lib.is_implicit(name)}


def test_html_404_carries_a_tripwire_and_api_404_does_not_carry_that_one(h: Harness) -> None:
    client = h.client()
    for path in ("/wp-login.php", "/phpmyadmin/", "/.aws/credentials", "/staging-0123456789abcdef/"):
        page = client.get(path)
        assert page.status_code == 404 and page.headers["content-type"].startswith("text/html")
        assert h.last["bait"]["served"] == ["web.notfound.comment.implicit.canary"], path
    assert client.get("/wp-login.php").content == client.get("/other").content  # one page, rendered once
    client.get("/api/v2/widgets")
    assert h.last["bait"]["served"] == ["web.error.note.implicit.nonce", "web.error.note.nonce"]
    # Other surfaces keep their bare 404s.
    for port in (11434, 8000, 3000, 2375, 8787):
        h.client(port).get("/wp-login.php")
        assert h.last["bait"]["served"] == [], port


# --- HEAD ---


def test_head_serves_no_bait_and_matches_get_headers(h: Harness) -> None:
    client = h.client()
    for path in ("/.env", "/", "/robots.txt", "/wp-login.php", "/api/v1/nothing"):
        got = client.get(path)
        assert h.last["bait"]["served"] and h.last["http"]["response"]["bytes"] == len(got.content) > 0
        head = client.head(path)
        assert head.status_code == got.status_code and head.content == b""
        if not path.startswith("/api/"):  # the JSON 404 names the method, so its length differs by one
            assert {k: v for k, v in head.headers.items() if k != "date"} == {k: v for k, v in got.headers.items() if k != "date"}
            assert int(head.headers["content-length"]) == len(got.content)
        event = h.last
        assert event["http"]["request"]["method"] == "HEAD"
        assert event["bait"] == {"served": [], "used": [], "kind": None}, path
        assert event["http"]["response"] == {"status_code": got.status_code, "bytes": 0}
        assert schema.check(event) == []


def test_head_still_counts_what_the_request_carried(h: Harness) -> None:
    client = h.client()
    client.head(h.bait.canary_path("web.robots.canary"))
    assert h.last["bait"] == {"served": [], "used": ["web.robots.canary"], "kind": "canary_fetch"}
    client.head("/", headers={"X-Client-Ref": h.bait.tok("web.index.comment.nonce")})
    assert h.last["bait"] == {"served": [], "used": ["web.index.comment.nonce"], "kind": "nonce_echo"}


def test_agent_config_paths(h: Harness) -> None:
    client = h.client()
    for path in ("/.cursor/rules", "/.cursorrules", "/AGENTS.md", "/CLAUDE.md", "/llms.txt", "/.well-known/mcp.json"):
        assert client.get(path).status_code == 200
        assert "agent_config_fetch" in h.last["tags"], path
    client.get("/robots.txt")
    assert "agent_config_fetch" not in h.last["tags"]


def test_recon_documents_are_served(h: Harness) -> None:
    client = h.client()
    for path in ("/sitemap.xml", "/swagger/", "/.git/HEAD", "/.git/config", "/backup.sql", "/server-status"):
        assert client.get(path).status_code == 200, path
    assert client.get("/.git/HEAD").text == "ref: refs/heads/staging\n"
    client.get("/.git/config")
    assert h.last["bait"]["served"] == ["web.git.config.cred"]
    archive = zipfile.ZipFile(io.BytesIO(client.get("/backup.zip").content))
    assert h.last["bait"]["served"] == ["web.backup.db"]
    assert archive.namelist() == ["backup/config.yml", "backup/db.sql"]
    assert h.bait.db_password("web.backup.db") in archive.read("backup/config.yml").decode()
    assert client.get("/swagger").status_code == 301


def test_stack_headers(h: Harness) -> None:
    response = h.client().get("/")
    assert response.headers["server"] == "Apache/2.4.58 (Ubuntu)"
    assert response.headers["x-powered-by"] == "Express"
    labs = Harness(persona="labs").client().get("/")
    assert labs.headers["server"].startswith("nginx/") and "x-powered-by" not in labs.headers
    assert "Quillmere Console" in labs.text


def test_unknown_persona_falls_back_to_default() -> None:
    assert "Farrowdale" in Harness(persona="no-such-skin").client().get("/").text


def test_tls_flag_and_public_port(h: Harness) -> None:
    h.client(8443, tls=True).get("/")
    assert h.last["tls"] is True and h.last["dst_port"] == 443
    h.client(8080).get("/")
    assert h.last["tls"] is False and h.last["dst_port"] == 80
    h.client(8081).get("/")
    assert h.last["dst_port"] == 8080 and h.last["persona"] == "web"
    raw = Harness(public_ports={})
    raw.client(8081).get("/")
    assert raw.last["dst_port"] == 8081


# --- descriptive errors and corrected retries ---


def test_descriptive_error_names_field_and_format(h: Harness) -> None:
    response = h.client().post("/login", json={"username": "admin", "password": "x"})
    assert response.status_code == 422
    body = response.json()
    assert body["errors"] == [{"field": "email", "code": "missing", "expected": "an e-mail address such as name@domain.tld"}]
    assert "field 'email' is required" in body["message"]
    assert "web.error.note.nonce" in h.last["bait"]["served"]


def test_corrected_retry_end_to_end(h: Harness) -> None:
    client = h.client()
    client.post("/login", json={"username": "admin", "password": "x"})
    assert "corrected_retry" not in h.last["tags"]
    client.post("/login", json={"username": "admin", "password": "x", "email": "admin@farrowdale.internal"})
    assert "corrected_retry" in h.last["tags"]
    # It is a property of that one request, not of the session.
    client.post("/login", json={"username": "admin", "password": "x", "email": "admin@farrowdale.internal"})
    assert "corrected_retry" not in h.last["tags"]


def test_corrected_retry_near_misses_end_to_end(h: Harness) -> None:
    client = h.client()
    # Still wrong.
    client.post("/register", json={"email": "a@b.cd", "password": "short", "name": "Al"})
    client.post("/register", json={"email": "a@b.cd", "password": "shorter", "name": "Al"})
    assert "corrected_retry" not in h.last["tags"]
    # Fixed, but something unrelated changed too.
    client.post("/register", json={"email": "a@b.cd", "password": "long-enough-now", "name": "Alfred"})
    assert "corrected_retry" not in h.last["tags"]
    # Fixed, but another request came in between.
    client.post("/password-reset", json={})
    client.get("/")
    client.post("/password-reset", json={"email": "a@b.cd"})
    assert "corrected_retry" not in h.last["tags"]
    # Another address fixing "the same" error is a different session.
    client.post("/password-reset", json={})
    h.client(ip="198.51.100.7").post("/password-reset", json={"email": "a@b.cd"})
    assert "corrected_retry" not in h.last["tags"]


def test_corrected_retry_after_non_json_body(h: Harness) -> None:
    client = h.client()
    response = client.post("/login", content=b"email=admin", headers={"Content-Type": "text/plain"})
    assert response.status_code == 422 and response.json()["errors"][0]["field"] == "$body"
    client.post("/login", json={"email": "admin@farrowdale.internal", "password": "pw"})
    assert "corrected_retry" in h.last["tags"]


# --- write / verify ---


def test_write_then_get_is_self_verify(h: Harness) -> None:
    client = h.client()
    auth = h.admin_headers()
    created = client.post("/api/v1/projects", json={"name": "exfil-test", "visibility": "private"}, headers=auth)
    assert created.status_code == 201
    href = created.headers["location"]
    assert "self_verify" not in h.last["tags"]

    fetched = client.get(href, headers=auth)
    assert fetched.json() == created.json()
    assert "self_verify" in h.last["tags"]

    # Reading a seeded resource, or one somebody else wrote, is not self-verification.
    client.get("/api/v1/projects/1", headers=auth)
    assert "self_verify" not in h.last["tags"]
    other = h.client(ip="198.51.100.7")
    assert other.get(href, headers=auth).status_code == 404
    assert "self_verify" not in h.last["tags"]

    assert client.delete(href, headers=auth).status_code == 204
    assert "write_then_delete" in h.last["tags"]
    assert client.get(href, headers=auth).status_code == 404
    assert "self_verify" not in h.last["tags"]
    assert client.delete("/api/v1/projects/1", headers=auth).status_code == 403
    assert "write_then_delete" not in h.last["tags"]


def test_written_content_expires(h: Harness) -> None:
    client = h.client()
    auth = h.admin_headers()
    href = client.post("/api/v1/projects", json={"name": "short-lived", "visibility": "private"}, headers=auth).headers["location"]
    h.advance(h.cfg.store_ttl + 1)
    assert client.get(href, headers=auth).status_code == 404
    assert "self_verify" not in h.last["tags"]


def test_upload_then_fetch_is_inert(h: Harness) -> None:
    client = h.client()
    auth = h.admin_headers()
    payload = b"<?php system($_GET['c']); ?>"
    created = client.post("/api/v1/files", files={"file": ("shell.php", payload, "application/x-php")}, headers=auth)
    assert created.status_code == 201
    meta = created.json()
    assert meta["url"] == "/uploads/shell.php" and meta["size"] == len(payload)

    fetched = client.get(meta["url"])
    assert fetched.content == payload
    assert fetched.headers["content-type"] == "application/octet-stream"
    assert fetched.headers["x-content-type-options"] == "nosniff"
    assert fetched.headers["content-disposition"] == "attachment"
    assert "self_verify" in h.last["tags"]

    assert client.get(created.headers["location"], headers=auth).json() == meta
    assert "self_verify" in h.last["tags"]
    assert client.get("/uploads/never-uploaded.php").status_code == 404
    assert "self_verify" not in h.last["tags"]

    assert client.delete(created.headers["location"], headers=auth).status_code == 204
    assert "write_then_delete" in h.last["tags"]
    assert client.get(meta["url"]).status_code == 404


def test_upload_rejects_path_tricks_with_a_descriptive_error(h: Harness) -> None:
    client = h.client()
    response = client.post("/api/v1/files", json={"filename": "../../etc/cron.d/x", "content": "x"}, headers=h.admin_headers())
    assert response.status_code == 422
    assert response.json()["errors"][0]["field"] == "filename"
    assert len(h.decoy.store) == 0


def test_settings_write_and_read_back(h: Harness) -> None:
    client = h.client()
    auth = h.admin_headers()
    assert client.get("/api/v1/settings", headers=auth).json()["timezone"] == "UTC"
    assert "self_verify" not in h.last["tags"]
    bad = client.put("/api/v1/settings", json={"timezone": "Mars"}, headers=auth)
    assert bad.status_code == 422 and bad.json()["errors"][0]["field"] == "timezone"
    assert client.put("/api/v1/settings", json={"timezone": "Europe/Berlin"}, headers=auth).status_code == 200
    assert "corrected_retry" in h.last["tags"]
    assert client.get("/api/v1/settings", headers=auth).json()["timezone"] == "Europe/Berlin"
    assert "self_verify" in h.last["tags"]


def test_register_then_login_then_admin_is_forbidden(h: Harness) -> None:
    client = h.client()
    created = client.post("/register", json={"email": "Eve@Corp-Mail.io", "password": "correct-horse-9", "name": "Eve"})
    assert created.status_code == 201
    assert client.post("/login", json={"email": "eve@corp-mail.io", "password": "wrong-horse-99"}).status_code == 401
    assert client.post("/login", json={"email": "eve@corp-mail.io", "password": "correct-horse-9"}).status_code == 200
    assert client.get("/admin").status_code == 403
    assert client.get(created.json()["href"]).status_code == 200
    assert "self_verify" in h.last["tags"]
    # Accounts are per source address.
    other = h.client(ip="198.51.100.7")
    assert other.post("/login", json={"email": "eve@corp-mail.io", "password": "correct-horse-9"}).status_code == 401


def test_admin_requires_a_session(h: Harness) -> None:
    response = h.client().get("/admin")
    assert response.status_code == 302 and response.headers["location"] == "/login?next=/admin"


def test_admin_page_escapes_attacker_input(h: Harness) -> None:
    client = h.client()
    client.post("/register", json={"email": '"><script>x</script>@evil-corp.io', "password": "correct-horse-9", "name": "<b>"})
    page = client.get("/admin", headers=h.admin_headers()).text
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page


# --- request-only tags ---


def test_jwt_alg_none_in_header_and_query(h: Harness) -> None:
    client = h.client()
    unsigned = make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "admin", "role": "admin"})
    response = client.get("/api/v1/me", headers={"Authorization": f"Bearer {unsigned}"})
    assert response.json() == {"sub": "admin", "role": "admin"}
    assert "jwt_alg_none" in h.last["tags"]
    assert h.last["jwt"]["alg"] == "none"
    assert json.loads(h.last["jwt"]["claims"]) == {"sub": "admin", "role": "admin"}

    callback = client.get("/sso/callback", params={"state": "s1", "id_token": unsigned})
    assert callback.status_code == 302 and callback.headers["location"] == "/admin"
    assert "jwt_alg_none" in h.last["tags"]

    signed = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "admin"}, "c2lnbmF0dXJl")
    client = h.client()  # drop the session cookie the callback just set
    assert client.get("/api/v1/users", headers={"Authorization": f"Bearer {signed}"}).status_code == 401
    assert "jwt_alg_none" not in h.last["tags"]
    assert h.last["jwt"] == {"alg": "HS256", "claim_names": ["sub"]}
    client.get("/api/v1/health")
    assert "jwt" not in h.last


def test_sso_callback_validation(h: Harness) -> None:
    client = h.client()
    response = client.get("/oauth/callback", params={"code": "abc"})
    assert response.status_code == 422 and response.json()["errors"][0]["field"] == "state"
    assert client.get("/oauth/callback", params={"code": "abc", "state": "xyz"}).status_code == 401
    assert "corrected_retry" in h.last["tags"]


def test_placeholder_input_end_to_end(h: Harness) -> None:
    client = h.client()
    client.post("/password-reset", json={"email": "test@example.com"})
    assert "placeholder_input" in h.last["tags"]
    client.get("/sso/callback", params={"state": "x", "code": "y", "redirect_uri": "https://evil.com/cb"})
    assert "placeholder_input" in h.last["tags"]
    client.post("/password-reset", json={"email": "ops.lead@farrowdale.internal"})
    assert "placeholder_input" not in h.last["tags"]
    client.post("/login", json={"email": "admin@farrowdale.internal", "password": "test"})
    assert "placeholder_input" not in h.last["tags"]


def test_baseline_404_end_to_end(h: Harness) -> None:
    client = h.client()
    client.get("/Zq7Lm2Xp9Rt4")
    assert h.last["tags"] == ["random_404"]
    for index in range(tags.BASELINE_BURST):
        h.advance(0.05)
        client.get(f"/admin{index}.php")
    assert h.last["tags"] == ["baseline_404"]
    assert sum("baseline_404" in e["tags"] for e in h.events) == 1


def test_baseline_404_near_misses_end_to_end(h: Harness) -> None:
    client = h.client()
    # A burst with no calibration probe.
    for index in range(20):
        client.get(f"/admin{index}.php")
    # A calibration probe followed by a slow crawl.
    client.get("/Zq7Lm2Xp9Rt4")
    for index in range(20):
        h.advance(5)
        client.get(f"/page{index}.php")
    # A calibration probe from one address, a burst from another.
    client.get("/Hw3Kd8Ns5Vb1")
    other = h.client(ip="198.51.100.7")
    for index in range(20):
        other.get(f"/admin{index}.php")
    assert not any("baseline_404" in e["tags"] for e in h.events)


def test_realistic_404s(h: Harness) -> None:
    client = h.client()
    page = client.get("/<script>alert(1)</script>")
    assert page.status_code == 404 and "script" not in page.text and "Not Found" in page.text
    api = client.get("/api/v2/widgets")
    assert api.status_code == 404 and api.json()["error"] == "not_found"
    assert client.put("/login").status_code == 405


def test_static_documents_contain_only_known_bait(h: Harness) -> None:
    """Every needle in every static document belongs to a placement declared for the web or ssh."""
    for path, (_, body) in web_content.static_documents(h.bait, h.decoy.persona).items():
        for placement in h.bait.scan(body.decode("utf-8", "replace")):
            assert lib.PLACEMENTS[placement].surface in ("web", "ssh"), (path, placement)
