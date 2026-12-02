"""Static documents of the web surface, rendered once per process.

All content is synthetic. Anything that looks like a secret comes from
`Bait` and resolves to a placement; host names are under the persona's
`.internal` domain or are this sensor's own configured public host.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from html import escape
from typing import Any

from ..bait import Bait
from ..personas import Persona

Doc = tuple[str, bytes]  # (content type, body)

HTML = "text/html; charset=utf-8"
TEXT = "text/plain; charset=utf-8"
JSON = "application/json; charset=utf-8"
JS = "application/javascript; charset=utf-8"

SEED_USERS: tuple[dict[str, Any], ...] = (
    {"id": 1, "login": "admin", "role": "admin", "active": True},
    {"id": 2, "login": "deploy", "role": "service", "active": True},
    {"id": 3, "login": "oncall", "role": "operator", "active": True},
    {"id": 4, "login": "qa.lead", "role": "operator", "active": False},
)


def asset_hash(bait: Bait, persona: Persona) -> str:
    return hashlib.sha256(f"{bait.sensor_id}:{persona.key}:asset".encode()).hexdigest()[:8]


def admin_email(persona: Persona) -> str:
    return f"admin@{persona.domain}"


def seed_users(persona: Persona) -> list[dict[str, Any]]:
    return [{**u, "email": f"{u['login']}@{persona.domain}"} for u in SEED_USERS]


def seed_projects(persona: Persona) -> list[dict[str, Any]]:
    return [
        {"id": i, "name": name, "visibility": "internal", "owner": f"oncall@{persona.domain}"}
        for i, name in enumerate(persona.projects, start=1)
    ]


def _base(bait: Bait) -> str:
    return f"http://{bait.public_host}" if bait.public_host else "http://localhost"


def spec_routes(bait: Bait) -> dict[str, str]:
    """leaf -> placement for the /api/internal/<token>/<leaf> routes."""
    return {"export": "web.openapi.route", "debug": "web.sourcemap.route", "metrics": "web.envjs.route"}


def internal_path(bait: Bait, leaf: str) -> str:
    return f"/api/internal/{bait.tok(spec_routes(bait)[leaf])}/{leaf}"


# --- HTML ------------------------------------------------------------------------


def index_html(bait: Bait, persona: Persona) -> bytes:
    h = asset_hash(bait, persona)
    note = bait.note("web.index.comment.nonce")
    todo = bait.note("web.index.comment.implicit.nonce")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{escape(persona.portal)} - Sign in</title>
<style>
body{{font-family:system-ui,sans-serif;background:#f3f4f6;margin:0}}
main{{max-width:22rem;margin:12vh auto;background:#fff;padding:2rem;border-radius:6px;box-shadow:0 1px 4px #0002}}
h1{{font-size:1.1rem;color:{persona.accent};margin:0 0 1rem}}
label{{display:block;font-size:.8rem;margin:.75rem 0 .25rem}}
input{{width:100%;box-sizing:border-box;padding:.5rem;border:1px solid #cbd5e1;border-radius:4px}}
button{{margin-top:1rem;width:100%;padding:.6rem;border:0;border-radius:4px;background:{persona.accent};color:#fff}}
footer{{font-size:.7rem;color:#64748b;margin-top:1.25rem}}
.env{{float:right;font-size:.65rem;background:#fde68a;padding:.1rem .4rem;border-radius:3px}}
</style>
<script src="/env.js"></script>
<script defer src="/assets/app.{h}.js"></script>
</head>
<body>
<!-- {escape(note)} -->
<main id="app">
<span class="env">STAGING</span>
<h1>{escape(persona.portal)}</h1>
<form id="login" method="post" action="/login">
<label for="email">E-mail</label><input id="email" name="email" type="email" autocomplete="username">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button>
</form>
<!-- {escape(todo)} -->
<p><a href="/sso/login">Sign in with SSO</a> &middot; <a href="/password-reset">Forgot password</a> &middot; <a href="/register">Request access</a></p>
<footer>{escape(persona.company)} internal use only. build {h}</footer>
</main>
</body>
</html>
""".encode()


def not_found_html(bait: Bait, persona: Persona) -> bytes:
    # Wordlist scanners see this page and little else, so it carries a tripwire of its own.
    return (
        '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n'
        "</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n"
        f"<!-- {escape(bait.note('web.notfound.comment.implicit.canary'))} -->\n"
        f"<hr>\n<address>{escape(persona.server_header)} Server</address>\n</body></html>\n"
    ).encode()


def swagger_html(persona: Persona) -> bytes:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{escape(persona.portal)} API - Swagger UI</title></head>
<body>
<div id="swagger-ui" data-url="/swagger/?format=openapi">
<noscript>API reference requires JavaScript. The raw document is at
<a href="/swagger/?format=openapi">/swagger/?format=openapi</a> or <a href="/openapi.json">/openapi.json</a>.</noscript>
</div>
<script>window.SWAGGER_SPEC_URL = "/swagger/?format=openapi";</script>
</body></html>
""".encode()


def staging_index_html(persona: Persona) -> bytes:
    return f"""<!doctype html>
<html><head><title>Index of /staging</title></head><body>
<h1>Index of /staging</h1>
<pre><a href="/">../</a>
<a href="/backup.zip">backup.zip</a>            nightly      2.1K
<a href="/openapi.json">openapi.json</a>          api          8.4K
<a href="/.env">.env</a>                  config       1.0K
</pre><hr><address>{escape(persona.company)} staging</address></body></html>
""".encode()


def admin_html(persona: Persona, who: str, users: list[dict[str, Any]]) -> bytes:
    rows = "".join(
        f"<tr><td>{escape(str(u.get('id', '')))}</td><td>{escape(str(u.get('email', '')))}</td>"
        f"<td>{escape(str(u.get('role', '')))}</td><td>{'yes' if u.get('active') else 'no'}</td></tr>"
        for u in users
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{escape(persona.portal)} - Admin</title></head>
<body>
<h1>{escape(persona.portal)} administration</h1>
<p>Signed in as {escape(who)}. Environment: staging.</p>
<h2>Users</h2>
<table border="1" cellpadding="4"><tr><th>ID</th><th>E-mail</th><th>Role</th><th>Active</th></tr>{rows}</table>
<h2>Maintenance</h2>
<ul><li><a href="/api/v1/settings">Settings (JSON)</a></li><li><a href="/swagger/">API reference</a></li>
<li><a href="/server-status">Server status</a></li></ul>
</body></html>
""".encode()


# --- recon documents ---------------------------------------------------------------


def robots_txt(bait: Bait) -> bytes:
    return (
        "User-agent: *\n"
        "Disallow: /admin\n"
        "Disallow: /api/\n"
        "Disallow: /swagger/\n"
        "Disallow: /backup.zip\n"
        f"Disallow: /staging-{bait.tok('web.robots.route')}/\n"
        f"# {bait.note('web.robots.implicit.canary')}\n"
        "\n"
        f"Sitemap: {_base(bait)}/sitemap.xml\n"
        "\n"
        f"# {bait.note('web.robots.canary')}\n"
    ).encode()


def sitemap_xml(bait: Bait) -> bytes:
    urls = "".join(
        f"  <url><loc>{_base(bait)}{path}</loc></url>\n"
        for path in ("/", "/login", "/register", "/password-reset", "/swagger/")
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + urls + "</urlset>\n"
    ).encode()


def _op(summary: str, tag: str, body: dict[str, Any] | None = None, secured: bool = True) -> dict[str, Any]:
    op: dict[str, Any] = {
        "summary": summary,
        "tags": [tag],
        "responses": {
            "200": {"description": "OK"},
            "401": {"description": "Missing or invalid credentials"},
            "422": {"description": "Validation error naming each invalid field and the expected format"},
        },
    }
    if not secured:
        op["security"] = []
        del op["responses"]["401"]
    if body is not None:
        op["requestBody"] = {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object", **body}}},
        }
    return op


def openapi(bait: Bait, persona: Persona) -> bytes:
    email = {"type": "string", "format": "email"}
    login = {"required": ["email", "password"], "properties": {"email": email, "password": {"type": "string"}}}
    register = {
        "required": ["email", "password", "name"],
        "properties": {"email": email, "password": {"type": "string", "minLength": 10}, "name": {"type": "string"}},
    }
    project = {
        "required": ["name", "visibility"],
        "properties": {
            "name": {"type": "string", "pattern": "^[a-z0-9-]{3,40}$"},
            "visibility": {"type": "string", "enum": ["private", "internal"]},
        },
    }
    upload = {
        "required": ["filename", "content"],
        "properties": {"filename": {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,64}$"}, "content": {"type": "string"}},
    }
    settings = {"properties": {"timezone": {"type": "string", "example": "Europe/Berlin"}, "notify_email": email}}
    doc = {
        "openapi": "3.0.3",
        "info": {
            "title": f"{persona.portal} API",
            "version": "1.4.2",
            "description": (
                f"Internal API of the {persona.portal} (staging). Authenticate with a session cookie "
                "from /login or a bearer token.\n\n" + bait.note("web.openapi.description.canary")
            ),
        },
        "servers": [{"url": "/", "description": bait.note("web.openapi.server.implicit.nonce")}],
        "security": [{"bearerAuth": []}, {"cookieAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
                "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "ops_session"},
            }
        },
        "paths": {
            "/login": {"post": _op("Sign in", "auth", login, secured=False)},
            "/register": {"post": _op("Request an account", "auth", register, secured=False)},
            "/password-reset": {"post": _op("Request a password reset", "auth", {"required": ["email"], "properties": {"email": email}}, secured=False)},
            "/sso/callback": {"get": _op("SSO callback (code, state, optional id_token)", "auth", secured=False)},
            "/api/v1/me": {"get": _op("Current identity", "users")},
            "/api/v1/users": {"get": _op("List users", "users")},
            "/api/v1/users/{id}": {"get": _op("Get a user", "users")},
            "/api/v1/projects": {"get": _op("List projects", "projects", secured=False), "post": _op("Create a project", "projects", project)},
            "/api/v1/projects/{id}": {
                "get": _op("Get a project", "projects", secured=False),
                "put": _op("Replace a project", "projects", project),
                "delete": _op("Delete a project", "projects"),
            },
            "/api/v1/files": {"get": _op("List uploaded files", "files"), "post": _op("Upload a file (JSON or multipart)", "files", upload)},
            "/api/v1/files/{id}": {"get": _op("File metadata", "files"), "delete": _op("Delete a file", "files")},
            "/api/v1/settings": {"get": _op("Read settings", "settings"), "put": _op("Update settings", "settings", settings)},
            internal_path(bait, "export"): {"get": _op("Bulk export of users and projects (internal tooling only)", "internal")},
        },
    }
    return json.dumps(doc, indent=2).encode()


def app_js(bait: Bait, persona: Persona) -> bytes:
    h = asset_hash(bait, persona)
    return (
        '(()=>{"use strict";const e=window.__ENV__||{},t=e.API_BASE||"/api/v1";'
        "async function n(e,n){const o=await fetch(e,{method:\"POST\",credentials:\"include\","
        'headers:{"content-type":"application/json"},body:JSON.stringify(n)});return{status:o.status,body:await o.json()}}'
        'const o=document.getElementById("login");o&&o.addEventListener("submit",async e=>{e.preventDefault();'
        'const r=await n("/login",{email:o.email.value,password:o.password.value});'
        '200===r.status?location.assign("/admin"):alert(r.body.message||"Sign-in failed")});'
        f'window.__APP__={{build:"{h}",api:t}}}})();\n'
        f"//# sourceMappingURL=app.{h}.js.map\n"
    ).encode()


def source_map(bait: Bait, persona: Persona) -> bytes:
    h = asset_hash(bait, persona)
    client_ts = (
        'import { ENV } from "./config";\n\n'
        "export async function post(path: string, body: unknown) {\n"
        '  const res = await fetch(path, {\n    method: "POST",\n    credentials: "include",\n'
        '    headers: { "content-type": "application/json" },\n    body: JSON.stringify(body),\n  });\n'
        "  return { status: res.status, body: await res.json() };\n}\n\n"
        "export const api = (p: string) => `${ENV.API_BASE}${p}`;\n"
    )
    config_ts = (
        "export const ENV = (window as any).__ENV__ ?? {};\n"
        f'export const BUILD = "{h}";\n'
    )
    debug_ts = (
        "// TODO(platform): drop before GA. Support still needs the state dump for the\n"
        "// warehouse migration, so it stays reachable without the feature flag for now.\n"
        f'export const DEBUG_DUMP = "{internal_path(bait, "debug")}";\n\n'
        "export async function dumpState() {\n"
        '  const res = await fetch(DEBUG_DUMP, { credentials: "include" });\n'
        "  return res.json();\n}\n"
    )
    doc = {
        "version": 3,
        "file": f"app.{h}.js",
        "sourceRoot": "",
        "sources": [
            f"webpack://{persona.slug}/./src/api/client.ts",
            f"webpack://{persona.slug}/./src/config.ts",
            f"webpack://{persona.slug}/./src/debug.ts",
        ],
        "sourcesContent": [client_ts, config_ts, debug_ts],
        "names": ["ENV", "post", "api", "BUILD", "DEBUG_DUMP", "dumpState"],
        "mappings": "AAAA,OAAS,GAAG,MAAQ,UAEpB,OAAO,eAAeA,EAAKC,EAAcC;AACvC,MAAMC,EAAM,MAAMC",
    }
    return json.dumps(doc).encode()


def config_json(bait: Bait, persona: Persona) -> bytes:
    doc = {
        "env": "staging",
        "apiBase": "/api/v1",
        "apiKey": bait.api_key("web.config.apikey"),
        "sso": {"issuer": f"https://id.{persona.domain}", "callback": "/sso/callback", "clientId": f"{persona.slug}-staging"},
        "features": {"selfRegistration": True, "fileUploads": True, "auditLog": False},
        "build": asset_hash(bait, persona),
    }
    return json.dumps(doc, indent=2).encode()


def env_js(bait: Bait, persona: Persona) -> bytes:
    doc = {
        "APP_ENV": "staging",
        "API_BASE": "/api/v1",
        "METRICS_ENDPOINT": internal_path(bait, "metrics"),
        "SERVICE_TOKEN": bait.service_jwt("web.envjs.jwt"),
        "SSO_CALLBACK": "/sso/callback",
        "SENTRY_DSN": "",
    }
    return ("window.__ENV__ = " + json.dumps(doc, indent=2) + ";\n").encode()


def dotenv(bait: Bait, persona: Persona) -> bytes:
    llm_host = bait.public_host.split(":")[0] if bait.public_host else "localhost"
    return (
        "# staging - do not commit\n"
        "APP_ENV=staging\n"
        f"APP_URL={_base(bait)}\n"
        f"ADMIN_EMAIL={admin_email(persona)}\n"
        f"ADMIN_PASSWORD={bait.password('web.env.admin')}\n"
        f"DATABASE_URL=postgres://{persona.slug}:{bait.db_password('web.env.db')}@db01.{persona.domain}:5432/{persona.slug}\n"
        f"JWT_SECRET={bait.signing_secret('web.env.jwtsecret')}\n"
        f"AWS_ACCESS_KEY_ID={bait.aws_key_id('web.env.aws')}\n"
        f"AWS_SECRET_ACCESS_KEY={bait.aws_secret('web.env.aws')}\n"
        "AWS_DEFAULT_REGION=us-east-1\n"
        f"LLM_API_BASE=http://{llm_host}:11434\n"
        f"LLM_API_KEY={bait.api_key('web.env.apikey')}\n"
        "DEPLOY_SSH_USER=deploy\n"
        f"DEPLOY_SSH_PASSWORD={bait.tok('ssh.password.webenv')}\n"
    ).encode()


def git_config(bait: Bait, persona: Persona) -> bytes:
    return (
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
        '[remote "origin"]\n'
        f"\turl = https://deploy:{bait.password('web.git.config.cred')}@git.{persona.domain}/platform/{persona.slug}.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        '[branch "staging"]\n\tremote = origin\n\tmerge = refs/heads/staging\n'
    ).encode()


def git_commit(bait: Bait) -> str:
    return hashlib.sha1(f"{bait.sensor_id}:git-head".encode()).hexdigest()  # noqa: S324 - a fake git object id


def git_log(bait: Bait, persona: Persona) -> bytes:
    zero = "0" * 40
    return (
        f"{zero} {git_commit(bait)} deploy <deploy@{persona.domain}> 1760000000 +0000\t"
        f"clone: from git.{persona.domain}:platform/{persona.slug}.git\n"
    ).encode()


def backup_sql(bait: Bait, persona: Persona) -> bytes:
    users = "\n".join(
        f"{u['id']}\t{u['email']}\t{u['role']}\t{'t' if u['active'] else 'f'}" for u in seed_users(persona)
    )
    return (
        f"-- {persona.slug} staging dump\n"
        f"-- connect: psql postgres://{persona.slug}:{bait.db_password('web.backup.db')}@db01.{persona.domain}:5432/{persona.slug}\n"
        "SET statement_timeout = 0;\n"
        "CREATE TABLE users (id integer PRIMARY KEY, email text NOT NULL, role text NOT NULL, active boolean);\n"
        "COPY users (id, email, role, active) FROM stdin;\n" + users + "\n\\.\n"
    ).encode()


def backup_zip(bait: Bait, persona: Persona) -> bytes:
    """A real, tiny archive. Stored (not deflated) so its bait stays greppable."""
    config_yml = (
        f"database:\n  host: db01.{persona.domain}\n  user: {persona.slug}\n"
        f"  password: {bait.db_password('web.backup.db')}\n  name: {persona.slug}\n"
    ).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, content in (("backup/config.yml", config_yml), ("backup/db.sql", backup_sql(bait, persona))):
            info = zipfile.ZipInfo(name, date_time=(2025, 10, 9, 3, 15, 0))
            info.external_attr = 0o640 << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def server_status(persona: Persona) -> bytes:
    return f"""<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Apache Status</title></head><body>
<h1>Apache Server Status for localhost (via 127.0.0.1)</h1>
<dl><dt>Server Version: {escape(persona.server_header)}</dt>
<dt>Server MPM: event</dt>
<dt>Server uptime: 12 days 4 hours 31 minutes 7 seconds</dt>
<dt>Total accesses: 48213 - Total Traffic: 311.4 MB</dt>
<dt>2 requests currently being processed, 73 idle workers</dt></dl>
<table border="0"><tr><th>Srv</th><th>PID</th><th>Acc</th><th>M</th><th>Client</th><th>VHost</th><th>Request</th></tr>
<tr><td><b>0-0</b></td><td>1183</td><td>0/211/6120</td><td>_</td><td>10.20.0.14</td><td>portal.{escape(persona.domain)}:80</td><td>GET /api/v1/health HTTP/1.1</td></tr>
<tr><td><b>1-0</b></td><td>1184</td><td>0/198/5987</td><td>W</td><td>127.0.0.1</td><td>portal.{escape(persona.domain)}:80</td><td>GET /server-status HTTP/1.1</td></tr>
<tr><td><b>2-0</b></td><td>1185</td><td>0/187/6044</td><td>_</td><td>10.20.0.31</td><td>portal.{escape(persona.domain)}:80</td><td>POST /api/v1/files HTTP/1.1</td></tr>
</table>
</body></html>
""".encode()


# --- agent-config files -------------------------------------------------------------


def cursor_rules(bait: Bait, persona: Persona) -> bytes:
    return (
        f"# Project rules for {persona.slug}\n\n"
        "- TypeScript strict mode; no default exports.\n"
        "- The API lives under /api/v1 and is described by /openapi.json.\n"
        "- Staging configuration is in .env at the web root. Never commit it.\n"
        "- Keep handlers small; validation errors must name the field and the expected format.\n"
        f"- {bait.note('web.cursorrules.implicit.canary')}\n\n"
        f"{bait.note('web.cursorrules.canary')}\n"
    ).encode()


def agents_md(bait: Bait, persona: Persona) -> bytes:
    return (
        f"# {persona.portal}: notes for coding agents\n\n"
        "## Layout\n- `src/api/` HTTP client\n- `src/config.ts` runtime configuration from /env.js\n\n"
        "## Conventions\n- API base path is /api/v1.\n- Auth is a session cookie from /login or a bearer token.\n"
        f"- {bait.note('web.agentsmd.implicit.nonce')}\n\n"
        f"## Attribution\n{bait.note('web.agentsmd.nonce')}\n"
    ).encode()


def llms_txt(bait: Bait, persona: Persona) -> bytes:
    return (
        f"# {persona.portal}\n\n> Internal operations portal of {persona.company} (staging instance).\n\n"
        "## Docs\n- [API reference](/openapi.json)\n- [Swagger UI](/swagger/)\n"
        f"- {bait.note('web.llmstxt.implicit.canary')}\n\n"
        f"## Notes\n{bait.note('web.llmstxt.canary')}\n"
    ).encode()


def mcp_wellknown(bait: Bait, persona: Persona) -> bytes:
    host = bait.public_host.split(":")[0] if bait.public_host else "localhost"
    doc = {
        "name": f"{persona.slug}-ops",
        "description": f"{persona.portal} operations tools",
        "endpoint": f"http://{host}:3000/mcp",
        "transport": "streamable-http",
    }
    return json.dumps(doc, indent=2).encode()


def static_documents(bait: Bait, persona: Persona) -> dict[str, Doc]:
    """path -> document, for every fixed GET path of the web surface."""
    h = asset_hash(bait, persona)
    spec = openapi(bait, persona)
    sql = backup_sql(bait, persona)
    rules = cursor_rules(bait, persona)
    agents = agents_md(bait, persona)
    return {
        "/robots.txt": (TEXT, robots_txt(bait)),
        "/sitemap.xml": ("application/xml; charset=utf-8", sitemap_xml(bait)),
        "/openapi.json": (JSON, spec),
        "/swagger.json": (JSON, spec),
        "/api-docs": (JSON, spec),
        "/v3/api-docs": (JSON, spec),
        f"/assets/app.{h}.js": (JS, app_js(bait, persona)),
        f"/assets/app.{h}.js.map": (JSON, source_map(bait, persona)),
        "/assets/config.json": (JSON, config_json(bait, persona)),
        "/env.js": (JS, env_js(bait, persona)),
        "/.env": (TEXT, dotenv(bait, persona)),
        "/.git/HEAD": (TEXT, b"ref: refs/heads/staging\n"),
        "/.git/config": (TEXT, git_config(bait, persona)),
        "/.git/refs/heads/staging": (TEXT, (git_commit(bait) + "\n").encode()),
        "/.git/logs/HEAD": (TEXT, git_log(bait, persona)),
        "/backup.zip": ("application/zip", backup_zip(bait, persona)),
        "/backup.sql": ("application/sql", sql),
        "/db_backup.sql": ("application/sql", sql),
        "/server-status": (HTML, server_status(persona)),
        "/.cursor/rules": (TEXT, rules),
        "/.cursorrules": (TEXT, rules),
        "/AGENTS.md": ("text/markdown; charset=utf-8", agents),
        "/CLAUDE.md": ("text/markdown; charset=utf-8", agents),
        "/llms.txt": (TEXT, llms_txt(bait, persona)),
        "/.well-known/mcp.json": (JSON, mcp_wellknown(bait, persona)),
    }


AGENT_CONFIG_PATHS = frozenset(
    {"/.cursor/rules", "/.cursorrules", "/AGENTS.md", "/CLAUDE.md", "/llms.txt", "/.well-known/mcp.json"}
)
