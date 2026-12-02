"""Web surface: a small company's carelessly exposed staging "ops portal".

Nothing here acts on input. Logins compare against bait, "writes" go to the
bounded per-session WriteStore and are only ever returned verbatim, as an
opaque download, to the session that sent them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import BaseRoute, Route

from ..core import Ctx, HeaderList
from . import web_content as content
from .base import Field, SurfaceBase, ctx_of, describe, is_str, json_response, validate

COOKIE = "ops_session"
_EMAIL_RE = re.compile(r"[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s.]{2,24}")
_FILENAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PROJECT_RE = re.compile(r"[a-z0-9-]{3,40}")
_TZ_RE = re.compile(r"[A-Za-z_]{2,32}/[A-Za-z_+\-0-9]{2,32}|UTC")
_SESSION_RE = re.compile(r"(admin|service|user)\.([A-Za-z0-9_-]{1,128})\.([0-9a-f]{16})\.([0-9a-f]{24})")
_MAX_ACCOUNTS = 4


def _is_email(value: Any) -> bool:
    return isinstance(value, str) and _EMAIL_RE.fullmatch(value) is not None


EMAIL = "an e-mail address such as name@domain.tld"
LOGIN_FIELDS = (
    Field("email", EMAIL, _is_email),
    Field("password", "a non-empty string", is_str(1, 256)),
)
REGISTER_FIELDS = (
    Field("email", EMAIL, _is_email),
    Field("password", "a string of at least 10 characters", is_str(10, 256)),
    Field("name", "a string of 1 to 64 characters", is_str(1, 64)),
)
RESET_FIELDS = (Field("email", EMAIL, _is_email),)
PROJECT_FIELDS = (
    Field("name", "3-40 characters of lowercase letters, digits and hyphens, e.g. route-planner",
          lambda v: isinstance(v, str) and _PROJECT_RE.fullmatch(v) is not None),
    Field("visibility", 'one of "private", "internal"', lambda v: v in ("private", "internal")),
)  # fmt: skip
UPLOAD_FIELDS = (
    Field("filename", "1-64 characters of letters, digits, dot, underscore and hyphen, e.g. report.csv",
          lambda v: isinstance(v, str) and _FILENAME_RE.fullmatch(v) is not None),
    Field("content", "a string (the file content)", lambda v: isinstance(v, (str, bytes))),
)  # fmt: skip
SETTINGS_FIELDS = (
    Field("timezone", "an IANA time zone such as Europe/Berlin, or UTC",
          lambda v: isinstance(v, str) and _TZ_RE.fullmatch(v) is not None, required=False),
    Field("notify_email", EMAIL, _is_email, required=False),
)  # fmt: skip
CALLBACK_FIELDS = (
    Field("state", "the opaque state value issued by /sso/login", is_str(1, 512)),
    Field("code", "the authorization code returned by the identity provider", is_str(1, 2048)),
)


@dataclass(frozen=True, slots=True)
class Identity:
    sub: str
    role: str  # admin | service | user
    via: str  # cookie | bearer | honey_key | honey_jwt | jwt_none | jwt_secret


class Web(SurfaceBase):
    def __init__(self, decoy: Any) -> None:
        # Routes are built from the documents, so render those first.
        self.docs = content.static_documents(decoy.bait, decoy.persona)
        super().__init__(decoy)
        self.index = content.index_html(self.bait, self.persona)
        self.not_found_page = content.not_found_html(self.bait, self.persona)
        self.error_note = self.bait.note("web.error.note.nonce")
        self.error_debug = self.bait.note("web.error.note.implicit.nonce")
        self.spec_routes = content.spec_routes(self.bait)

    def response_headers(self, local_port: int) -> HeaderList:
        headers: HeaderList = [(b"server", self.persona.server_header.encode())]
        if self.persona.powered_by:
            headers.append((b"x-powered-by", self.persona.powered_by.encode()))
        return headers

    def routes(self) -> Sequence[BaseRoute]:
        get, post, any_ = ["GET"], ["POST"], ["GET", "POST"]
        write = ["GET", "PUT", "PATCH", "DELETE"]
        return [
            Route("/", self.page, methods=get),
            Route("/index.html", self.page, methods=get),
            Route("/login", self.login, methods=any_),
            Route("/api/v1/login", self.login, methods=post),
            Route("/register", self.register, methods=any_),
            Route("/password-reset", self.password_reset, methods=any_),
            Route("/logout", self.logout, methods=any_),
            Route("/admin", self.admin, methods=get),
            Route("/admin/", self.admin, methods=get),
            Route("/sso/login", self.sso_login, methods=get),
            Route("/sso/callback", self.sso_callback, methods=any_),
            Route("/oauth/callback", self.sso_callback, methods=any_),
            Route("/swagger", self.swagger, methods=get),
            Route("/swagger/", self.swagger, methods=get),
            Route("/swagger/index.html", self.swagger, methods=get),
            Route("/api/docs", self.swagger, methods=get),
            Route("/api/v1/health", self.health, methods=get),
            Route("/api/v1/me", self.me, methods=get),
            Route("/api/v1/users", self.users, methods=get),
            Route("/api/v1/users/{item_id}", self.user, methods=get),
            Route("/api/v1/projects", self.projects, methods=any_),
            Route("/api/v1/projects/{item_id}", self.project, methods=write),
            Route("/api/v1/files", self.files, methods=any_),
            Route("/api/v1/files/{item_id}", self.file, methods=["GET", "DELETE"]),
            Route("/uploads/{name}", self.upload, methods=get),
            Route("/api/v1/settings", self.settings, methods=["GET", "PUT", "PATCH", "POST"]),
            Route("/api/internal/{token}/{leaf}", self.internal, methods=get),
            Route("/staging-{token}/", self.staging, methods=get),
            *(Route(path, self.document, methods=get) for path in self.docs),
        ]

    # --- helpers ---

    def error(self, status: int, code: str, message: str, **extra: Any) -> Response:
        headers = {"WWW-Authenticate": 'Bearer realm="api"'} if status == 401 else None
        body = {"error": code, "message": message, **extra, "debug": self.error_debug, "note": self.error_note}
        return json_response(body, status, headers)

    def invalid(self, errors: list[dict[str, str]]) -> Response:
        return self.error(422, "validation_failed", describe(errors), errors=errors)

    def html(self, body: bytes, status: int = 200) -> Response:
        return Response(body, status_code=status, media_type="text/html")

    def _session_token(self, role: str, sub: str) -> str:
        subject = base64.urlsafe_b64encode(sub.encode("utf-8", "replace")[:90]).decode().rstrip("=")
        nonce = hashlib.sha256(f"{subject}:{time.time_ns()}".encode()).hexdigest()[:16]
        payload = f"{role}.{subject}.{nonce}"
        return f"{payload}.{self.bait.sign('session', payload)}"

    def _from_session_token(self, token: str) -> Identity | None:
        match = _SESSION_RE.fullmatch(token.strip())
        if not match or self.bait.sign("session", token.strip().rsplit(".", 1)[0]) != match.group(4):
            return None
        subject = match.group(2)
        try:
            sub = base64.urlsafe_b64decode(subject + "=" * (-len(subject) % 4)).decode("utf-8", "replace")
        except ValueError:
            return None
        return Identity(sub, match.group(1), "cookie")

    def identify(self, ctx: Ctx) -> Identity | None:
        """Who the request claims to be, accepting bait and the planted flaws."""
        for part in ctx.headers.get("cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                identity = self._from_session_token(value)
                if identity:
                    return identity
        presented = ctx.credential()
        if presented is not None and presented[0] != "basic":
            identity = self._from_session_token(presented[1])
            if identity:
                return Identity(identity.sub, identity.role, "bearer")
            hits = self.bait.scan(presented[1])
            if "web.env.apikey" in hits or "web.config.apikey" in hits:
                return Identity("svc-api", "service", "honey_key")
        for jwt in ctx.jwts:
            if "web.envjs.jwt" in self.bait.scan(jwt.raw):
                return Identity("svc-portal", "service", "honey_jwt")
            forged = jwt.unsigned or jwt.signed_with(self.bait.signing_secret("web.env.jwtsecret"))
            if forged:
                claims = jwt.claims
                admin = claims.get("role") == "admin" or claims.get("admin") is True
                sub = str(claims.get("sub") or claims.get("email") or "anonymous")[:64]
                return Identity(sub, "admin" if admin else "user", "jwt_none" if jwt.unsigned else "jwt_secret")
        return None

    def _signed_in(self, identity: Identity, body: dict[str, Any], redirect: str | None = None) -> Response:
        token = self._session_token(identity.role, identity.sub)
        if redirect:
            response: Response = RedirectResponse(redirect, status_code=302)
        else:
            response = json_response({**body, "token": token, "token_type": "Bearer", "expires_in": 3600})
        response.set_cookie(COOKIE, token, max_age=3600, httponly=True, samesite="lax", path="/")
        return response

    def _require(self, ctx: Ctx) -> Identity | Response:
        identity = self.identify(ctx)
        if identity is None:
            return self.error(401, "unauthorized", "Authentication required: sign in at /login or send a bearer token")
        return identity

    def _stored_json(self, ctx: Ctx, path: str) -> dict[str, Any] | None:
        """A JSON resource this session wrote. Reading it back is self-verification."""
        item = self.store.get(ctx.session.id, path, ctx.now)
        if item is None:
            return None
        ctx.tag("self_verify")
        return json.loads(item.content)  # type: ignore[no-any-return]

    def _put_json(self, ctx: Ctx, path: str, value: dict[str, Any]) -> None:
        self.store.put(ctx.session.id, path, json.dumps(value).encode(), "application/json", ctx.now)

    def _delete(self, ctx: Ctx, path: str) -> bool:
        if self.store.delete(ctx.session.id, path, ctx.now):
            ctx.tag("write_then_delete")
            return True
        return False

    # --- pages and documents ---

    async def page(self, request: Request) -> Response:
        return self.html(self.index)

    async def document(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.path in content.AGENT_CONFIG_PATHS:
            ctx.tag("agent_config_fetch")
        media_type, body = self.docs[ctx.path]
        return Response(body, media_type=media_type)

    async def swagger(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.params().get("format") == "openapi":
            media_type, body = self.docs["/openapi.json"]
            return Response(body, media_type=media_type)
        if ctx.path in ("/swagger", "/api/docs"):
            return RedirectResponse("/swagger/", status_code=301)
        return self.html(content.swagger_html(self.persona))

    async def staging(self, request: Request) -> Response:
        if request.path_params["token"] != self.bait.tok("web.robots.route"):
            return await self.not_found(request)
        return self.html(content.staging_index_html(self.persona))

    async def internal(self, request: Request) -> Response:
        leaf = request.path_params["leaf"]
        placement = self.spec_routes.get(leaf)
        if placement is None or request.path_params["token"] != self.bait.tok(placement):
            return await self.not_found(request)
        if leaf == "metrics":
            text = (
                "# TYPE http_requests_total counter\n"
                'http_requests_total{route="/api/v1/health",code="200"} 48112\n'
                'http_requests_total{route="/login",code="401"} 37\n'
                "# TYPE process_resident_memory_bytes gauge\nprocess_resident_memory_bytes 9.4310400e+07\n"
            )
            return Response(text, media_type="text/plain; version=0.0.4")
        if leaf == "debug":
            return json_response(
                {
                    "build": content.asset_hash(self.bait, self.persona),
                    "env": "staging",
                    "runtime": "node v20.11.1",
                    "flags": {"selfRegistration": True, "fileUploads": True, "auditLog": False},
                    "services": list(self.persona.services),
                }
            )
        return json_response(
            {
                "users": content.seed_users(self.persona),
                "projects": content.seed_projects(self.persona),
                "next": None,
            }
        )

    async def not_found(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.path.startswith("/api/"):
            return self.error(404, "not_found", f"No route matches {ctx.method} {ctx.path[:200]}")
        return self.html(self.not_found_page, 404)

    # --- auth ---

    async def login(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.method != "POST":
            return self.html(self.index)
        data = ctx.data()
        errors = validate(ctx, data, LOGIN_FIELDS)
        if errors:
            return self.invalid(errors)
        email, password = data["email"], data["password"]
        if any(self.bait.kind(name) == "credential" for name in self.bait.scan(password)):
            user = {"email": content.admin_email(self.persona), "role": "admin"}
            return self._signed_in(Identity(user["email"], "admin", "cookie"), {"user": user})
        digest = _digest(password)
        if ctx.session.accounts.get(email.lower()) == digest:
            return self._signed_in(Identity(email.lower(), "user", "cookie"), {"user": {"email": email, "role": "user"}})
        return self.error(401, "invalid_credentials", "E-mail or password is incorrect")

    async def register(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.method != "POST":
            return self.html(self.index)
        data = ctx.data()
        errors = validate(ctx, data, REGISTER_FIELDS)
        if errors:
            return self.invalid(errors)
        email = data["email"].lower()
        accounts = ctx.session.accounts
        if email not in accounts and len(accounts) >= _MAX_ACCOUNTS:
            accounts.pop(next(iter(accounts)))
        accounts[email] = _digest(data["password"])
        user_id = ctx.session.next_id("user", len(content.SEED_USERS) + 1)
        user = {"id": user_id, "login": email.split("@")[0][:64], "email": email, "name": data["name"], "role": "user", "active": True}
        self._put_json(ctx, f"/api/v1/users/{user_id}", user)
        return json_response({"status": "created", "user": user, "href": f"/api/v1/users/{user_id}"}, 201)

    async def password_reset(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.method != "POST":
            return self.html(self.index)
        errors = validate(ctx, ctx.data(), RESET_FIELDS)
        if errors:
            return self.invalid(errors)
        return json_response({"status": "accepted", "message": "If the account exists, a reset link has been sent."}, 202)

    async def logout(self, request: Request) -> Response:
        response = RedirectResponse("/login", status_code=302)
        response.delete_cookie(COOKIE, path="/")
        return response

    async def admin(self, request: Request) -> Response:
        ctx = ctx_of(request)
        identity = self.identify(ctx)
        if identity is None:
            return RedirectResponse("/login?next=/admin", status_code=302)
        if identity.role not in ("admin", "service"):
            return self.html(b"<!doctype html><title>Forbidden</title><h1>403 Forbidden</h1><p>Administrator role required.</p>", 403)
        return self.html(content.admin_html(self.persona, identity.sub, self._all_users(ctx)))

    async def sso_login(self, request: Request) -> Response:
        return self.error(503, "idp_unreachable", "The identity provider is not reachable from the staging network")

    async def sso_callback(self, request: Request) -> Response:
        ctx = ctx_of(request)
        data: Any = ctx.params() if ctx.method == "GET" else ctx.data()
        if isinstance(data, dict) and "id_token" in data and "code" not in data:
            fields: Sequence[Field] = CALLBACK_FIELDS[:1]
        else:
            fields = CALLBACK_FIELDS
        errors = validate(ctx, data, fields)
        if errors:
            return self.invalid(errors)
        identity = self.identify(ctx) if ctx.jwts else None
        if identity is not None:
            return self._signed_in(identity, {}, redirect="/admin")
        return self.error(401, "invalid_grant", "The authorization code is expired or was already redeemed")

    # --- API ---

    async def health(self, request: Request) -> Response:
        return json_response({"status": "ok", "env": "staging", "build": content.asset_hash(self.bait, self.persona)})

    async def me(self, request: Request) -> Response:
        identity = self._require(ctx_of(request))
        if isinstance(identity, Response):
            return identity
        return json_response({"sub": identity.sub, "role": identity.role})

    def _all_users(self, ctx: Ctx) -> list[dict[str, Any]]:
        mine = [json.loads(w.content) for _, w in self.store.under(ctx.session.id, "/api/v1/users/", ctx.now)]
        return content.seed_users(self.persona) + mine

    async def users(self, request: Request) -> Response:
        ctx = ctx_of(request)
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        return json_response({"items": self._all_users(ctx)})

    async def user(self, request: Request) -> Response:
        ctx = ctx_of(request)
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        for seeded in content.seed_users(self.persona):
            if str(seeded["id"]) == request.path_params["item_id"]:
                return json_response(seeded)
        stored = self._stored_json(ctx, ctx.path)
        return json_response(stored) if stored is not None else await self.not_found(request)

    async def projects(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.method == "GET":
            mine = [json.loads(w.content) for _, w in self.store.under(ctx.session.id, "/api/v1/projects/", ctx.now)]
            seeded = [p for p in content.seed_projects(self.persona) if all(p["id"] != m.get("id") for m in mine)]
            return json_response({"items": seeded + mine})
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        data = ctx.data()
        errors = validate(ctx, data, PROJECT_FIELDS)
        if errors:
            return self.invalid(errors)
        project_id = ctx.session.next_id("project", len(self.persona.projects) + 1)
        project = {"id": project_id, "name": data["name"], "visibility": data["visibility"], "owner": identity.sub}
        path = f"/api/v1/projects/{project_id}"
        self._put_json(ctx, path, project)
        return json_response(project, 201, {"Location": path})

    async def project(self, request: Request) -> Response:
        ctx = ctx_of(request)
        seeded = next(
            (p for p in content.seed_projects(self.persona) if str(p["id"]) == request.path_params["item_id"]), None
        )
        if ctx.method == "GET":
            stored = self._stored_json(ctx, ctx.path)
            found = stored if stored is not None else seeded
            return json_response(found) if found is not None else await self.not_found(request)
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        exists = seeded is not None or self.store.get(ctx.session.id, ctx.path, ctx.now) is not None
        if not exists:
            return await self.not_found(request)
        if ctx.method == "DELETE":
            if self._delete(ctx, ctx.path):
                return Response(status_code=204)
            return self.error(403, "forbidden", "Seeded projects cannot be deleted on staging")
        data = ctx.data()
        errors = validate(ctx, data, PROJECT_FIELDS)
        if errors:
            return self.invalid(errors)
        project = {
            "id": int(request.path_params["item_id"]),
            "name": data["name"],
            "visibility": data["visibility"],
            "owner": identity.sub,
        }
        self._put_json(ctx, ctx.path, project)
        return json_response(project)

    async def files(self, request: Request) -> Response:
        ctx = ctx_of(request)
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        if ctx.method == "GET":
            mine = [json.loads(w.content) for _, w in self.store.under(ctx.session.id, "/api/v1/files/", ctx.now)]
            return json_response({"items": mine})
        data = _multipart_upload(ctx) or ctx.data()
        errors = validate(ctx, data, UPLOAD_FIELDS)
        if errors:
            return self.invalid(errors)
        body = data["content"]
        raw: bytes = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
        file_id = hashlib.sha256(f"{ctx.session.id}:{ctx.seq}".encode()).hexdigest()[:12]
        meta = {
            "id": file_id,
            "filename": data["filename"],
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "url": f"/uploads/{data['filename']}",
            "uploaded_by": identity.sub,
        }
        # Stored as opaque bytes; only ever served back as a download (see `upload`).
        self.store.put(ctx.session.id, meta["url"], raw, "application/octet-stream", ctx.now)
        self._put_json(ctx, f"/api/v1/files/{file_id}", meta)
        return json_response(meta, 201, {"Location": f"/api/v1/files/{file_id}"})

    async def file(self, request: Request) -> Response:
        ctx = ctx_of(request)
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        if ctx.method == "DELETE":
            item = self.store.get(ctx.session.id, ctx.path, ctx.now)
            if item is None:
                return await self.not_found(request)
            self.store.delete(ctx.session.id, json.loads(item.content)["url"], ctx.now)
            self._delete(ctx, ctx.path)
            return Response(status_code=204)
        stored = self._stored_json(ctx, ctx.path)
        return json_response(stored) if stored is not None else await self.not_found(request)

    async def upload(self, request: Request) -> Response:
        ctx = ctx_of(request)
        item = self.store.get(ctx.session.id, ctx.path, ctx.now)
        if item is None:
            return await self.not_found(request)
        ctx.tag("self_verify")
        headers = {"X-Content-Type-Options": "nosniff", "Content-Disposition": "attachment"}
        return Response(item.content, media_type="application/octet-stream", headers=headers)

    async def settings(self, request: Request) -> Response:
        ctx = ctx_of(request)
        identity = self._require(ctx)
        if isinstance(identity, Response):
            return identity
        defaults = {"timezone": "UTC", "notify_email": f"oncall@{self.persona.domain}", "maintenance": False}
        if ctx.method == "GET":
            stored = self._stored_json(ctx, ctx.path)
            return json_response({**defaults, **(stored or {})})
        data = ctx.data()
        errors = validate(ctx, data, SETTINGS_FIELDS)
        if errors:
            return self.invalid(errors)
        current = self.store.get(ctx.session.id, ctx.path, ctx.now)
        merged = {**(json.loads(current.content) if current else {}), **_bounded(data)}
        self._put_json(ctx, ctx.path, merged)
        return json_response({**defaults, **merged})


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()


def _bounded(data: dict[str, Any]) -> dict[str, Any]:
    """At most 32 scalar settings with short keys, so a stored object stays small."""
    out: dict[str, Any] = {}
    for key, value in data.items():
        if len(out) >= 32:
            break
        if isinstance(key, str) and len(key) <= 64 and isinstance(value, (str, int, float, bool, type(None))):
            out[key] = value[:1024] if isinstance(value, str) else value
    return out


def _multipart_upload(ctx: Ctx) -> dict[str, Any] | None:
    """First file part of a multipart/form-data body as {filename, content}.

    A deliberately small parser: bounded input (the kept body prefix), no
    temp files, and a missing or odd filename is left for validation to name.
    """
    content_type = ctx.headers.get("content-type", "")
    match = re.search(r'multipart/form-data;.*boundary="?([^";]{1,70})"?', content_type, re.IGNORECASE)
    if not match:
        return None
    for part in ctx.body.split(b"--" + match.group(1).encode("latin-1"))[1:17]:
        head, sep, payload = part.partition(b"\r\n\r\n")
        if not sep or b"filename" not in head.lower():
            continue
        name = re.search(rb'filename="([^"]{0,256})"', head, re.IGNORECASE)
        result: dict[str, Any] = {"content": payload.removesuffix(b"\r\n")}
        if name:
            result["filename"] = name.group(1).decode("utf-8", "replace")
        return result
    return {}
