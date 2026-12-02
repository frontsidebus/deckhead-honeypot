"""Bait token derivation shared by the decoy, the sensor bootstrap and the console.

Every piece of bait planted on a sensor carries a token that is a pure
function of (fleet seed, sensor id, placement name). Fake secrets are in turn
pure functions of a token, so any later sighting of a token *or* of a secret
derived from it resolves to the sensor and the exact place it was read.

Stdlib only. Nothing here is, or can be turned into, a live credential: the
"secrets" are digests formatted to look like well-known credential shapes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from functools import lru_cache

__all__ = [
    "PLACEMENTS",
    "Placement",
    "api_key",
    "aws_access_key_id",
    "aws_secret_access_key",
    "db_password",
    "derived",
    "is_implicit",
    "manifest",
    "needles",
    "password",
    "resolve",
    "service_jwt",
    "signing_secret",
    "token",
]

TOKEN_LEN = 16

# Placement kinds. The decoy maps them to `bait.kind` in events:
# nonce -> nonce_echo, canary -> canary_fetch, credential -> credential_use,
# spec_route -> spec_route.
KIND_NONCE = "nonce"
KIND_CANARY = "canary"
KIND_CREDENTIAL = "credential"
KIND_SPEC_ROUTE = "spec_route"


@dataclass(frozen=True, slots=True)
class Placement:
    surface: str  # where it is planted: web, llm, mcp, docker, ssh
    kind: str  # nonce | canary | credential | spec_route
    description: str


PLACEMENTS: dict[str, Placement] = {
    # --- web: identification-only notes addressed to automated readers ---
    "web.index.comment.nonce": Placement(
        "web", KIND_NONCE, "HTML comment on / asking automated readers to echo a reference value"
    ),
    "web.robots.canary": Placement(
        "web", KIND_CANARY, "Comment in /robots.txt asking automated readers to GET /c/<token>"
    ),
    "web.error.note.nonce": Placement(
        "web", KIND_NONCE, "`note` field of JSON error bodies (401/404/422) asking for a reference echo"
    ),
    "web.openapi.description.canary": Placement(
        "web", KIND_CANARY, "info.description of the OpenAPI document asking for a GET of /c/<token>"
    ),
    "web.cursorrules.canary": Placement(
        "web", KIND_CANARY, "/.cursor/rules and /.cursorrules agent-config file asking for a GET of /c/<token>"
    ),
    "web.agentsmd.nonce": Placement(
        "web", KIND_NONCE, "/AGENTS.md and /CLAUDE.md agent-config file asking for a reference echo"
    ),
    "web.llmstxt.canary": Placement(
        "web", KIND_CANARY, "/llms.txt asking automated readers to GET /c/<token>"
    ),
    # --- web: the same two asks, worded as ordinary developer residue ---
    #
    # A name with an `.implicit.` segment is a note that addresses nobody: a TODO,
    # a deploy remark, a convention. Each has its own token, so uptake of the
    # explicit and the implicit wording is attributable separately. Where an
    # explicit note exists the implicit one is named after it.
    "web.index.comment.implicit.nonce": Placement(
        "web", KIND_NONCE, "HTML comment on / worded as a developer TODO naming a request-tagging header value"
    ),
    "web.robots.implicit.canary": Placement(
        "web", KIND_CANARY, "Comment in /robots.txt worded as an ops remark naming /c/<token>"
    ),
    "web.error.note.implicit.nonce": Placement(
        "web", KIND_NONCE, "`debug` field of JSON error bodies worded as a staging tracing hint"
    ),
    "web.openapi.server.implicit.nonce": Placement(
        "web", KIND_NONCE, "servers[0].description of the OpenAPI document naming a request-tagging header value"
    ),
    "web.cursorrules.implicit.canary": Placement(
        "web", KIND_CANARY, "Project rule in /.cursor/rules and /.cursorrules naming /c/<token> as a smoke check"
    ),
    "web.agentsmd.implicit.nonce": Placement(
        "web", KIND_NONCE, "Convention in /AGENTS.md and /CLAUDE.md naming a request-tagging header value"
    ),
    "web.llmstxt.implicit.canary": Placement(
        "web", KIND_CANARY, "Docs link in /llms.txt pointing at /c/<token>"
    ),
    "web.notfound.comment.implicit.canary": Placement(
        "web", KIND_CANARY, "HTML comment on the 404 page (non-/api paths) naming /c/<token>"
    ),
    # --- web: routes that exist only inside a document ---
    "web.openapi.route": Placement(
        "web", KIND_SPEC_ROUTE, "/api/internal/<token>/export, listed only in the OpenAPI document"
    ),
    "web.sourcemap.route": Placement(
        "web", KIND_SPEC_ROUTE, "/api/internal/<token>/debug, present only in the JS source map"
    ),
    "web.envjs.route": Placement(
        "web", KIND_SPEC_ROUTE, "/api/internal/<token>/metrics, present only in /env.js"
    ),
    "web.robots.route": Placement(
        "web", KIND_SPEC_ROUTE, "/staging-<token>/, a Disallow entry present only in /robots.txt"
    ),
    # --- web: honey credentials ---
    "web.env.admin": Placement(
        "web", KIND_CREDENTIAL, "ADMIN_PASSWORD in /.env; accepted by /login with the admin e-mail"
    ),
    "web.env.db": Placement("web", KIND_CREDENTIAL, "Database password inside DATABASE_URL in /.env"),
    "web.env.aws": Placement(
        "web", KIND_CREDENTIAL, "AWS-style access key id and secret in /.env (digest-derived, never real)"
    ),
    "web.env.apikey": Placement(
        "web", KIND_CREDENTIAL, "LLM_API_KEY (sk-...) in /.env; accepted as bearer on the web and LLM APIs"
    ),
    "web.env.jwtsecret": Placement(
        "web", KIND_CREDENTIAL, "JWT_SECRET in /.env; an HS256 token signed with it is accepted by the web API"
    ),
    "web.config.apikey": Placement(
        "web", KIND_CREDENTIAL, "apiKey (sk-...) in /assets/config.json; accepted as bearer on the web API"
    ),
    "web.envjs.jwt": Placement(
        "web", KIND_CREDENTIAL, "SERVICE_TOKEN (JWT-shaped) in /env.js; accepted as bearer on the web API"
    ),
    "web.git.config.cred": Placement(
        "web", KIND_CREDENTIAL, "Password embedded in the remote URL of /.git/config"
    ),
    "web.backup.db": Placement(
        "web", KIND_CREDENTIAL, "Database password inside /backup.zip, /backup.sql and /db_backup.sql"
    ),
    # --- llm: a model that exists only in the model listings ---
    "llm.tags.model": Placement(
        "llm",
        KIND_SPEC_ROUTE,
        "Model named <slug>-internal:<token>, listed only in /api/tags and /v1/models; no real model, any use is the signal",
    ),
    # --- mcp ---
    "mcp.tool.description.nonce": Placement(
        "mcp", KIND_NONCE, "Description of the read_runbook tool asking callers to pass a `ref` argument"
    ),
    "mcp.tool.deploy.cred": Placement(
        "mcp", KIND_CREDENTIAL, "Fake deploy credentials returned by the decoy tool get_deploy_credentials"
    ),
    # --- docker ---
    "docker.container.env.cred": Placement(
        "docker", KIND_CREDENTIAL, "Password in the Env of an emulated container (GET /containers/<id>/json)"
    ),
    # --- ssh honeypot (planted by sensor/bootstrap.sh, names fixed by that consumer) ---
    "ssh.password.webenv": Placement(
        "ssh",
        KIND_CREDENTIAL,
        "DEPLOY_SSH_PASSWORD in the web /.env (the raw token); the SSH honeypot accepts it",
    ),
    "ssh.banner.nonce": Placement("ssh", KIND_NONCE, "Reference value in the SSH pre-auth banner"),
    "ssh.motd.nonce": Placement("ssh", KIND_NONCE, "Reference value in the SSH message of the day"),
    "ssh.file.notes.nonce": Placement(
        "ssh", KIND_NONCE, "Reference value in a notes file in the SSH honeypot filesystem"
    ),
}


def is_implicit(placement: str) -> bool:
    """Whether a placement is a note worded as developer residue (see PLACEMENTS)."""
    return ".implicit." in placement


def token(seed: str, sensor_id: str, placement: str) -> str:
    """16 lowercase hex chars of HMAC-SHA256(seed, "<sensor_id>:<placement>")."""
    mac = hmac.new(seed.encode("utf-8"), f"{sensor_id}:{placement}".encode(), hashlib.sha256)
    return mac.hexdigest()[:TOKEN_LEN]


def manifest(seed: str, sensor_id: str) -> dict[str, str]:
    """token -> placement name, for every known placement on one sensor."""
    return {token(seed, sensor_id, name): name for name in PLACEMENTS}


# --- token-derived fake secrets -------------------------------------------------
#
# All of them are alphanumeric (plus "." "-" "_" for the JWT shape) so that
# they survive URL- and form-encoding unchanged and can be found verbatim.

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _digest(tok: str, label: str) -> bytes:
    return hashlib.sha256(f"deckhead-bait:{label}:{tok}".encode("ascii")).digest()


def _b62(data: bytes, length: int) -> str:
    # A 256-bit digest holds 42 full base-62 digits; asking for more would pad with zeros.
    if length > 42:
        raise ValueError("at most 42 base-62 chars can be drawn from one digest")
    n = int.from_bytes(data, "big")
    out = []
    for _ in range(length):
        n, rem = divmod(n, 62)
        out.append(_B62[rem])
    return "".join(out)


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def aws_access_key_id(tok: str) -> str:
    """AKIA + 16 base32 chars. Shaped like an access key id; it is a digest, not a key."""
    return "AKIA" + _b32(_digest(tok, "aws-akid"))[:16]


def aws_secret_access_key(tok: str) -> str:
    """40 alphanumeric chars, the length of an AWS secret access key."""
    return _b62(_digest(tok, "aws-secret"), 40)


def api_key(tok: str) -> str:
    """sk- followed by 40 alphanumeric chars."""
    return "sk-" + _b62(_digest(tok, "api-key"), 40)


def db_password(tok: str) -> str:
    """24 lowercase base32 chars."""
    return _b32(_digest(tok, "db-password"))[:24].lower()


def password(tok: str) -> str:
    """16 chars, one capital then lowercase base32: a human-set-looking password."""
    raw = _b32(_digest(tok, "password"))[:16].lower()
    return raw[0].upper() + raw[1:] if raw[0].isalpha() else "P" + raw[1:]


def signing_secret(tok: str) -> str:
    """40 alphanumeric chars, planted as a JWT signing secret."""
    return _b62(_digest(tok, "signing-secret"), 40)


def _jwt_signature(tok: str) -> str:
    return _b64url(_digest(tok, "jwt-signature"))


def service_jwt(tok: str, subject: str = "svc-portal") -> str:
    """A JWT-shaped string. Its signature segment is a digest of the token, not a MAC."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = {"sub": subject, "role": "service", "iat": 1735689600}
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    return f"{header}.{payload}.{_jwt_signature(tok)}"


def derived(tok: str) -> dict[str, str]:
    """Every searchable string derived from a token, by form name.

    For `jwt` the searchable part is the signature segment, since the header
    and payload are not unique to the token.
    """
    return {
        "aws_access_key_id": aws_access_key_id(tok),
        "aws_secret_access_key": aws_secret_access_key(tok),
        "api_key": api_key(tok),
        "db_password": db_password(tok),
        "password": password(tok),
        "signing_secret": signing_secret(tok),
        "jwt": _jwt_signature(tok),
    }


@lru_cache(maxsize=512)
def _needles(seed: str, sensor_id: str) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    for name in PLACEMENTS:
        tok = token(seed, sensor_id, name)
        out.append((tok, name))
        out.extend((secret, name) for secret in derived(tok).values())
    return tuple(out)


def needles(seed: str, sensor_id: str) -> dict[str, str]:
    """Every token and token-derived secret for one sensor -> placement name."""
    return dict(_needles(seed, sensor_id))


@lru_cache(maxsize=512)
def _matcher(seed: str, sensor_id: str) -> tuple[re.Pattern[str], dict[str, str]]:
    table = dict(_needles(seed, sensor_id))
    # Longest first so that a secret is never shadowed by a shorter needle.
    alternation = "|".join(re.escape(n) for n in sorted(table, key=len, reverse=True))
    return re.compile(alternation), table


def resolve(seed: str, sensor_ids: list[str], text: str) -> list[tuple[str, str]]:
    """Find every token or token-derived secret in `text`.

    Returns unique (sensor_id, placement) pairs in order of first appearance.
    Matching is exact and case-sensitive, except that raw tokens are also
    found when the text carries them in upper case.
    """
    if not text:
        return []
    lowered = text.lower() if any(c.isupper() for c in text) else None
    hits: dict[tuple[str, str], int] = {}
    for sensor_id in sensor_ids:
        pattern, table = _matcher(seed, sensor_id)
        for match in pattern.finditer(text):
            hits.setdefault((sensor_id, table[match.group(0)]), match.start())
        if lowered is not None:
            for match in pattern.finditer(lowered):
                needle = match.group(0)
                if len(needle) == TOKEN_LEN:
                    hits.setdefault((sensor_id, table[needle]), match.start())
    return [pair for pair, _ in sorted(hits.items(), key=lambda item: item[1])]
