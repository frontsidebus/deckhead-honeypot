"""Shared plumbing for surfaces."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import BaseRoute, Router

from .. import tags
from ..core import SCOPE_KEY, Ctx, HeaderList, Receive, Scope, Send

if TYPE_CHECKING:
    from ..core import Decoy


def ctx_of(request: Request) -> Ctx:
    return request.scope[SCOPE_KEY]  # type: ignore[no-any-return]


def as_dict(value: Any) -> dict[str, Any]:
    """`value` if it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def as_str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def json_response(data: Any, status: int = 200, headers: dict[str, str] | None = None) -> Response:
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
    return Response(body, status_code=status, media_type="application/json", headers=headers)


class SurfaceBase:
    """A Starlette router plus the response headers of the stack being imitated."""

    def __init__(self, decoy: Decoy) -> None:
        self.decoy = decoy
        self.cfg = decoy.cfg
        self.bait = decoy.bait
        self.persona = decoy.persona
        self.store = decoy.store
        self.router = Router(routes=self.routes(), redirect_slashes=False, default=self._default)

    def routes(self) -> Sequence[BaseRoute]:
        raise NotImplementedError

    async def not_found(self, request: Request) -> Response:
        raise NotImplementedError

    def response_headers(self, local_port: int) -> HeaderList:
        return []

    def canonical_headers(self, local_port: int) -> bool:
        """Whether the imitated stack writes header names in Canonical-Case."""
        return True

    async def _default(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = await self.not_found(Request(scope, receive))
        await response(scope, receive, send)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.router(scope, receive, send)


# --- descriptive validation ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    expected: str  # human-readable format, returned verbatim in the error
    check: Callable[[Any], bool]
    required: bool = True


def is_str(low: int = 1, high: int = 4096) -> Callable[[Any], bool]:
    return lambda v: isinstance(v, str) and low <= len(v) <= high


def field_errors(data: Any, fields: Sequence[Field]) -> list[dict[str, str]]:
    """One entry per missing or invalid field: {field, code, expected}."""
    if not isinstance(data, dict):
        return [{"field": "$body", "code": "invalid", "expected": "a JSON object (Content-Type: application/json)"}]
    errors = []
    for spec in fields:
        if spec.name not in data or data[spec.name] is None:
            if spec.required:
                errors.append({"field": spec.name, "code": "missing", "expected": spec.expected})
        elif not spec.check(data[spec.name]):
            errors.append({"field": spec.name, "code": "invalid", "expected": spec.expected})
    return errors


def validate(ctx: Ctx, data: Any, fields: Sequence[Field]) -> list[dict[str, str]]:
    """Check `data`, and maintain the session's corrected-retry state.

    Tags the request `corrected_retry` when it repairs exactly the fields the
    session's previous response named (see tags.corrected_retry).
    """
    errors = field_errors(data, fields)
    names = [e["field"] for e in errors]
    session = ctx.session
    if tags.corrected_retry(session.pending_fix, ctx.seq, ctx.method, ctx.path, data, names):
        ctx.tag("corrected_retry")
    session.pending_fix = None
    if errors:
        session.pending_fix = tags.PendingFix(
            seq=ctx.seq,
            method=ctx.method,
            path=ctx.path,
            fields=frozenset(names),
            data=data if isinstance(data, dict) else None,
        )
    return errors


def describe(errors: Sequence[dict[str, str]]) -> str:
    parts = []
    for e in errors:
        verb = "is required" if e["code"] == "missing" else "is invalid"
        parts.append(f"field '{e['field']}' {verb} (expected: {e['expected']})")
    return "; ".join(parts)
