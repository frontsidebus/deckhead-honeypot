"""Generic catch-all surface: logs everything, says almost nothing.

Deliberately brandless. It does not imitate any product.
"""

from __future__ import annotations

from collections.abc import Sequence

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import BaseRoute, Route

from .base import SurfaceBase


class Generic(SurfaceBase):
    def routes(self) -> Sequence[BaseRoute]:
        return [Route("/", self.root, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])]

    async def root(self, request: Request) -> Response:
        return PlainTextResponse("OK\n")

    async def not_found(self, request: Request) -> Response:
        return PlainTextResponse("Not Found\n", status_code=404)
