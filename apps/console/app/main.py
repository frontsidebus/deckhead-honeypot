"""Deckhead console HTTP service.

The app does no authentication of its own. It listens on loopback behind nginx `auth_request` +
oauth2-proxy; the forwarded identity headers are sanitised and used for display only. It is
read-only with respect to Quickwit: see `quickwit.py`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import mimetypes
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import bait, config, scoring
from .analyst import Analyst
from .geo import Geo, open_geo
from .config import Settings
from .quickwit import Quickwit
from .service import Service
from .validation import ApiError, json_object

log = logging.getLogger("console")
STATIC = Path(__file__).parent / "static"
mimetypes.add_type("font/woff2", ".woff2")  # not in the table of a minimal image

SEC_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}


def clean_header(v: str | None) -> str | None:
    """Display-only. The edge sets these; they are never used for authorisation."""
    if not v:
        return None
    v = re.sub(r"[^\w.@+\- ]", "", v)[:96]
    return v or None


class SecurityHeaders:
    """Adds the security headers to every response, including errors and static files."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._raw = [(k.lower().encode(), v.encode()) for k, v in SEC_HEADERS.items()]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                names = {k for k, _ in self._raw}
                message["headers"] = [h for h in message.get("headers", []) if h[0].lower() not in names] + self._raw
            await send(message)

        await self.app(scope, receive, wrapped)


class StaticWithCache(StaticFiles):
    async def get_response(self, path: str, scope: Scope) -> Response:
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "public, max-age=604800, immutable" if path.startswith("fonts/") else "no-cache"
        return resp


def _json(data: Any, status: int = 200) -> Response:
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=_default).encode()
    return Response(body, status_code=status, media_type="application/json", headers={"Cache-Control": "no-store"})


def _default(o: Any) -> Any:
    if isinstance(o, (set, frozenset, tuple)):
        return sorted(o) if isinstance(o, (set, frozenset)) else list(o)
    raise TypeError(type(o).__name__)


def _error(e: ApiError) -> Response:
    return _json({"error": {"code": e.code, "message": e.message}}, e.status)


async def _body(request: Request, limit: int = config.MAX_BODY_BYTES) -> dict[str, Any]:
    """POST endpoints only read data, but they still refuse anything a cross-site form could send."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise ApiError(415, "bad_content_type", "Content-Type must be application/json")
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise ApiError(403, "cross_site", "cross-site requests are not accepted")
    length = request.headers.get("content-length", "0")
    if not length.isdigit() or int(length) > limit:
        raise ApiError(413, "too_large", "request body too large")
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > limit:
            raise ApiError(413, "too_large", "request body too large")
    return json_object(raw, limit)


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    clock: Callable[[], float] = time.time,
    geo: Geo | None = None,
    analyst_transport: httpx.AsyncBaseTransport | None = None,
) -> Starlette:
    settings = settings or Settings.from_env()
    qw = Quickwit(settings.quickwit_url, transport=transport)
    # A missing or unreadable geolocation database is logged and reported by the map; it stops nothing.
    geo = geo or open_geo(settings.geo_country_db, settings.geo_asn_db)
    analyst = Analyst(settings.analyst_url, settings.analyst_model, settings.analyst_key, settings.analyst_problem,
                      transport=analyst_transport, clock=clock)  # fmt: skip
    svc = Service(qw, settings, bait.context(settings.bait_seed, settings.sensor_ids), bait.placements(), clock, geo, analyst)
    if settings.analyst_problem:
        log.warning("%s", settings.analyst_problem)
    for problem in settings.sensor_id_problems:
        log.warning("%s", problem)

    def api(fn: Callable[[Request], Awaitable[Any]]) -> Callable[[Request], Awaitable[Response]]:
        async def handler(request: Request) -> Response:
            try:
                return _json(await fn(request))
            except ApiError as e:
                return _error(e)
            except Exception:
                log.exception("unhandled error in %s", request.url.path)
                return _error(ApiError(500, "internal", "internal error"))

        return handler

    async def index(request: Request) -> Response:
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})

    async def healthz(request: Request) -> Response:
        return PlainTextResponse("ok")

    async def me(request: Request) -> Any:
        return {
            "user": clean_header(request.headers.get("x-forwarded-user")),
            "email": clean_header(request.headers.get("x-forwarded-email")),
            "quickwit_ready": await qw.ready(),
            "bait_resolution": bool(svc.bait.tokens),
            "sensors_configured": len(settings.sensor_ids),
            "bait_check": await svc.bait_check(),
        }

    async def search(request: Request) -> Any:
        return await svc.search(await _body(request))

    async def ask(request: Request) -> Any:
        return await svc.ask(await _body(request))

    async def analyse_event(request: Request) -> Any:
        return await svc.analyse_event(await _body(request, config.EVENT_BODY_BYTES))

    async def facets(request: Request) -> Any:
        return await svc.facets(await _body(request))

    async def run_hunt(request: Request) -> Any:
        return await svc.run_hunt(await _body(request))

    async def sources(request: Request) -> Any:
        q = request.query_params
        return await svc.sources(q.get("from"), q.get("to"), q.get("limit"))

    async def source(request: Request) -> Any:
        q = request.query_params
        return await svc.source(request.path_params["ip"], q.get("from"), q.get("to"))

    async def traffic_map(request: Request) -> Any:
        q = request.query_params
        return await svc.map(q.get("from"), q.get("to"), q.get("limit"))

    async def daily_report(request: Request) -> Any:
        return await svc.report(request.query_params.get("date"))

    async def daily_report_md(request: Request) -> Response:
        """The same report as a Markdown file, for a reader that is not this page."""
        try:
            r = await svc.report(request.query_params.get("date"))
        except ApiError as e:
            return _error(e)
        except Exception:
            log.exception("unhandled error in %s", request.url.path)
            return _error(ApiError(500, "internal", "internal error"))
        return PlainTextResponse(r["markdown"], media_type="text/markdown; charset=utf-8", headers={
            "Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="deckhead-report-{r["date"]}.md"'})  # fmt: skip

    async def trip(request: Request) -> Any:
        q = request.query_params
        return await svc.tripwires(q.get("from"), q.get("to"))

    async def trip_context(request: Request) -> Any:
        q = request.query_params
        return await svc.context(q.get("ip"), q.get("at"), q.get("n"))

    async def analyse(request: Request) -> Any:
        if await _body(request):
            raise ApiError(400, "bad_request", "this request takes an empty JSON object")
        return await svc.analyse()

    async def signals(request: Request) -> Any:
        return {"signals": scoring.catalogue(), "class_caps": scoring.CLASS_CAPS,
                "bands": [{"min": lo, "band": b} for lo, b in scoring.BANDS]}  # fmt: skip

    async def not_found(request: Request, exc: Exception) -> Response:
        return _error(ApiError(404, "not_found", "not found"))

    async def not_allowed(request: Request, exc: Exception) -> Response:
        return _error(ApiError(405, "method_not_allowed", "method not allowed"))

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await analyst.aclose()
            await qw.aclose()

    app = Starlette(
        routes=[
            Route("/", index),
            Route("/healthz", healthz),
            Route("/api/v1/me", api(me)),
            Route("/api/v1/indexes", api(lambda r: svc.indexes())),
            Route("/api/v1/search", api(search), methods=["POST"]),
            Route("/api/v1/search/ask", api(ask), methods=["POST"]),
            Route("/api/v1/facets", api(facets), methods=["POST"]),
            Route("/api/v1/events/analyse", api(analyse_event), methods=["POST"]),
            Route("/api/v1/hunts", api(_sync(svc.hunts))),
            Route("/api/v1/hunts/run", api(run_hunt), methods=["POST"]),
            Route("/api/v1/overview", api(lambda r: svc.overview())),
            Route("/api/v1/fleet", api(lambda r: svc.fleet())),
            Route("/api/v1/health", api(lambda r: svc.health())),
            Route("/api/v1/brief", api(lambda r: svc.brief())),
            Route("/api/v1/brief/analyse", api(analyse), methods=["POST"]),
            Route("/api/v1/signals", api(signals)),
            Route("/api/v1/sources", api(sources)),
            Route("/api/v1/sources/{ip}", api(source)),
            Route("/api/v1/tripwires", api(trip)),
            Route("/api/v1/tripwires/context", api(trip_context)),
            Route("/api/v1/map", api(traffic_map)),
            Route("/api/v1/report", api(daily_report)),
            Route("/api/v1/report.md", daily_report_md),
            Mount("/static", StaticWithCache(directory=STATIC), name="static"),
        ],
        exception_handlers={404: not_found, 405: not_allowed},
        lifespan=lifespan,
    )
    app.add_middleware(SecurityHeaders)
    app.state.service = svc
    return app


def _sync(fn: Callable[[], Any]) -> Callable[[Request], Awaitable[Any]]:
    async def run(_request: Request) -> Any:
        return await asyncio.to_thread(fn)

    return run


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    settings = Settings.from_env()
    host, _, port = settings.bind.rpartition(":")
    uvicorn.run(
        create_app(settings),
        host=host.strip("[]") or "127.0.0.1",
        port=int(port),
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=3,
    )


if __name__ == "__main__":
    main()
