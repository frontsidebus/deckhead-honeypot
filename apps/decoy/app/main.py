"""Process entry point: one uvicorn server per port, one event loop.

    python -m app.main
"""

from __future__ import annotations

import asyncio
import os
import sys

import uvicorn

from .config import HEADER_MAX, PORT_SURFACES, Config
from .core import Decoy
from .events import FileSink
from .guard import ConnectionLimiter, guarded_protocol


def _log(message: str) -> None:
    print(f"decoy: {message}", file=sys.stderr, flush=True)


def _server(decoy: Decoy, cfg: Config, protocol: type, host: str, port: int, tls: bool) -> uvicorn.Server:
    return uvicorn.Server(
        uvicorn.Config(
            decoy,
            host=host,
            port=port,
            http=protocol,
            ws="none",
            lifespan="off",
            log_config=None,
            access_log=False,
            proxy_headers=False,  # never trust client-supplied forwarding headers
            server_header=False,  # each surface sets its own
            date_header=False,  # Capture writes Date, in the case the imitated stack uses
            limit_concurrency=cfg.max_conns_per_port,
            backlog=512,
            timeout_keep_alive=cfg.keep_alive_timeout,
            timeout_graceful_shutdown=3,
            h11_max_incomplete_event_size=HEADER_MAX,
            ssl_certfile=cfg.tls_cert if tls else None,
            ssl_keyfile=cfg.tls_key if tls else None,
        )
    )


def build_servers(decoy: Decoy, cfg: Config) -> list[uvicorn.Server]:
    limiter = ConnectionLimiter(cfg.max_conns_per_ip)
    protocol = guarded_protocol(limiter, cfg.header_timeout, decoy.invalid_http)
    servers = []
    for port, (surface, tls) in PORT_SURFACES.items():
        if tls and not (os.path.isfile(cfg.tls_cert) and os.path.isfile(cfg.tls_key)):
            _log(f"port {port} ({surface}, tls) disabled: DECOY_TLS_CERT/DECOY_TLS_KEY not readable")
            continue
        servers.append(_server(decoy, cfg, protocol, cfg.bind, port, tls))
    # Health is answered only on loopback and is never logged as an event.
    health_protocol = guarded_protocol(ConnectionLimiter(8), cfg.header_timeout, None)
    servers.append(_server(decoy, cfg, health_protocol, "127.0.0.1", cfg.health_port, False))
    return servers


async def run(cfg: Config) -> None:
    sink = FileSink(cfg.log_path, cfg.log_max_bytes, cfg.log_backups)
    decoy = Decoy(cfg, sink)
    servers = build_servers(decoy, cfg)
    await sink.start()
    _log(
        f"sensor={cfg.sensor_id} persona={cfg.persona} log={cfg.log_path} "
        f"ports={sorted(s.config.port for s in servers)}"
    )
    tasks = [asyncio.create_task(server.serve(), name=f"port-{server.config.port}") for server in servers]
    try:
        # Each server traps SIGINT/SIGTERM for itself; when any one stops, stop them all.
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)
        await sink.close()


def main() -> None:
    asyncio.run(run(Config.from_env()))


if __name__ == "__main__":
    main()
