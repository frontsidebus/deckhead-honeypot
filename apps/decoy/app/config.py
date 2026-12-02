"""Runtime configuration, read once from the environment."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

# container port -> (surface, tls)
PORT_SURFACES: dict[int, tuple[str, bool]] = {
    8080: ("web", False),
    8443: ("web", True),
    8081: ("web", False),
    11434: ("llm", False),
    8000: ("llm", False),
    3000: ("mcp", False),
    2375: ("docker", False),
    8787: ("generic", False),
    8888: ("generic", False),
}

# Sensor-facing port for each container port that is published under another
# number (ARCHITECTURE.md section 7: the sensor listens on 80, 443 and 8080 for
# the web surface). `dst_port` in events is the port the client dialled.
DEFAULT_PUBLIC_PORTS: dict[int, int] = {8080: 80, 8443: 443, 8081: 8080}

BODY_LOG_CAP = 16 * 1024  # bytes of request body written to the event
BODY_KEEP = 64 * 1024  # bytes of request body kept in memory for handlers
BODY_MAX = 1024 * 1024  # larger bodies are rejected with 413
HEADER_MAX = 16 * 1024  # request line + headers
RESPONSE_SCAN_CAP = 256 * 1024  # response bytes scanned for served bait

_SENSOR_RE = re.compile(r"[a-z0-9-]{1,32}")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _port_map(raw: str | None) -> dict[int, int]:
    if raw is None or raw.strip() == "":
        return dict(DEFAULT_PUBLIC_PORTS)
    if raw.strip().lower() == "none":
        return {}
    out: dict[int, int] = {}
    for pair in raw.split(","):
        inner, _, outer = pair.partition("=")
        if inner.strip().isdigit() and outer.strip().isdigit():
            out[int(inner)] = int(outer)
    return out


@dataclass(frozen=True, slots=True)
class Config:
    sensor_id: str = "local-dev-01"
    bait_seed: str = "insecure-dev-seed"
    persona: str = "default"
    public_host: str = ""
    tls_cert: str = ""
    tls_key: str = ""
    log_path: str = "/var/log/deckhead/decoy/events.json"
    log_max_bytes: int = 64 * 1024 * 1024
    log_backups: int = 3
    bind: str = "0.0.0.0"
    health_port: int = 9109
    public_ports: dict[int, int] = field(default_factory=lambda: dict(DEFAULT_PUBLIC_PORTS))

    # Abuse limits. All state in the process is bounded by these.
    max_inflight: int = 256
    max_inflight_per_ip: int = 16
    max_conns_per_ip: int = 32
    max_conns_per_port: int = 512
    header_timeout: float = 10.0
    body_timeout: float = 10.0
    handler_timeout: float = 30.0
    keep_alive_timeout: int = 5
    max_sessions: int = 50_000
    session_ttl: float = 26 * 3600.0
    store_item_max: int = 64 * 1024
    store_per_session: int = 16
    store_total_max: int = 16 * 1024 * 1024
    store_ttl: float = 900.0
    llm_delay: bool = True

    def surface_for(self, port: int) -> str:
        return PORT_SURFACES.get(port, ("generic", False))[0]

    def public_port(self, port: int) -> int:
        return self.public_ports.get(port, port)

    @classmethod
    def from_env(cls) -> Config:
        env = os.environ
        defaults = cls()
        sensor_id = env.get("SENSOR_ID", "").strip() or defaults.sensor_id
        if not _SENSOR_RE.fullmatch(sensor_id):
            raise SystemExit("SENSOR_ID must match [a-z0-9-]{1,32}")
        seed = env.get("BAIT_SEED", "")
        if not seed:
            raise SystemExit("BAIT_SEED is required")
        host = env.get("DECOY_PUBLIC_HOST", "").strip()
        if host and not re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?", host):
            raise SystemExit("DECOY_PUBLIC_HOST must be a bare host name or address")
        return cls(
            sensor_id=sensor_id,
            bait_seed=seed,
            persona=env.get("PERSONA", "").strip() or "default",
            public_host=host,
            tls_cert=env.get("DECOY_TLS_CERT", ""),
            tls_key=env.get("DECOY_TLS_KEY", ""),
            log_path=env.get("DECOY_LOG_PATH", "") or defaults.log_path,
            log_max_bytes=_int("DECOY_LOG_MAX_BYTES", defaults.log_max_bytes),
            log_backups=_int("DECOY_LOG_BACKUPS", defaults.log_backups),
            bind=env.get("DECOY_BIND", "") or defaults.bind,
            health_port=_int("DECOY_HEALTH_PORT", defaults.health_port),
            public_ports=_port_map(env.get("DECOY_PORT_MAP")),
        )
