from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]
for entry in (ROOT / "apps" / "decoy", ROOT / "lib"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from starlette.testclient import TestClient  # noqa: E402

from app.config import Config  # noqa: E402
from app.core import Decoy  # noqa: E402
from app.events import ListSink  # noqa: E402

PUBLIC_HOST = "sensor.example.test"
ATTACKER = "203.0.113.10"


class Harness:
    """A Decoy with an in-memory sink and a clock the test controls."""

    def __init__(self, **overrides: Any) -> None:
        settings: dict[str, Any] = {
            "sensor_id": "do-nyc3-01",
            "bait_seed": "unit-test-seed",
            "public_host": PUBLIC_HOST,
            "llm_delay": False,
            **overrides,
        }
        self.cfg = Config(**settings)
        self.sink = ListSink()
        self.decoy = Decoy(self.cfg, self.sink)
        self.bait = self.decoy.bait
        self.time = 1000.0
        self.decoy.clock = lambda: self.time

    def advance(self, seconds: float) -> None:
        self.time += seconds

    def client(self, port: int = 8080, ip: str = ATTACKER, tls: bool = False) -> TestClient:
        scheme = "https" if tls else "http"
        return TestClient(
            self.decoy, base_url=f"{scheme}://testserver:{port}", client=(ip, 40000), follow_redirects=False
        )

    @property
    def events(self) -> list[dict[str, Any]]:
        return self.sink.events

    @property
    def last(self) -> dict[str, Any]:
        return self.sink.events[-1]

    def admin_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.bait.api_key('web.env.apikey')}"}


@pytest.fixture
def h() -> Harness:
    return Harness()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_jwt(header: dict[str, Any], claims: dict[str, Any], signature: str = "") -> str:
    return f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}.{signature}"
