"""Shared pytest setup: offline, no Quickwit, no network.

The app package is loaded under the unique name `deckhead_console` (its name in the image) so it
cannot collide with another `app` package when several components' tests run in one process.
`deckhead_bait` is the real shared library from the repo's `lib/`.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
CONSOLE = TESTS.parent
REPO = CONSOLE.parent.parent
APP_DIR = CONSOLE / "app"
HUNTS_DIR = REPO / "detections" / "hunts"

sys.path.insert(0, str(REPO / "lib"))
sys.path.insert(0, str(TESTS))

if "deckhead_console" not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        "deckhead_console", APP_DIR / "__init__.py", submodule_search_locations=[str(APP_DIR)]
    )
    assert _spec and _spec.loader
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["deckhead_console"] = _mod
    _spec.loader.exec_module(_mod)

import deckhead_bait  # noqa: E402
from deckhead_console import bait as bait_mod  # noqa: E402
from deckhead_console.config import Settings  # noqa: E402
from deckhead_console.main import create_app  # noqa: E402
from fake_quickwit import FakeQuickwit  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

SEED = "test-seed-not-a-secret"
SENSORS = ("do-nyc3-01", "li-us-east-01")
NOW = 1_795_341_600.0  # 2026-11-22T10:00:00Z


@pytest.fixture
def now() -> float:
    return NOW


@pytest.fixture
def bait_ctx():
    return bait_mod.context(SEED, SENSORS)


@pytest.fixture
def placements() -> dict:
    """Two placements on different surfaces, picked from whichever deckhead_bait is loaded."""
    by_surface: dict[str, str] = {}
    for name, p in bait_mod.placements().items():
        by_surface.setdefault(p["surface"], name)
    assert len(by_surface) >= 2, "need placements on at least two surfaces"
    return by_surface


@pytest.fixture
def tok():
    return lambda sensor, placement: deckhead_bait.token(SEED, sensor, placement)


@pytest.fixture
def fake() -> FakeQuickwit:
    return FakeQuickwit()


@pytest.fixture
def settings() -> Settings:
    return Settings(quickwit_url="http://quickwit.test:7280", bait_seed=SEED, sensor_ids=SENSORS, hunts_dir=HUNTS_DIR)


@pytest.fixture
def client(fake, settings):
    app = create_app(settings, transport=fake.transport(), clock=lambda: NOW)
    with TestClient(app) as c:
        yield c


def run(coro):
    return asyncio.run(coro)
