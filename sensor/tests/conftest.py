"""Shared paths and loaders. Everything here is offline and read-only."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

SENSOR = Path(__file__).resolve().parents[1]
REPO = SENSOR.parent

# ARCHITECTURE.md section 7: host port -> container port.
CONTRACT_PORTS = {
    "cowrie": {22: 2222, 23: 2223},
    "decoy": {80: 8080, 443: 8443, 8080: 8081, 11434: 11434, 8000: 8000, 3000: 3000, 2375: 2375, 8787: 8787, 8888: 8888},
}
SENSOR_ENV = {
    "SENSOR_ID": "do-nyc3-01",
    "SENSOR_PROVIDER": "digitalocean",
    "AWS_REGION": "us-east-1",
    "RAW_BUCKET": "deckhead-raw-000000000000",
    "ARTIFACTS_BUCKET": "deckhead-artifacts-000000000000",
    "BUNDLE_KEY": "sensor/bundle-" + "0" * 64 + ".zip",
    "BUNDLE_SHA256": "0" * 64,
    "TRUST_ANCHOR_ARN": "arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/11111111-1111-1111-1111-111111111111",
    "PROFILE_ARN": "arn:aws:rolesanywhere:us-east-1:000000000000:profile/22222222-2222-2222-2222-222222222222",
    "ROLE_ARN": "arn:aws:iam::000000000000:role/deckhead-sensor",
    "BAIT_SEED": "test-seed-not-a-real-secret-0001",
    "PERSONA": "default",
    "ADMIN_SSH_PORT": "",
}


@pytest.fixture(scope="session")
def compose() -> dict:
    return yaml.safe_load((SENSOR / "compose.yaml").read_text())


@pytest.fixture(scope="session")
def services(compose) -> dict:
    return compose["services"]


@pytest.fixture(scope="session")
def vector_config() -> dict:
    return yaml.safe_load((SENSOR / "vector/vector.yaml").read_text())


def run_bootstrap(destdir: Path, env_overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    etc = destdir / "etc/deckhead"
    etc.mkdir(parents=True, exist_ok=True)
    values = dict(SENSOR_ENV, **(env_overrides or {}))
    (etc / "sensor.env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    env = dict(os.environ, DECKHEAD_IFACE="eth0", DECKHEAD_PUBLIC_IP="192.0.2.10", DECKHEAD_HOME_NET="192.0.2.10,10.16.0.5")
    return subprocess.run(
        ["bash", str(SENSOR / "bootstrap.sh"), "--destdir", str(destdir)],
        env=env, capture_output=True, text=True, check=False,
    )


@pytest.fixture(scope="session")
def rendered(tmp_path_factory) -> Path:
    """Configuration rendered by `bootstrap.sh --destdir` into a scratch directory."""
    dest = tmp_path_factory.mktemp("sensor-root")
    result = run_bootstrap(dest)
    assert result.returncode == 0, result.stderr
    return dest / "etc/deckhead"


@pytest.fixture(scope="session")
def bait_lib():
    sys.path.insert(0, str(REPO / "lib"))
    import deckhead_bait

    return deckhead_bait
