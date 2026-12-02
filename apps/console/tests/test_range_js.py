"""The time-range picker is plain JavaScript, so its tests run under Node's built-in runner.

This wrapper makes `pytest apps/console/tests` (and so CI) run them. No npm packages are involved.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
STATIC = HERE.parent / "app" / "static"
JS_TESTS = sorted((HERE / "js").glob("*.test.mjs"))


def test_node_suite_passes():
    assert JS_TESTS, "no JavaScript tests found"
    node = shutil.which("node")
    if node is None:
        # A skip in CI would hide the whole suite behind a green tick.
        if os.environ.get("CI"):
            pytest.fail("node is not on PATH; the console JavaScript tests cannot run")
        pytest.skip("node is not installed")
    # Files are listed one by one: what `node --test <dir>` means changed between Node 20 and 22.
    run = subprocess.run([node, "--test", *map(str, JS_TESTS)], cwd=HERE, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, f"node --test failed\n{run.stdout}\n{run.stderr}"


def test_no_datetime_local_inputs_are_shipped():
    """Browsers render datetime-local in local time and hand back "" for a half-filled field; the picker takes UTC text instead."""
    shipped = [p for p in sorted(STATIC.rglob("*")) if p.suffix in {".js", ".css", ".html"}]
    assert any(p.suffix == ".js" for p in shipped) and any(p.suffix == ".css" for p in shipped)
    hits = [p.relative_to(STATIC).as_posix() for p in shipped if "datetime-local" in p.read_text(encoding="utf-8")]
    assert hits == [], f"datetime-local is still mentioned in {hits}"
