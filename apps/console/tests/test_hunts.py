"""Schema validation for every shipped hunt, plus the loader's rejections."""

from __future__ import annotations

import re

import pytest
import yaml
from conftest import HUNTS_DIR
from deckhead_console import config, hunts
from deckhead_console.fields import KNOWN_FIELDS
from deckhead_console.scoring import SIGNALS
from fake_quickwit import compile_query

FILES = sorted(HUNTS_DIR.glob("*.yaml"))
GOOD = {
    "id": "example-hunt", "title": "t", "description": "d", "index": "deckhead-decoy", "query": "tags:self_verify",
    "window": "24h", "columns": ["timestamp", "src_ip"], "references": [], "false_positives": [],
}  # fmt: skip


def test_hunts_are_shipped():
    assert 15 <= len(FILES) <= 40
    assert not list(HUNTS_DIR.glob("*.yml")), "use the .yaml extension"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_shipped_hunt_is_valid(path):
    h = hunts.load_file(path)
    assert h.id == path.stem and h.index in config.INDEXES
    assert h.references and h.false_positives, "every hunt documents its source and how it can be wrong"
    assert 60 <= h.window_s <= config.MAX_RANGE_S
    known = set(KNOWN_FIELDS[h.index]) | hunts.PSEUDO_COLUMNS
    assert set(h.columns) <= known, set(h.columns) - known
    assert set(h.group_by) <= known
    compile_query(h.query)  # parses in the subset of the query language the fake understands
    for name in re.findall(r"([A-Za-z_][\w.\-]*):", h.query):
        assert name in known or name.startswith("http.request.headers."), f"query uses unknown field {name}"
    # nothing site-specific: no private or real addresses, no real hostnames
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|amazonaws|\.internal\b", path.read_text())


def test_shipped_hunts_have_unique_ids_and_cover_all_indexes():
    loaded, errors = hunts.load_dir(HUNTS_DIR)
    assert errors == [] and len(loaded) == len(FILES)
    assert {h.index for h in loaded.values()} == set(config.INDEXES)
    assert {h.signal for h in loaded.values() if h.signal} <= set(SIGNALS)


def test_parse_accepts_minimal_and_optional_keys():
    assert hunts.parse(GOOD).window_s == 86_400
    h = hunts.parse({**GOOD, "signal": "self_verify", "group_by": ["src_ip", "sensor"]})
    assert h.signal == "self_verify" and h.group_by == ("src_ip", "sensor")
    assert hunts.parse({**GOOD, "index": "deckhead-cowrie", "columns": ["timestamp", "_bait"], "annotate": "bait"}).annotate == "bait"


@pytest.mark.parametrize(
    "patch",
    [
        {"index": "otel-logs-v0_9"},
        {"index": "deckhead-decoy/../x"},
        {"id": "../../etc/passwd"},
        {"id": "UPPER"},
        {"query": ""},
        {"query": "x" * 5000},
        {"window": "90d"},
        {"window": "1y"},
        {"window": 24},
        {"columns": []},
        {"columns": ["bad field"]},
        {"columns": ["a"] * 13},
        {"columns": ["_bait"]},
        {"signal": "made_up"},
        {"references": ["http://insecure.example.test"]},
        {"references": "https://x.example.test"},
        {"group_by": ["a", "b", "c"]},
        {"annotate": "everything"},
        {"extra": 1},
    ],
)
def test_parse_rejects(patch):
    with pytest.raises(hunts.HuntError):
        hunts.parse({**GOOD, **patch})


def test_parse_rejects_missing_keys_and_non_mappings():
    for key in hunts.REQUIRED:
        with pytest.raises(hunts.HuntError):
            hunts.parse({k: v for k, v in GOOD.items() if k != key})
    with pytest.raises(hunts.HuntError):
        hunts.parse(["not", "a", "mapping"])


def test_load_dir_reports_bad_files_without_failing(tmp_path):
    (tmp_path / "example-hunt.yaml").write_text(yaml.safe_dump(GOOD))
    (tmp_path / "wrong-name.yaml").write_text(yaml.safe_dump(GOOD))
    (tmp_path / "broken.yaml").write_text("id: [unclosed")
    (tmp_path / "unsafe.yaml").write_text("!!python/object/apply:os.system ['true']")
    (tmp_path / "big.yaml").write_text("#" * (hunts.MAX_FILE_BYTES + 1))
    (tmp_path / "notes.txt").write_text("ignored")
    loaded, errors = hunts.load_dir(tmp_path)
    assert list(loaded) == ["example-hunt"]
    assert sorted(e["file"] for e in errors) == ["big.yaml", "broken.yaml", "unsafe.yaml", "wrong-name.yaml"]
    assert hunts.load_dir(tmp_path / "missing")[0] == {}
