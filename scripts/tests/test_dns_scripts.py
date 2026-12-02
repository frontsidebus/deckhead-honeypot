"""dns-snapshot.sh and dns-compare.sh, with a stub `dig` so nothing leaves the machine."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# Answers per (server, type, name). "old" and "new" stand for the two sides.
STUB = r"""#!/usr/bin/env bash
server="" args=()
for a in "$@"; do
  case $a in
    @*) server=${a#@} ;;
    +*) ;;
    *) args+=("$a") ;;
  esac
done
type=${args[0]} name=${args[1]}
if [[ $type == NS ]]; then echo "old.ns.example.net."; exit 0; fi
key="$server|$type|$name"
while IFS= read -r line; do
  [[ ${line%%=*} == "$key" ]] && echo "${line#*=}"
done < "$DIG_STUB_DATA"
exit 0
"""


def run(tmp_path: Path, data: list[str], cmd: list[str]) -> subprocess.CompletedProcess[str]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    dig = bindir / "dig"
    dig.write_text(STUB)
    dig.chmod(dig.stat().st_mode | stat.S_IEXEC)
    datafile = tmp_path / "answers"
    datafile.write_text("\n".join(data) + "\n")
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "DIG_STUB_DATA": str(datafile)}
    return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)


def outputs(tmp_path: Path, records: list[dict[str, str]]) -> str:
    f = tmp_path / "out.json"
    f.write_text(json.dumps({"zone": {"value": "example.test"}, "name_servers": {"value": ["new.ns.example.net"]}, "records": {"value": records}}))
    return str(f)


def test_compare_passes_when_answers_match_and_reports_new_names(tmp_path: Path) -> None:
    recs = [
        {"name": "chat.example.test", "type": "A", "content": "192.0.2.20"},
        {"name": "deckhead.example.test", "type": "A", "content": "192.0.2.30"},
    ]
    r = run(tmp_path, [
        "old.ns.example.net.|A|chat.example.test=192.0.2.20",
        "new.ns.example.net|A|chat.example.test=192.0.2.20",
        "new.ns.example.net|A|deckhead.example.test=192.0.2.30",
    ], ["bash", str(REPO / "scripts/dns-compare.sh"), "--json", outputs(tmp_path, recs)])
    assert r.returncode == 0, r.stderr
    assert "same   A     chat.example.test" in r.stdout
    assert "new    A     deckhead.example.test" in r.stdout


def test_compare_fails_on_a_different_answer(tmp_path: Path) -> None:
    recs = [{"name": "chat.example.test", "type": "A", "content": "192.0.2.21"}]
    r = run(tmp_path, [
        "old.ns.example.net.|A|chat.example.test=192.0.2.20",
        "new.ns.example.net|A|chat.example.test=192.0.2.21",
    ], ["bash", str(REPO / "scripts/dns-compare.sh"), "--json", outputs(tmp_path, recs)])
    assert r.returncode == 1
    assert "DIFF" in r.stdout and "do not change nameservers" in r.stderr


def test_compare_fails_when_the_new_side_is_missing_a_record(tmp_path: Path) -> None:
    recs = [{"name": "chat.example.test", "type": "A", "content": "192.0.2.20"}]
    r = run(tmp_path, ["old.ns.example.net.|A|chat.example.test=192.0.2.20"],
            ["bash", str(REPO / "scripts/dns-compare.sh"), "--json", outputs(tmp_path, recs)])
    assert r.returncode == 1


def test_snapshot_prints_tfvars_entries(tmp_path: Path) -> None:
    r = run(tmp_path, [
        "old.ns.example.net.|A|example.test=192.0.2.20",
        "old.ns.example.net.|MX|example.test=10 mx.example.test.",
        'old.ns.example.net.|TXT|example.test="v=spf1 -all"',
        "old.ns.example.net.|A|chat.example.test=192.0.2.20",
        "old.ns.example.net.|CNAME|www.example.test=example.test.",
    ], ["bash", str(REPO / "scripts/dns-snapshot.sh"), "example.test", "chat", "www"])
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert 'apex_a_1 = { name = "example.test", type = "A", content = "192.0.2.20" }' in out
    assert 'type = "MX", content = "mx.example.test", priority = 10' in out
    assert 'type = "TXT", content = "v=spf1 -all"' in out
    assert 'chat_a_1 = { name = "chat.example.test", type = "A", content = "192.0.2.20" }' in out
    assert 'www_cname_1 = { name = "www.example.test", type = "CNAME", content = "example.test" }' in out
    assert out.startswith("records = {") and out.rstrip().endswith("}")
