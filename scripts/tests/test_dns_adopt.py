"""scripts/dns-adopt.sh against a stub curl, then real `terraform validate` of its output."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "dns-adopt.sh"
ZONE_ID = "0123456789abcdef0123456789abcdef"
ACCOUNT_ID = "fedcba9876543210fedcba9876543210"
TOKEN = "stub-token-value"

CURL = r"""#!/usr/bin/env bash
echo "curl $*" >> "$STUB_DIR/log"
cat > "$STUB_DIR/stdin"
url=${!#}
case $url in
  */zones\?name=*) cat "$STUB_DIR/zones.json" ;;
  */dns_records*) cat "$STUB_DIR/records.json" ;;
  *) exit 22 ;;
esac
"""


def rec(i: int, name: str, type_: str, content: str, **extra: object) -> dict[str, object]:
    return {"id": f"{i:032x}", "name": name, "type": type_, "content": content, "ttl": 1, "proxied": False, **extra}


RECORDS = [
    rec(1, "example.test", "A", "192.0.2.20", proxied=True),
    rec(2, "chat.example.test", "A", "192.0.2.20", ttl=600),
    rec(3, "example.test", "MX", "mx2.example.test", priority=20, ttl=3600),
    rec(4, "example.test", "MX", "mx1.example.test", priority=10, ttl=3600),
    rec(5, "example.test", "TXT", '"v=spf1 include:${x} %{y} -all"'),
    rec(6, "_dmarc.example.test", "TXT", '"v=DMARC1; p=none"'),
    rec(7, "_sip._tcp.example.test", "SRV", "1 1 5060 sip.example.test"),
]


@pytest.fixture
def box(tmp_path: Path) -> Path:
    (tmp_path / "root" / "terraform" / "stacks" / "zone").mkdir(parents=True)
    curl = tmp_path / "bin" / "curl"
    curl.parent.mkdir()
    curl.write_text(CURL)
    curl.chmod(curl.stat().st_mode | stat.S_IEXEC)
    write_api(tmp_path, RECORDS)
    return tmp_path


def write_api(box: Path, records: list[dict[str, object]], total: int | None = None, zones: int = 1) -> None:
    zone = {"id": ZONE_ID, "name": "example.test", "account": {"id": ACCOUNT_ID}}
    (box / "zones.json").write_text(json.dumps({"success": True, "result": [zone] * zones}))
    info = {"total_count": len(records) if total is None else total}
    (box / "records.json").write_text(json.dumps({"success": True, "result": records, "result_info": info}))


def run(box: Path, *args: str, token: str | None = TOKEN) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PATH": f"{box / 'bin'}:{os.environ['PATH']}",
        "DECKHEAD_ROOT": str(box / "root"),
        "STUB_DIR": str(box),
    }
    env.pop("CLOUDFLARE_API_TOKEN", None)
    if token is not None:
        env["CLOUDFLARE_API_TOKEN"] = token
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=env, check=False)


def zone_dir(box: Path) -> Path:
    return box / "root" / "terraform" / "stacks" / "zone"


def test_writes_tfvars_and_one_import_per_record(box: Path) -> None:
    r = run(box, "example.test")
    assert r.returncode == 0, r.stderr
    tfvars = (zone_dir(box) / "terraform.tfvars").read_text()
    imports = (zone_dir(box) / "imports.tf").read_text()
    assert f'cloudflare_account_id = "{ACCOUNT_ID}"' in tfvars
    assert 'apex_a_1 = { name = "example.test", type = "A", content = "192.0.2.20", ttl = 300 }' in tfvars
    assert 'chat_a_1 = { name = "chat.example.test", type = "A", content = "192.0.2.20", ttl = 600 }' in tfvars
    assert "\n  _dmarc_txt_1 = " in tfvars
    assert imports.count("import {") == 7  # the zone and six records
    assert f'to = cloudflare_zone.this\n  id = "{ZONE_ID}"' in imports
    assert f'this["chat_a_1"]\n  id = "{ZONE_ID}/{2:032x}"' in imports


def test_same_name_and_type_get_stable_keys_with_priority(box: Path) -> None:
    assert run(box, "example.test").returncode == 0
    tfvars = (zone_dir(box) / "terraform.tfvars").read_text()
    assert 'apex_mx_1 = { name = "example.test", type = "MX", content = "mx1.example.test", ttl = 3600, priority = 10 }' in tfvars
    assert 'apex_mx_2 = { name = "example.test", type = "MX", content = "mx2.example.test", ttl = 3600, priority = 20 }' in tfvars
    imports = (zone_dir(box) / "imports.tf").read_text()
    assert f'this["apex_mx_1"]\n  id = "{ZONE_ID}/{4:032x}"' in imports


def test_template_markers_in_content_are_escaped(box: Path) -> None:
    assert run(box, "example.test").returncode == 0
    tfvars = (zone_dir(box) / "terraform.tfvars").read_text()
    assert r'content = "\"v=spf1 include:$${x} %%{y} -all\""' in tfvars


def test_reports_proxied_and_skipped_records(box: Path) -> None:
    r = run(box, "example.test")
    assert "PROXIED" in r.stdout and r.stdout.count("PROXIED") == 1
    assert "skipped SRV" in r.stdout
    assert "_sip" not in (zone_dir(box) / "terraform.tfvars").read_text()


def test_token_goes_over_stdin_only(box: Path) -> None:
    r = run(box, "example.test")
    assert TOKEN not in (box / "log").read_text()
    assert TOKEN in (box / "stdin").read_text()
    assert TOKEN not in r.stdout + r.stderr
    for name in ("terraform.tfvars", "imports.tf"):
        assert TOKEN not in (zone_dir(box) / name).read_text()
        assert stat.S_IMODE((zone_dir(box) / name).stat().st_mode) == 0o600


def test_existing_files_are_kept_without_force(box: Path) -> None:
    (zone_dir(box) / "terraform.tfvars").write_text("mine\n")
    assert run(box, "example.test").returncode == 1
    assert (zone_dir(box) / "terraform.tfvars").read_text() == "mine\n"
    assert not (box / "log").exists()
    assert run(box, "example.test", "--force").returncode == 0
    assert "mine" not in (zone_dir(box) / "terraform.tfvars").read_text()


def test_stops_when_not_every_record_was_returned(box: Path) -> None:
    write_api(box, RECORDS, total=len(RECORDS) + 5)
    assert run(box, "example.test").returncode == 1
    assert not (zone_dir(box) / "terraform.tfvars").exists()


def test_stops_when_the_zone_is_not_visible(box: Path) -> None:
    write_api(box, RECORDS, zones=0)
    assert run(box, "example.test").returncode == 1
    assert not (zone_dir(box) / "imports.tf").exists()


def test_api_error_is_reported_without_writing(box: Path) -> None:
    (box / "zones.json").write_text(json.dumps({"success": False, "errors": [{"code": 10000, "message": "auth"}]}))
    r = run(box, "example.test")
    assert r.returncode == 1 and "10000" in r.stderr
    assert not (zone_dir(box) / "terraform.tfvars").exists()


@pytest.mark.parametrize("args,token", [([], TOKEN), (["--bogus"], TOKEN), (["a.test", "b.test"], TOKEN), (["example.test"], None)])
def test_bad_usage_makes_no_request(box: Path, args: list[str], token: str | None) -> None:
    assert run(box, *args, token=token).returncode != 0
    assert not (box / "log").exists()


@pytest.mark.skipif(not (REPO / "terraform/stacks/zone/.terraform").is_dir(), reason="zone stack not initialised")
def test_output_is_valid_for_the_real_zone_stack(box: Path, tmp_path: Path) -> None:
    """The generated files must parse and their import addresses must exist in the stack."""
    assert run(box, "example.test").returncode == 0
    work = tmp_path / "tf" / "stacks" / "zone"
    shutil.copytree(REPO / "terraform/stacks/zone", work, symlinks=True,
                    ignore=shutil.ignore_patterns("terraform.tfvars", "imports.tf", "backend.hcl"))
    shutil.copytree(REPO / "terraform/modules", tmp_path / "tf" / "modules", ignore=shutil.ignore_patterns(".terraform"))
    for name in ("terraform.tfvars", "imports.tf"):
        shutil.copy(zone_dir(box) / name, work)
    r = subprocess.run(["terraform", f"-chdir={work}", "validate", "-no-color"], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stdout + r.stderr
