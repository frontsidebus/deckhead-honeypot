"""fingerprint.py: what a sensor reports about itself, and how the report gets to the raw bucket.

Nothing here talks to AWS. The request signature is checked against one computed by botocore for
the same request, credentials and clock.
"""

from __future__ import annotations

import calendar
import importlib.util
import json
import os
import re

import pytest

from conftest import SENSOR

NOW = float(calendar.timegm((2026, 12, 4, 3, 0, 0)))
CREDS = {"key": "TESTKEYID", "secret": "not-a-real-secret", "token": "not-a-real-token"}


@pytest.fixture()
def fp():
    spec = importlib.util.spec_from_file_location("fingerprint", SENSOR / "fingerprint.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_tree_hash_changes_with_content_names_and_links_and_ignores_compiled_python(fp, tmp_path):
    root = tmp_path / "bundle"
    (root / "sensor").mkdir(parents=True)
    (root / "sensor/a.py").write_text("one")
    (root / "b.txt").write_text("two")
    first = fp.tree_hash(str(root))
    assert re.fullmatch(r"[0-9a-f]{64}", first) and fp.tree_hash(str(root)) == first

    (root / "sensor/__pycache__").mkdir()
    (root / "sensor/__pycache__/a.cpython-312.pyc").write_bytes(b"x")
    (root / "stray.pyc").write_bytes(b"x")
    assert fp.tree_hash(str(root)) == first, "compiled Python appears by itself and is not a change"

    (root / "b.txt").write_text("TWO")
    changed = fp.tree_hash(str(root))
    assert changed != first
    (root / "b.txt").write_text("two")
    (root / "b.txt").rename(root / "c.txt")
    assert fp.tree_hash(str(root)) not in (first, changed), "a rename is a change"
    (root / "c.txt").rename(root / "b.txt")
    os.symlink("/bin/sh", root / "sensor/link")
    assert fp.tree_hash(str(root)) != first, "a new link is a change"
    assert fp.tree_hash(str(tmp_path / "missing")) == "absent"


def test_the_firewall_hash_ignores_packet_counters_and_nothing_else(fp, monkeypatch):
    rules = "table inet deckhead {\n chain input {\n  tcp dport 22 accept\n  counter packets %d bytes %d drop\n }\n}\n"
    monkeypatch.setattr(fp, "command", lambda *a: rules % (1, 60))
    quiet = fp.firewall()
    monkeypatch.setattr(fp, "command", lambda *a: rules % (9000, 540000))
    assert fp.firewall() == quiet
    monkeypatch.setattr(fp, "command", lambda *a: (rules % (1, 60)).replace("dport 22", "dport 2222"))
    assert fp.firewall() != quiet


def test_images_are_the_ids_of_what_runs_in_the_project(fp, monkeypatch):
    calls = []

    def docker(*args):
        calls.append(args)
        if args[1] == "ps":
            return "deckhead-cowrie-1\ndeckhead-vector-1\n"
        return "vector=sha256:bbb\ncowrie=sha256:aaa\n"

    monkeypatch.setattr(fp, "command", docker)
    first = fp.images()
    assert "label=com.docker.compose.project=deckhead" in calls[0]
    assert calls[1][-2:] == ("deckhead-cowrie-1", "deckhead-vector-1")
    monkeypatch.setattr(fp, "command", lambda *a: "x\n" if a[1] == "ps" else "cowrie=sha256:aaa\nvector=sha256:bbb\n")
    assert fp.images() == first, "order does not matter"
    monkeypatch.setattr(fp, "command", lambda *a: "x\n" if a[1] == "ps" else "cowrie=sha256:aaa\nvector=sha256:ccc\n")
    assert fp.images() != first
    monkeypatch.setattr(fp, "command", lambda *a: "")
    assert fp.images() == "none"


def test_listening_ports_come_from_the_kernel_table(fp, tmp_path):
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (tmp_path / "tcp").write_text(head + "   0: 00000000:0016 00000000:0000 0A 0 0 0\n   1: 0100007F:26B7 00000000:0000 0A 0 0 0\n"
                                  "   2: 0A000001:0016 0A000002:C350 01 0 0 0\n")  # fmt: skip
    (tmp_path / "tcp6").write_text(head + "   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0 0 0\n")
    assert fp.listening(str(tmp_path)) == [22, 80, 9911], "listening sockets only; an established connection is not one"
    assert fp.listening(str(tmp_path / "missing")) == []


def test_an_item_that_cannot_be_read_says_so_and_the_rest_are_still_reported(fp, monkeypatch):
    def gone(*args):
        raise OSError("no such tool")

    monkeypatch.setattr(fp, "command", gone)
    monkeypatch.setattr(fp, "sshd_running", lambda: False)
    items = fp.collect()
    assert items["firewall"] == "error: OSError" and items["images"] == "error: OSError"
    assert set(items) == {"firewall", "images", "bundle", "config", "units", "accounts", "access", "listening", "sshd_running", "kernel"}
    assert items["sshd_running"] is False and isinstance(items["listening"], list)


def test_the_first_report_is_the_baseline_and_later_ones_name_what_differs(fp, tmp_path, monkeypatch):
    monkeypatch.setattr(fp, "boot_time", lambda: int(NOW) - 3600)
    state = str(tmp_path / "state")
    items = {"firewall": "a" * 64, "images": "b" * 64, "listening": [22, 80], "sshd_running": False}
    first = fp.build_report("do-nyc3-01", items, NOW, state)
    assert first == {"v": 1, "sensor": "do-nyc3-01", "at": "2026-12-04T03:00:00Z", "boot_at": "2026-12-04T02:00:00Z",
                     "baseline_at": "2026-12-04T03:00:00Z", "changed": [], "items": items}  # fmt: skip
    assert oct(os.stat(state).st_mode & 0o777) == "0o700"

    later = fp.build_report("do-nyc3-01", {**items, "listening": [22, 80, 4444], "sshd_running": True, "extra": "x"}, NOW + 300, state)
    assert later["changed"] == ["extra", "listening", "sshd_running"]
    assert later["baseline_at"] == "2026-12-04T03:00:00Z" and later["at"] == "2026-12-04T03:05:00Z"
    assert fp.build_report("do-nyc3-01", items, NOW + 600, state)["changed"] == [], "going back to the baseline clears it"

    (tmp_path / "state/baseline.json").write_text("not json")
    assert fp.build_report("do-nyc3-01", items, NOW + 900, state)["baseline_at"] == "2026-12-04T03:15:00Z", "an unreadable baseline is replaced"


def test_the_upload_is_signed_as_botocore_would_sign_it(fp):
    body = b'{"sensor":"do-nyc3-01"}'
    request = fp.signed_put("deckhead-raw-000000000000", "us-east-1", "raw/health/do-nyc3-01/latest.json", body, CREDS, NOW)
    headers = {k.lower(): v for k, v in request.header_items()}
    assert request.get_method() == "PUT"
    assert request.full_url == "https://deckhead-raw-000000000000.s3.us-east-1.amazonaws.com/raw/health/do-nyc3-01/latest.json"
    assert request.data == body
    # botocore 1.x S3SigV4Auth, same request, credentials and clock.
    assert headers["authorization"] == (
        "AWS4-HMAC-SHA256 Credential=TESTKEYID/20261204/us-east-1/s3/aws4_request, "
        "SignedHeaders=content-md5;content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, "
        "Signature=e8b83dd98c5faf43fcf2e0ba07b7d8a7347d3208dfe76e86f989ba16fdbf7a31"
    )
    assert headers["content-md5"], "the raw bucket has Object Lock, which refuses a PutObject without it"
    assert headers["x-amz-security-token"] == CREDS["token"]


def test_credentials_are_asked_of_the_local_signer_the_imdsv2_way(fp, monkeypatch):
    seen = []

    def http(request, timeout=20.0):
        seen.append((request.get_method(), request.full_url, dict(request.header_items())))
        if request.full_url.endswith("/latest/api/token"):
            return b"tok"
        if request.full_url.endswith("/security-credentials/"):
            return b"deckhead-sensor\n"
        return json.dumps({"AccessKeyId": "k", "SecretAccessKey": "s", "Token": "t", "Expiration": "x"}).encode()

    monkeypatch.setattr(fp, "_http", http)
    assert fp.credentials() == {"key": "k", "secret": "s", "token": "t"}
    assert [(m, u) for m, u, _ in seen] == [
        ("PUT", "http://127.0.0.1:9911/latest/api/token"),
        ("GET", "http://127.0.0.1:9911/latest/meta-data/iam/security-credentials/"),
        ("GET", "http://127.0.0.1:9911/latest/meta-data/iam/security-credentials/deckhead-sensor"),
    ]
    assert all(h.get("X-aws-ec2-metadata-token") == "tok" for _, _, h in seen[1:])


def test_a_run_sends_one_small_report_to_the_sensors_own_prefix_and_never_a_secret(fp, tmp_path, monkeypatch, capsys):
    env = tmp_path / "compose.env"
    env.write_text("SENSOR_ID=do-nyc3-01\nAWS_REGION=us-east-1\nRAW_BUCKET=deckhead-raw-000000000000\n")
    secret = tmp_path / "etc/pki/sensor.key"
    secret.parent.mkdir(parents=True)
    secret.write_text("key material SECRETSECRET\n")
    monkeypatch.setattr(fp, "ENV_FILE", str(env))
    monkeypatch.setattr(fp, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(fp, "CONFIG_ROOT", str(tmp_path / "etc"))
    monkeypatch.setattr(fp, "BUNDLE_ROOT", str(tmp_path / "opt"))
    monkeypatch.setattr(fp, "UNIT_ROOT", str(tmp_path / "units"))
    monkeypatch.setattr(fp, "command", lambda *a: "")
    monkeypatch.setattr(fp, "sshd_running", lambda: False)
    monkeypatch.setattr(fp, "credentials", lambda: CREDS)
    sent = []
    monkeypatch.setattr(fp, "_http", lambda request, timeout=20.0: sent.append(request) or b"")

    assert fp.main() == 0
    assert len(sent) == 1 and sent[0].full_url.endswith("/raw/health/do-nyc3-01/latest.json")
    report = json.loads(sent[0].data)
    assert report["sensor"] == "do-nyc3-01" and report["changed"] == [] and report["v"] == 1
    assert len(sent[0].data) < 2000
    assert b"SECRETSECRET" not in sent[0].data and CREDS["secret"].encode() not in sent[0].data
    assert re.fullmatch(r"[0-9a-f]{64}", report["items"]["config"])

    secret.write_text("key material REPLACED\n")
    assert fp.main() == 0
    assert json.loads(sent[1].data)["changed"] == ["config"]
    assert "differs from the baseline" in capsys.readouterr().out


def test_a_refused_upload_is_reported_without_the_reply(fp, tmp_path, monkeypatch, capsys):
    import urllib.error

    env = tmp_path / "compose.env"
    env.write_text("SENSOR_ID=do-nyc3-01\nAWS_REGION=us-east-1\nRAW_BUCKET=deckhead-raw-000000000000\n")
    monkeypatch.setattr(fp, "ENV_FILE", str(env))
    monkeypatch.setattr(fp, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(fp, "collect", lambda: {"firewall": "a"})
    monkeypatch.setattr(fp, "credentials", lambda: CREDS)

    def refuse(request, timeout=20.0):
        raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, None)

    monkeypatch.setattr(fp, "_http", refuse)
    assert fp.main() == 1
    assert capsys.readouterr().out.strip().endswith("deckhead-fingerprint: upload refused: HTTP 403")

    monkeypatch.setattr(fp, "ENV_FILE", str(tmp_path / "missing.env"))
    assert fp.main() == 1


def test_fingerprint_units_and_bootstrap():
    service = (SENSOR / "systemd/deckhead-fingerprint.service").read_text()
    timer = (SENSOR / "systemd/deckhead-fingerprint.timer").read_text()
    assert "ExecStart=/usr/bin/python3 /opt/deckhead/sensor/fingerprint.py\n" in service
    assert "Type=oneshot" in service and "NoNewPrivileges=yes" in service
    assert "OnCalendar=*:2/5\n" in timer and "WantedBy=timers.target" in timer
    bootstrap = (SENSOR / "bootstrap.sh").read_text()
    for unit in ("deckhead-fingerprint.service", "deckhead-fingerprint.timer"):
        assert f'install -m 0644 "$SENSOR_DIR/systemd/{unit}" /etc/systemd/system/{unit}' in bootstrap
    assert "systemctl enable --now deckhead-fingerprint.timer" in bootstrap
    main = bootstrap[bootstrap.index("\nmain() {") :]
    assert main.index("start_stack") < main.index("start_fingerprint") < main.index('log "done'), "the baseline is taken when everything is in place"
    text = (SENSOR / "fingerprint.py").read_text()
    imports = set(re.findall(r"^\s*(?:import|from) ([a-z0-9_.]+)", text, re.M))
    assert imports <= {"__future__", "base64", "datetime", "glob", "hashlib", "hmac", "json", "os", "re", "subprocess", "sys", "time",
                       "urllib.error", "urllib.request"}, "standard library only: nothing is installed on a sensor for this"  # fmt: skip
