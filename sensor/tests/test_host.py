"""bootstrap.sh --destdir rendering, nftables, systemd units, Suricata files."""

from __future__ import annotations

import re
import stat

import yaml

from conftest import REPO, SENSOR, SENSOR_ENV, run_bootstrap

NFT = (SENSOR / "nftables/deckhead.nft").read_text()


def _chain(name: str) -> str:
    match = re.search(r"\tchain %s \{\n(.*?)\n\t\}" % name, NFT, re.S)
    assert match, f"chain {name} not found"
    return "\n".join(line for line in match.group(1).splitlines() if not line.strip().startswith("#"))


# --- rendering ---------------------------------------------------------------

def test_render_writes_expected_files(rendered):
    for rel in ("compose.env", "decoy.env", "signer.env", "deckhead.nft", "deckhead-local.nft", "cowrie/cowrie.cfg",
                "cowrie/userdb.txt", "suricata/deckhead.yaml", "suricata/rules/deckhead.rules"):
        assert (rendered / rel).is_file(), rel


def test_decoy_env_has_the_agreed_keys_and_is_private(rendered):
    path = rendered / "decoy.env"
    keys = [line.split("=", 1)[0] for line in path.read_text().splitlines()]
    assert keys == ["SENSOR_ID", "BAIT_SEED", "PERSONA", "DECOY_PUBLIC_HOST", "DECOY_TLS_CERT", "DECOY_TLS_KEY", "DECOY_LOG_PATH"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "DECOY_PUBLIC_HOST=192.0.2.10\n" in path.read_text()
    assert "DECOY_LOG_PATH=/var/log/deckhead/decoy/events.json\n" in path.read_text()


def test_bait_seed_goes_to_the_decoy_only(rendered):
    seed = SENSOR_ENV["BAIT_SEED"]
    holders = sorted(p.relative_to(rendered).as_posix() for p in rendered.rglob("*") if p.is_file() and seed in p.read_text(errors="replace"))
    assert holders == ["decoy.env", "sensor.env"]


def test_compose_env_and_signer_env(rendered):
    assert (rendered / "compose.env").read_text() == (
        "SENSOR_ID=do-nyc3-01\nAWS_REGION=us-east-1\nRAW_BUCKET=deckhead-raw-000000000000\n"
        "SURICATA_IFACE=eth0\nSURICATA_HOME_NET=[10.16.0.5,192.0.2.10]\n"
    )
    signer = (rendered / "signer.env").read_text()
    assert [line.split("=")[0] for line in signer.splitlines()] == ["AWS_REGION", "TRUST_ANCHOR_ARN", "PROFILE_ARN", "ROLE_ARN"]


def test_no_admin_port_means_no_admin_rule(rendered):
    assert "add element" not in (rendered / "deckhead-local.nft").read_text()


def test_admin_port_is_added_to_the_nft_set(tmp_path):
    result = run_bootstrap(tmp_path, {"ADMIN_SSH_PORT": "22222"})
    assert result.returncode == 0, result.stderr
    assert "add element inet deckhead admin_tcp_ports { 22222 }\n" in (tmp_path / "etc/deckhead/deckhead-local.nft").read_text()


def test_bad_inputs_are_refused(tmp_path):
    for overrides in ({"ADMIN_SSH_PORT": "8080"}, {"ADMIN_SSH_PORT": "22"}, {"SENSOR_ID": "Bad_ID"}, {"BAIT_SEED": ""}):
        result = run_bootstrap(tmp_path / "-".join(overrides.values()).replace("/", "_") or tmp_path, overrides)
        assert result.returncode != 0, overrides


def test_render_reads_exactly_the_contract_keys():
    text = (SENSOR / "render.py").read_text()
    block = re.search(r"SENSOR_ENV_KEYS = \((.*?)\)", text, re.S).group(1)
    assert re.findall(r'"([A-Z0-9_]+)"', block) == list(SENSOR_ENV)


def test_bootstrap_is_strict_and_does_not_source_sensor_env():
    text = (SENSOR / "bootstrap.sh").read_text()
    assert "\nset -euo pipefail\n" in text
    assert not re.search(r"^\s*(\.|source)\s+\S*sensor\.env", text, re.M)
    assert not re.search(r"curl[^\n|]*\|\s*(ba)?sh", text)
    assert "--insecure" not in text and not re.search(r"curl[^\n]*\s-k\s", text)


# --- nftables ----------------------------------------------------------------

def test_nft_touches_only_its_own_table():
    code = "\n".join(line for line in NFT.splitlines() if not line.lstrip().startswith("#"))
    assert "flush" not in code
    assert re.findall(r"^table (\S+ \S+)", NFT, re.M) == ["inet deckhead", "inet deckhead"]
    assert "delete table inet deckhead" in NFT


def test_nft_default_policies():
    assert "type filter hook input priority filter; policy drop;" in _chain("input")
    assert "type filter hook output priority filter; policy drop;" in _chain("output")
    assert "type filter hook forward priority -10; policy accept;" in _chain("forward")


def test_nft_forward_refuses_container_initiated_traffic():
    rules = [line.strip() for line in _chain("forward").splitlines() if line.strip()]
    assert rules[1] == "ip daddr $metadata_v4 jump log_container_drop", "metadata block comes first"
    established = rules.index("ct state established,related accept")
    container = rules.index('iifname { "docker0", "br-*" } jump log_container_drop')
    assert established < container
    assert rules[-1] == 'iifname { "docker0", "br-*" } jump log_container_drop', "nothing may accept after the container drop"
    assert not any("accept" in r and "iifname" in r for r in rules)


def test_nft_input_refuses_containers_reaching_the_host():
    rules = _chain("input")
    assert 'iifname { "docker0", "br-*" } jump log_container_drop' in rules
    assert "tcp dport @admin_tcp_ports ct state new accept" in rules
    assert not re.search(r"tcp dport \{?\s*\d", rules), "no host TCP port is open by number"


def test_nft_output_blocks_always_blocked_ports_before_anything_is_accepted():
    assert re.search(r"set never_out_tcp \{[^}]*elements = \{ 22, 23, 25, 445, 465, 587, 3389 \}", NFT, re.S)
    rules = [line.strip() for line in _chain("output").splitlines() if line.strip()]
    never = rules.index("tcp dport @never_out_tcp jump log_host_drop")
    assert never < rules.index("ct state established,related accept")
    assert all("accept" not in r or 'oifname "lo"' in r for r in rules[1:never])
    assert rules[-1] == "jump log_host_drop"


def test_nft_output_allows_only_dns_ntp_dhcp_metadata_and_uid_bound_https():
    rules = _chain("output")
    assert 'tcp dport 443 meta skuid { 0, "_apt", $uid_signer, $uid_vector } accept' in rules
    assert "ip daddr $metadata_v4 tcp dport 80 meta skuid 0 accept" in rules
    accepted_ports = set(re.findall(r"(?:tcp|udp) dport (\d+)[^\n]*accept", rules))
    assert accepted_ports == {"53", "123", "67", "443", "80"}
    assert not re.search(r"dport 443 accept", rules), "443 must be bound to uids"


def test_nft_drops_are_logged_with_a_rate_limit():
    for chain in ("log_container_drop", "log_host_drop"):
        body = _chain(chain)
        assert re.search(r"limit rate \d+/minute[^\n]* log prefix", body)


def test_nft_uids_match_compose_and_bootstrap(services):
    assert "define uid_vector = 871" in NFT and services["vector"]["user"] == "871:871"
    assert "define uid_signer = 870" in NFT
    bootstrap = (SENSOR / "bootstrap.sh").read_text()
    for line in ("UID_SIGNER=870", "UID_VECTOR=871", "UID_DECOY=10001", "UID_COWRIE=999", "UID_SURICATA=998"):
        assert line in bootstrap
    assert services["decoy"]["user"] == "10001:10001" and services["cowrie"]["user"] == "999:999"


# --- systemd -----------------------------------------------------------------

def test_signer_unit_is_unprivileged_and_loopback_only():
    unit = (SENSOR / "systemd/deckhead-signer.service").read_text()
    assert "User=deckhead-signer" in unit
    assert "aws_signing_helper serve" in unit and "--port 9911" in unit and "--hop-limit 1" in unit
    assert "EnvironmentFile=/etc/deckhead/signer.env" in unit and "sensor.env" not in unit
    for setting in ("NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "PrivateTmp=yes"):
        assert setting in unit


def test_firewall_unit_never_opens_the_host():
    unit = (SENSOR / "systemd/deckhead-nftables.service").read_text()
    assert "ExecStop" not in unit.replace("# No ExecStop", "")
    assert "Before=network-pre.target docker.service" in unit


# --- suricata ----------------------------------------------------------------

def test_eve_log_types_and_fields():
    cfg = yaml.safe_load((SENSOR / "suricata/deckhead.yaml").read_text())
    eve = cfg["outputs"][0]["eve-log"]
    assert eve["enabled"] in (True, "yes") and eve["filename"] == "eve-%Y%m%d-%H.json"
    assert eve["community-id"] is True
    types = {(t if isinstance(t, str) else next(iter(t))): (None if isinstance(t, str) else next(iter(t.values()))) for t in eve["types"]}
    assert set(types) == {"alert", "anomaly", "http", "dns", "tls", "ssh", "flow"}
    assert {"sni", "version", "ja3", "ja3s", "ja4"} <= set(types["tls"]["custom"])
    assert {"user-agent", "accept", "authorization"} <= set(types["http"]["custom"])
    assert types["http"]["extended"] in (True, "yes")
    assert types["alert"]["http-body"] in (False, "no") and types["alert"]["payload"] in (False, "no")
    # An include replaces whole sections; these must stay with the image defaults.
    assert "vars" not in cfg and "app-layer" not in cfg
    assert cfg["rule-files"] == ["deckhead.rules", "threatdefence/*.rules"]


def _rules(path):
    return [line for line in path.read_text().splitlines() if line.startswith("alert ")]


def test_deckhead_rules_are_cheap_context_signals():
    rules = _rules(SENSOR / "suricata/rules/deckhead.rules")
    assert len(rules) >= 20
    sids = [int(re.search(r"sid:(\d+);", r).group(1)) for r in rules]
    assert len(sids) == len(set(sids)) and all(9900000 <= s <= 9900999 for s in sids)
    for rule in rules:
        assert rule.startswith("alert http any any -> $HTTP_SERVERS any ("), rule
        assert rule.count("fast_pattern") == 1, rule
        assert "classtype:misc-activity;" in rule and "priority:3;" in rule, rule
        assert re.search(r"metadata:created_at \d{4}_\d{2}_\d{2}, deckhead_signal [a-z0-9_]+, confidence (Low|Medium);\)$", rule), rule
        assert "flow:established,to_server;" in rule and re.search(r'msg:"DECKHEAD [^"]+";', rule), rule
        assert not re.search(r"\b(drop|reject)\b", rule.split("(")[0])


def test_deckhead_rules_cover_the_agreed_indicators():
    text = (SENSOR / "suricata/rules/deckhead.rules").read_text()
    for needle in ("python-httpx/", "aiohttp/", "node-fetch", "undici", "Go-http-client/", "Claude-User", "x-stainless-",
                   "mcp-session-id", "initialize", "/.well-known/mcp", "/.cursor/rules", "/v1/chat/completions", "/api/tags"):
        assert needle in text, needle


def test_vendored_rules_are_recorded_and_do_not_collide():
    vendored = SENSOR / "suricata/rules/threatdefence"
    notice = (vendored / "NOTICE").read_text()
    assert "https://github.com/ThreatDefence/agentic-attack-detections" in notice
    assert re.search(r"^Commit:\s+[0-9a-f]{40}$", notice, re.M)
    assert "MIT License" in notice and "Permission is hereby granted, free of charge" in notice
    files = sorted(vendored.glob("*.rules"))
    assert len(files) >= 10 and "behaviors.rules" in [f.name for f in files]
    assert sorted(p.name for p in vendored.iterdir()) == sorted([f.name for f in files] + ["NOTICE"])
    sids = [int(s) for f in files for s in re.findall(r"sid:(\d+);", f.read_text())]
    assert len(sids) == len(set(sids)) and not any(9900000 <= s <= 9900999 for s in sids)
    assert not any(re.match(r"\s*(drop|reject)\s", line) for f in files for line in f.read_text().splitlines())


def test_bundle_root_layout_exists():
    for rel in ("sensor/bootstrap.sh", "sensor/compose.yaml", "sensor/render.py", "lib/deckhead_bait/__init__.py"):
        assert (REPO / rel).is_file(), rel
