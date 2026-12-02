"""cowrie.cfg: emulation only, nothing forwarded, bounded disk use."""

from __future__ import annotations

import configparser

import pytest

from conftest import SENSOR


@pytest.fixture(scope="module")
def cfg() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
    parser.read(SENSOR / "cowrie/cowrie.cfg")
    return parser


def test_backend_is_the_emulated_shell(cfg):
    assert cfg.get("honeypot", "backend") == "shell"
    for section in ("proxy", "backend_pool", "llm"):
        assert not cfg.has_section(section), f"[{section}] must stay at defaults (unused)"


def test_direct_tcpip_is_logged_and_never_connected(cfg):
    # forwarding = true selects Cowrie's logging-only channel as long as
    # neither redirect nor tunnel is on.
    assert cfg.getboolean("ssh", "forwarding") is True
    assert cfg.getboolean("ssh", "forward_redirect") is False
    assert cfg.getboolean("ssh", "forward_tunnel") is False
    assert not [k for k in cfg["ssh"] if k.startswith(("forward_redirect_", "forward_tunnel_"))]


def test_downloads_and_tty_logs_are_capped(cfg):
    assert 0 < cfg.getint("honeypot", "download_limit_size") <= 1048576
    assert cfg.getboolean("honeypot", "ttylog") is True
    assert 0 < cfg.getint("honeypot", "ttylog_limit_size") <= 10485760
    assert cfg.getint("honeypot", "ttylog_min_free") >= 268435456


def test_outbound_fetch_emulation_is_rate_limited(cfg):
    for command in ("wget", "curl", "nc", "ftpget", "tftp"):
        assert cfg.getboolean("shell", f"{command}_rate_limit_enabled") is True
        assert cfg.getint("shell", f"{command}_rate_limit_requests") <= 5


def test_ssh_and_telnet_listen_on_the_container_ports(cfg):
    assert cfg.getboolean("ssh", "enabled") and cfg.getboolean("telnet", "enabled")
    assert cfg.get("ssh", "listen_endpoints") == "tcp:2222:interface=0.0.0.0"
    assert cfg.get("telnet", "listen_endpoints") == "tcp:2223:interface=0.0.0.0"
    assert cfg.getboolean("ssh", "auth_publickey_allow_any") is False


def test_only_the_json_log_output_is_enabled(cfg):
    enabled = [s for s in cfg.sections() if s.startswith("output_") and cfg.getboolean(s, "enabled", fallback=False)]
    assert enabled == ["output_jsonlog"]
    assert cfg.get("output_jsonlog", "logfile") == "var/log/cowrie/cowrie.json"
    assert cfg.getboolean("output_jsonlog", "epoch_timestamp") is False


def test_hostname_is_not_the_cowrie_default(cfg):
    assert cfg.get("honeypot", "hostname") not in ("svr04", "")


def test_userdb_template(rendered):
    template = (SENSOR / "cowrie/userdb.txt.tmpl").read_text()
    rules = [line for line in template.splitlines() if line and not line.startswith("#")]
    assert rules[0] == "*:x:@@HONEY_SSH_PASSWORD@@", "the honey credential must be tried first"
    assert "*:x:*" not in rules and "root:x:*" not in rules, "no accept-anything rule"
    assert all(len(rule.split(":")) == 3 for rule in rules)
