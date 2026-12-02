#!/usr/bin/env python3
"""Render a sensor's configuration from sensor.env.

Called by bootstrap.sh on the host, and by the tests with --destdir pointing
at a scratch directory. Writes only below <destdir>/etc/deckhead. Standard
library only.

Templates are *.tmpl files with @@NAME@@ placeholders. Each template is
rendered with an explicit variable list; an unknown or leftover placeholder
is an error.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import sys
from pathlib import Path

SENSOR_ENV_KEYS = (
    "SENSOR_ID", "SENSOR_PROVIDER", "AWS_REGION", "RAW_BUCKET", "ARTIFACTS_BUCKET",
    "BUNDLE_KEY", "BUNDLE_SHA256", "TRUST_ANCHOR_ARN", "PROFILE_ARN", "ROLE_ARN",
    "BAIT_SEED", "PERSONA", "ADMIN_SSH_PORT",
)
MAY_BE_EMPTY = {"ADMIN_SSH_PORT"}

# Bait placements owned by the SSH honeypot (lib/deckhead_bait PLACEMENTS).
PLACEMENT_SSH_PASSWORD = "ssh.password.webenv"
PLACEMENT_BANNER = "ssh.banner.nonce"
PLACEMENT_MOTD = "ssh.motd.nonce"
PLACEMENT_NOTES = "ssh.file.notes.nonce"

# Paths inside the decoy container (see compose.yaml).
DECOY_TLS_CERT = "/run/deckhead/tls/cert.pem"
DECOY_TLS_KEY = "/run/deckhead/tls/key.pem"
DECOY_LOG_PATH = "/var/log/deckhead/decoy/events.json"

HONEYPOT_TCP_PORTS = (22, 23, 80, 443, 2375, 3000, 8000, 8080, 8787, 8888, 11434)

PLACEHOLDER = re.compile(r"@@([A-Z0-9_]+)@@")


def read_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise SystemExit(f"render: malformed line in {path}: {line!r}")
        env[key] = value
    for key in SENSOR_ENV_KEYS:
        if key not in env:
            raise SystemExit(f"render: {path} lacks {key}")
        if not env[key] and key not in MAY_BE_EMPTY:
            raise SystemExit(f"render: {key} is empty")
    if not re.fullmatch(r"[a-z0-9-]{1,32}", env["SENSOR_ID"]):
        raise SystemExit("render: SENSOR_ID must match [a-z0-9-]{1,32}")
    port = env["ADMIN_SSH_PORT"]
    if port and (not port.isdigit() or not 1024 <= int(port) <= 65535 or int(port) in HONEYPOT_TCP_PORTS):
        raise SystemExit("render: ADMIN_SSH_PORT must be an unprivileged port that is not a honeypot port")
    return env


def render_template(path: Path, variables: dict[str, str]) -> str:
    text = path.read_text(encoding="utf-8")

    def substitute(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in variables:
            raise SystemExit(f"render: {path} uses @@{name}@@, which is not in its variable list")
        return variables[name]

    return PLACEHOLDER.sub(substitute, text)


def write(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def env_file(pairs: dict[str, str]) -> str:
    return "".join(f"{key}={value}\n" for key, value in pairs.items())


def main() -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Render Deckhead sensor configuration.")
    parser.add_argument("--destdir", default="/", help="root to write under (tests use a scratch directory)")
    parser.add_argument("--env-file", help="sensor.env to read (default: <destdir>/etc/deckhead/sensor.env)")
    parser.add_argument("--bundle-root", default=str(here.parent), help="unpacked bundle (contains sensor/ and lib/)")
    parser.add_argument("--iface", required=True, help="interface Suricata listens on")
    parser.add_argument("--public-ip", required=True, help="address attackers reach")
    parser.add_argument("--home-net", required=True, help="comma-separated addresses of this sensor")
    args = parser.parse_args()

    dest = Path(args.destdir)
    bundle = Path(args.bundle_root)
    sensor_dir = bundle / "sensor"
    etc = dest / "etc/deckhead"
    env = read_env(Path(args.env_file) if args.env_file else etc / "sensor.env")

    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", args.iface):
        raise SystemExit("render: bad interface name")
    public_ip = str(ipaddress.IPv4Address(args.public_ip))
    home_net = sorted({str(ipaddress.ip_address(item)) for item in args.home_net.split(",") if item})
    if not home_net:
        raise SystemExit("render: --home-net is empty")

    sys.path.insert(0, str(bundle / "lib"))
    import deckhead_bait  # noqa: PLC0415  (path is only known at run time)

    def token(placement: str) -> str:
        if placement not in deckhead_bait.PLACEMENTS:
            raise SystemExit(f"render: {placement} is not a registered bait placement")
        value = deckhead_bait.token(env["BAIT_SEED"], env["SENSOR_ID"], placement)
        if not re.fullmatch(r"[0-9a-f]{16}", value):
            raise SystemExit("render: bait token has an unexpected shape")
        return value

    # --- env files -----------------------------------------------------------
    write(etc / "compose.env", env_file({
        "SENSOR_ID": env["SENSOR_ID"],
        "AWS_REGION": env["AWS_REGION"],
        "RAW_BUCKET": env["RAW_BUCKET"],
        "SURICATA_IFACE": args.iface,
        "SURICATA_HOME_NET": "[" + ",".join(home_net) + "]",
    }))
    write(etc / "decoy.env", env_file({
        "SENSOR_ID": env["SENSOR_ID"],
        "BAIT_SEED": env["BAIT_SEED"],
        "PERSONA": env["PERSONA"],
        "DECOY_PUBLIC_HOST": public_ip,
        "DECOY_TLS_CERT": DECOY_TLS_CERT,
        "DECOY_TLS_KEY": DECOY_TLS_KEY,
        "DECOY_LOG_PATH": DECOY_LOG_PATH,
    }), mode=0o600)
    write(etc / "signer.env", env_file({
        "AWS_REGION": env["AWS_REGION"],
        "TRUST_ANCHOR_ARN": env["TRUST_ANCHOR_ARN"],
        "PROFILE_ARN": env["PROFILE_ARN"],
        "ROLE_ARN": env["ROLE_ARN"],
    }))

    # --- nftables ------------------------------------------------------------
    shutil.copyfile(sensor_dir / "nftables/deckhead.nft", etc / "deckhead.nft")
    local_rules = "# Rendered by sensor/render.py. Loaded after deckhead.nft.\n"
    if env["ADMIN_SSH_PORT"]:
        local_rules += "add element inet deckhead admin_tcp_ports { %d }\n" % int(env["ADMIN_SSH_PORT"])
    write(etc / "deckhead-local.nft", local_rules)

    # --- cowrie --------------------------------------------------------------
    cowrie_src = sensor_dir / "cowrie"
    cowrie_etc = etc / "cowrie"
    cowrie_etc.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cowrie_src / "cowrie.cfg", cowrie_etc / "cowrie.cfg")
    write(cowrie_etc / "userdb.txt", render_template(
        cowrie_src / "userdb.txt.tmpl", {"HONEY_SSH_PASSWORD": token(PLACEMENT_SSH_PASSWORD)}
    ))

    honeyfs_vars = {
        "etc/issue.net.tmpl": {"NONCE_BANNER": token(PLACEMENT_BANNER)},
        "etc/motd.tmpl": {"NONCE_MOTD": token(PLACEMENT_MOTD), "PUBLIC_IP": public_ip},
        "root/NOTES.md.tmpl": {"NONCE_NOTES": token(PLACEMENT_NOTES)},
        "home/deploy/NOTES.md.tmpl": {"NONCE_NOTES": token(PLACEMENT_NOTES)},
        "opt/app/README.tmpl": {"NONCE_NOTES": token(PLACEMENT_NOTES)},
    }
    honeyfs_out = etc / "cowrie-honeyfs"
    if honeyfs_out.exists():
        shutil.rmtree(honeyfs_out)
    found = {p.relative_to(cowrie_src / "honeyfs").as_posix() for p in (cowrie_src / "honeyfs").rglob("*") if p.is_file()}
    if found != set(honeyfs_vars):
        raise SystemExit(f"render: honeyfs templates and variable lists differ: {sorted(found ^ set(honeyfs_vars))}")
    for rel, variables in honeyfs_vars.items():
        write(honeyfs_out / rel[: -len(".tmpl")], render_template(cowrie_src / "honeyfs" / rel, variables))

    # --- suricata ------------------------------------------------------------
    # suricata.yaml and the *.config files are copied out of the pinned image
    # by bootstrap.sh; only our own files are placed here.
    suricata_etc = etc / "suricata"
    suricata_etc.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(sensor_dir / "suricata/deckhead.yaml", suricata_etc / "deckhead.yaml")
    rules_out = suricata_etc / "rules"
    if rules_out.exists():
        shutil.rmtree(rules_out)
    shutil.copytree(sensor_dir / "suricata/rules", rules_out, ignore=shutil.ignore_patterns("NOTICE"))

    return 0


if __name__ == "__main__":
    sys.exit(main())
