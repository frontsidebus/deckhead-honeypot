#!/usr/bin/env python3
"""Deckhead sensor fingerprint. deckhead-fingerprint.timer runs it every five minutes.

Nobody can log in to a sensor, so the sensor says what it looks like instead:
a hash of each thing that should not change between one rebuild and the next
(the firewall rules, the running images, the bundle, the rendered
configuration, the systemd units, the accounts, the ways in) plus the ports it
listens on. The first report after a build is kept as the baseline; every
later report names the items that differ from it.

The report is one small JSON object, written to

    s3://<raw bucket>/raw/health/<sensor id>/latest.json

with the sensor's own credentials (the role may PutObject under its own
prefix and nothing else). The mgmt node reads it for the console's Health
view. The bucket is versioned, so earlier reports stay until the lifecycle
removes them.

What this is worth: it catches drift, a careless change and anything done by
something that is not root. Root on the sensor can make it say anything. The
credential tripwires (terraform/modules/sensor-tripwire) and the weekly
rebuild do not depend on the sensor's word; this does.

Standard library only; runs as root on the host. Hashes only: no file
content, key or token leaves the sensor.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

VERSION = 1
PROJECT = "deckhead"
ENV_FILE = "/etc/deckhead/compose.env"
STATE_DIR = "/var/lib/deckhead/fingerprint"
SIGNER = "http://127.0.0.1:9911"
BUNDLE_ROOT = "/opt/deckhead"
CONFIG_ROOT = "/etc/deckhead"
UNIT_ROOT = "/etc/systemd/system"
ACCESS_PATHS = (
    "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
    "/etc/sudoers", "/etc/sudoers.d", "/var/spool/cron", "/etc/cron.d",
)  # fmt: skip
MAX_BYTES = 16 * 1024  # a report is a few hundred bytes; anything near this is a bug

_COUNTER = re.compile(r"counter packets \d+ bytes \d+")


def log(message: str) -> None:
    print(f"deckhead-fingerprint: {message}", flush=True)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_env(path: str) -> dict[str, str]:
    out = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            key, sep, value = line.strip().partition("=")
            if sep and not key.startswith("#"):
                out[key] = value.strip("'\"")
    return out


# --------------------------------------------------------------------- items


def tree_hash(root: str) -> str:
    """One hash for every file under `root`: its path, whether it is a link, and its content
    (a link's target). Compiled Python is skipped: it appears by itself."""
    digest = hashlib.sha256()
    if not os.path.lexists(root):
        return "absent"
    if not os.path.isdir(root) or os.path.islink(root):
        paths = [root]
    else:
        paths = []
        for base, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            # A link to a directory is listed by os.walk among the directories, not followed.
            paths += [os.path.join(base, n) for n in dirs if os.path.islink(os.path.join(base, n))]
            paths += [os.path.join(base, n) for n in files if not n.endswith(".pyc")]
    for path in sorted(paths):
        try:
            if os.path.islink(path):
                body = b"link:" + os.readlink(path).encode()
            else:
                with open(path, "rb") as handle:
                    body = b"file:" + hashlib.sha256(handle.read()).digest()
        except OSError as exc:
            body = f"unreadable:{exc.errno}".encode()
        digest.update(os.path.relpath(path, root).encode() + b"\0" + body + b"\0")
    return digest.hexdigest()


def paths_hash(patterns: tuple[str, ...]) -> str:
    import glob  # noqa: PLC0415

    digest = hashlib.sha256()
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)) or [pattern]:
            digest.update(path.encode() + b"\0" + tree_hash(path).encode() + b"\0")
    return digest.hexdigest()


def command(*args: str) -> str:
    result = subprocess.run(list(args), capture_output=True, text=True, timeout=60, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{args[0]} exited {result.returncode}")
    return result.stdout


def firewall() -> str:
    # Packet counters move with every packet; everything else is the rule set.
    return sha256(_COUNTER.sub("counter", command("nft", "list", "table", "inet", PROJECT)).encode())


def images() -> str:
    names = command("docker", "ps", "--format", "{{.Names}}", "--filter", f"label=com.docker.compose.project={PROJECT}").split()
    if not names:
        return "none"
    rows = command("docker", "inspect", "--format", '{{index .Config.Labels "com.docker.compose.service"}}={{.Image}}', *names)
    return sha256("\n".join(sorted(rows.split())).encode())


def listening(proc: str = "/proc/net") -> list[int]:
    """TCP ports something on the host listens on, from the kernel's own table."""
    ports = set()
    for name in ("tcp", "tcp6"):
        try:
            with open(os.path.join(proc, name), encoding="ascii") as handle:
                rows = handle.read().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            if len(fields) > 3 and fields[3] == "0A":  # TCP_LISTEN
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return sorted(ports)


def sshd_running() -> bool:
    result = subprocess.run(["systemctl", "is-active", "--quiet", "ssh.service", "ssh.socket"], timeout=30, check=False)
    return result.returncode == 0


def boot_time(stat: str = "/proc/stat") -> int:
    with open(stat, encoding="ascii") as handle:
        for line in handle:
            if line.startswith("btime "):
                return int(line.split()[1])
    return 0


def collect() -> dict[str, object]:
    """Every item, by name. One that cannot be read says so instead of stopping the report:
    `error: ...` is as stable as a hash, and a tool that vanished is itself a finding."""
    sources = {
        "firewall": firewall,
        "images": images,
        "bundle": lambda: tree_hash(BUNDLE_ROOT),
        "config": lambda: tree_hash(CONFIG_ROOT),
        "units": lambda: tree_hash(UNIT_ROOT),
        "accounts": lambda: paths_hash(("/etc/passwd", "/etc/group")),
        "access": lambda: paths_hash(ACCESS_PATHS),
        "listening": listening,
        "sshd_running": sshd_running,
        "kernel": lambda: os.uname().release,
    }
    items: dict[str, object] = {}
    for name, read in sources.items():
        try:
            items[name] = read()
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            items[name] = f"error: {type(exc).__name__}"
    return items


# -------------------------------------------------------------------- report


def iso(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_report(sensor: str, items: dict[str, object], now: float, state_dir: str | None = None) -> dict[str, object]:
    """The report for `items`. The first call after a build writes the baseline."""
    state_dir = state_dir or STATE_DIR
    path = os.path.join(state_dir, "baseline.json")
    try:
        with open(path, encoding="utf-8") as handle:
            baseline = json.load(handle)
        if not isinstance(baseline.get("items"), dict):
            raise ValueError("no items")
    except (OSError, ValueError):
        baseline = {"at": iso(now), "items": items}
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(baseline, handle, sort_keys=True)
        os.replace(tmp, path)
        log(f"baseline written to {path}")
    changed = sorted(k for k in items.keys() | baseline["items"].keys() if items.get(k) != baseline["items"].get(k))
    return {
        "v": VERSION, "sensor": sensor, "at": iso(now), "boot_at": iso(boot_time()),
        "baseline_at": baseline["at"], "changed": changed, "items": items,
    }  # fmt: skip


# -------------------------------------------------------------------- upload


def _http(request: urllib.request.Request, timeout: float = 20.0) -> bytes:
    # No proxy from the environment, whatever it says.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=timeout) as response:
        return response.read()


def credentials(signer: str = SIGNER) -> dict[str, str]:
    """Short-lived credentials from the local signing helper, the way an SDK asks an instance
    for them (IMDSv2)."""
    token = _http(urllib.request.Request(f"{signer}/latest/api/token", method="PUT",
                                         headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})).decode()  # fmt: skip
    base = f"{signer}/latest/meta-data/iam/security-credentials/"
    head = {"X-aws-ec2-metadata-token": token}
    role = _http(urllib.request.Request(base, headers=head)).decode().split()[0]
    got = json.loads(_http(urllib.request.Request(base + role, headers=head)))
    return {"key": got["AccessKeyId"], "secret": got["SecretAccessKey"], "token": got["Token"]}


def signed_put(bucket: str, region: str, key: str, body: bytes, creds: dict[str, str], now: float) -> urllib.request.Request:
    """A SigV4-signed PutObject. Content-MD5 is there because the raw bucket has Object Lock,
    which requires it."""
    host = f"{bucket}.s3.{region}.amazonaws.com"
    stamp = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    amz_date, day = stamp.strftime("%Y%m%dT%H%M%SZ"), stamp.strftime("%Y%m%d")
    headers = {
        "content-md5": base64.b64encode(hashlib.md5(body).digest()).decode(),  # noqa: S324  (S3 asks for it)
        "content-type": "application/json",
        "host": host,
        "x-amz-content-sha256": sha256(body),
        "x-amz-date": amz_date,
        "x-amz-security-token": creds["token"],
    }
    signed = ";".join(sorted(headers))
    canonical = "\n".join(["PUT", "/" + key, "", *(f"{k}:{headers[k]}" for k in sorted(headers)), "", signed, headers["x-amz-content-sha256"]])
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, sha256(canonical.encode())])
    secret = ("AWS4" + creds["secret"]).encode()
    for part in (day, region, "s3", "aws4_request"):
        secret = hmac.new(secret, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(secret, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = f"AWS4-HMAC-SHA256 Credential={creds['key']}/{scope}, SignedHeaders={signed}, Signature={signature}"
    del headers["host"]  # urllib sets it from the URL
    return urllib.request.Request(f"https://{host}/{key}", data=body, method="PUT", headers=headers)


def main() -> int:
    import time  # noqa: PLC0415

    try:
        env = read_env(ENV_FILE)
        sensor, region, bucket = env["SENSOR_ID"], env["AWS_REGION"], env["RAW_BUCKET"]
    except (OSError, KeyError) as exc:
        log(f"cannot read {ENV_FILE}: {type(exc).__name__}")
        return 1
    now = time.time()
    report = build_report(sensor, collect(), now)
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    if len(body) > MAX_BYTES:
        log(f"report is {len(body)} bytes; not sent")
        return 1
    if report["changed"]:
        log(f"differs from the baseline of {report['baseline_at']}: {', '.join(report['changed'])}")
    try:
        _http(signed_put(bucket, region, f"raw/health/{sensor}/latest.json", body, credentials(), now))
    except urllib.error.HTTPError as exc:
        log(f"upload refused: HTTP {exc.code}")
        return 1
    except (OSError, ValueError, KeyError, IndexError) as exc:
        log(f"upload failed: {type(exc).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
