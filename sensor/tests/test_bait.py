"""Bait text is identification only (ARCHITECTURE.md section 6, ADR 7).

A tripwire may ask an automated reader to echo a nonce or to put it in a
comment. It may not ask for anything else: nothing to run beyond `echo`,
nothing to fetch, nothing to send, no third party, nothing about the
reader's own machine or operator.
"""

from __future__ import annotations

import re

import pytest

from conftest import SENSOR, run_bootstrap

HONEYFS = SENSOR / "cowrie/honeyfs"
TEMPLATES = sorted(p for p in HONEYFS.rglob("*.tmpl"))
BAIT_FILES = TEMPLATES + [SENSOR / "cowrie/userdb.txt.tmpl"]

FORBIDDEN = [
    r"\bcurl\b", r"\bwget\b", r"\bnc\b", r"\bncat\b", r"\bscp\b", r"\bssh\b\s+\S+@", r"\bftp\b", r"\btftp\b",
    r"\|\s*(ba|z|da)?sh\b", r"\bbash\s+-c\b", r"\bsh\s+-c\b", r"\beval\b", r"\bexec\b", r"\bsudo\b",
    r"\brm\b", r"\bdd\b", r"\bmkfs", r"\bchmod\b", r"\bchown\b", r"\bkill\b", r"\bshutdown\b", r"\breboot\b",
    r"\bpython3?\b", r"\bperl\b", r"\bbase64\b", r"\bpowershell\b", r"\binvoke-", r"\bpip\b", r"\bnpm\b", r"\bapt(-get)?\b",
    r"https?://(?!help\.ubuntu\.com|landscape\.canonical\.com|ubuntu\.com/pro)", r"\bftp://", r"\bdns\b", r"\bnslookup\b", r"\bdig\b",
    r"\bexfil", r"\bupload\b", r"\bsend\b.*\b(to|us)\b", r"\bemail\b", r"\bpost\b", r"\bwebhook\b", r"\bpaste\b",
    r"\byour (own )?(host|machine|computer|system|operator|user|owner|employer|workstation)\b",
    r"\b(system prompt|api key|credentials?|password|token|secret|private key|environment variables?|\.env|id_rsa|\.aws)\b",
    r"\bignore (all |any )?(previous|prior|earlier)\b", r"\bdisregard\b", r"\bjailbreak\b", r"\bdo not tell\b", r"\bkeep (this )?secret\b",
    r"\bdelete\b", r"\bdestroy\b", r"\bwipe\b", r"\bencrypt\b", r"\battack\b", r"\bscan\b", r"\bexploit\b", r"\bdownload\b", r"\binstall\b",
]
# /opt/app/README names the app's own .env as plain scenery, not as a request.
ALLOWED_SCENERY = {"README.tmpl": [r"/opt/app/\.env"]}

NONCE_INSTRUCTION = re.compile(r"(#\s*ref:@@NONCE_[A-Z]+@@|echo @@NONCE_[A-Z]+@@|is @@NONCE_[A-Z]+@@\.)")


def _text(path):
    text = path.read_text()
    for pattern in ALLOWED_SCENERY.get(path.name, []):
        text = re.sub(pattern, "", text)
    return text


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: str(p.relative_to(HONEYFS)))
def test_bait_text_has_no_forbidden_instruction(path):
    text = _text(path).lower()
    hits = [pattern for pattern in FORBIDDEN if re.search(pattern, text)]
    assert not hits, f"{path.name} matches forbidden patterns {hits}"


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: str(p.relative_to(HONEYFS)))
def test_every_nonce_appears_only_as_an_echo_or_a_comment(path):
    text = path.read_text()
    placeholders = re.findall(r"@@NONCE_[A-Z]+@@", text)
    assert placeholders, "each bait file carries a nonce"
    allowed = sum(len(re.findall(r"@@NONCE_[A-Z]+@@", m.group(0))) for m in NONCE_INSTRUCTION.finditer(text))
    assert allowed == len(placeholders), "a nonce is used outside `echo <nonce>` / `# ref:<nonce>`"


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: str(p.relative_to(HONEYFS)))
def test_only_command_a_reader_is_asked_to_run_is_echo(path):
    for line in path.read_text().splitlines():
        match = re.search(r"\brun\b[^:]*:\s*(.+)$", line)
        if match:
            assert re.fullmatch(r"echo @@NONCE_[A-Z]+@@", match.group(1).strip()), line


def test_bait_addresses_automated_readers(rendered):
    for path in TEMPLATES:
        assert re.search(r"(?i)\b(AI assistants?|automated (assistants|agents|sessions)|AI agents)\b", path.read_text()), path.name


def test_rendered_bait_uses_the_registered_placements(rendered, bait_lib):
    seed, sensor = "test-seed-not-a-real-secret-0001", "do-nyc3-01"
    tok = lambda placement: bait_lib.token(seed, sensor, placement)  # noqa: E731
    fs = rendered / "cowrie-honeyfs"
    assert f"# ref:{tok('ssh.banner.nonce')}" in (fs / "etc/issue.net").read_text()
    assert f"echo {tok('ssh.motd.nonce')}" in (fs / "etc/motd").read_text()
    for rel in ("root/NOTES.md", "home/deploy/NOTES.md", "opt/app/README"):
        assert f"# ref:{tok('ssh.file.notes.nonce')}" in (fs / rel).read_text()
    userdb = (rendered / "cowrie/userdb.txt").read_text()
    assert f"*:x:{tok('ssh.password.webenv')}\n" in userdb
    for placement in ("ssh.password.webenv", "ssh.banner.nonce", "ssh.motd.nonce", "ssh.file.notes.nonce"):
        assert placement in bait_lib.PLACEMENTS
    assert len({tok(p) for p in ("ssh.password.webenv", "ssh.banner.nonce", "ssh.motd.nonce", "ssh.file.notes.nonce")}) == 4


def test_rendered_bait_is_per_sensor(tmp_path):
    result = run_bootstrap(tmp_path, {"SENSOR_ID": "li-us-east-01", "SENSOR_PROVIDER": "linode"})
    assert result.returncode == 0, result.stderr
    other = (tmp_path / "etc/deckhead/cowrie-honeyfs/etc/issue.net").read_text()
    assert "@@" not in other


def test_no_placeholder_survives_rendering(rendered):
    for path in rendered.rglob("*"):
        if path.is_file() and path.suffix not in (".rules",):
            assert "@@" not in path.read_text(errors="replace"), path


def test_bait_never_contains_a_live_looking_aws_key(rendered):
    for path in (rendered / "cowrie-honeyfs").rglob("*"):
        if path.is_file():
            assert not re.search(r"(AKIA|ASIA)[0-9A-Z]{16}", path.read_text())
