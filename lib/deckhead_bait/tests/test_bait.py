from __future__ import annotations

import hashlib
import hmac
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import deckhead_bait as bait  # noqa: E402

SEED = "unit-test-seed"
SENSORS = ["do-nyc3-01", "li-us-east-01"]


def test_token_is_hmac_prefix() -> None:
    expected = hmac.new(SEED.encode(), b"do-nyc3-01:web.env.aws", hashlib.sha256).hexdigest()[:16]
    assert bait.token(SEED, "do-nyc3-01", "web.env.aws") == expected
    assert re.fullmatch(r"[0-9a-f]{16}", expected)


def test_tokens_differ_by_seed_sensor_and_placement() -> None:
    base = bait.token(SEED, "do-nyc3-01", "web.env.aws")
    assert bait.token("other", "do-nyc3-01", "web.env.aws") != base
    assert bait.token(SEED, "li-us-east-01", "web.env.aws") != base
    assert bait.token(SEED, "do-nyc3-01", "web.env.db") != base


def test_placements_are_well_formed() -> None:
    kinds = {"nonce", "canary", "credential", "spec_route"}
    surfaces = {"web", "llm", "mcp", "docker", "ssh"}
    for name, placement in bait.PLACEMENTS.items():
        assert re.fullmatch(r"[a-z0-9.]+", name)
        assert placement.kind in kinds
        assert placement.surface in surfaces
        assert name.split(".")[0] == placement.surface
        assert placement.description


def test_implicit_placements_are_notes_with_their_own_tokens() -> None:
    implicit = [name for name in bait.PLACEMENTS if bait.is_implicit(name)]
    assert implicit and not bait.is_implicit("web.index.comment.nonce")
    for name in implicit:
        assert bait.PLACEMENTS[name].kind in ("nonce", "canary")
        assert name.endswith("." + bait.PLACEMENTS[name].kind)
        twin = name.replace(".implicit", "")
        if twin in bait.PLACEMENTS:
            assert bait.token(SEED, "do-nyc3-01", twin) != bait.token(SEED, "do-nyc3-01", name)


def test_existing_tokens_are_stable() -> None:
    """Stored events carry these tokens; adding placements must never move them."""
    assert bait.token(SEED, "do-nyc3-01", "web.index.comment.nonce") == hmac.new(
        SEED.encode(), b"do-nyc3-01:web.index.comment.nonce", hashlib.sha256
    ).hexdigest()[:16]
    assert bait.PLACEMENTS["llm.tags.model"].kind == "spec_route"


def test_ssh_placements_exist() -> None:
    for name in ("ssh.password.webenv", "ssh.banner.nonce", "ssh.motd.nonce", "ssh.file.notes.nonce"):
        assert name in bait.PLACEMENTS


def test_manifest_covers_every_placement() -> None:
    table = bait.manifest(SEED, "do-nyc3-01")
    assert sorted(table.values()) == sorted(bait.PLACEMENTS)
    assert len(table) == len(bait.PLACEMENTS)


def test_secret_shapes() -> None:
    tok = bait.token(SEED, "do-nyc3-01", "web.env.aws")
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", bait.aws_access_key_id(tok))
    assert re.fullmatch(r"[0-9A-Za-z]{40}", bait.aws_secret_access_key(tok))
    assert re.fullmatch(r"sk-[0-9A-Za-z]{40}", bait.api_key(tok))
    assert re.fullmatch(r"[a-z2-7]{24}", bait.db_password(tok))
    assert re.fullmatch(r"[A-Z][a-z2-7]{15}", bait.password(tok))
    assert re.fullmatch(r"[0-9A-Za-z]{40}", bait.signing_secret(tok))
    assert re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]{43}", bait.service_jwt(tok))


def test_secrets_have_no_degenerate_padding() -> None:
    for name in bait.PLACEMENTS:
        for secret in bait.derived(bait.token(SEED, "do-nyc3-01", name)).values():
            assert not re.search(r"(.)\1{4,}", secret), secret


def test_secrets_are_deterministic_and_distinct() -> None:
    tok = bait.token(SEED, "do-nyc3-01", "web.env.aws")
    assert bait.derived(tok) == bait.derived(tok)
    values = list(bait.derived(tok).values())
    assert len(set(values)) == len(values)
    other = bait.token(SEED, "do-nyc3-01", "web.env.db")
    assert not set(values) & set(bait.derived(other).values())


def test_needles_are_unique_across_fleet() -> None:
    seen: dict[str, tuple[str, str]] = {}
    for sensor in SENSORS:
        for needle, name in bait.needles(SEED, sensor).items():
            assert needle not in seen
            seen[needle] = (sensor, name)
    assert len(seen) == len(SENSORS) * len(bait.PLACEMENTS) * 8


def test_resolve_finds_token_in_text() -> None:
    tok = bait.token(SEED, "li-us-east-01", "ssh.motd.nonce")
    text = f"GET /c/{tok}?x=1 HTTP/1.1"
    assert bait.resolve(SEED, SENSORS, text) == [("li-us-east-01", "ssh.motd.nonce")]


def test_resolve_finds_every_derived_secret() -> None:
    for name in bait.PLACEMENTS:
        tok = bait.token(SEED, "do-nyc3-01", name)
        for form, secret in bait.derived(tok).items():
            hits = bait.resolve(SEED, SENSORS, f"prefix {secret} suffix")
            assert hits == [("do-nyc3-01", name)], (name, form)
        jwt = bait.service_jwt(tok)
        assert bait.resolve(SEED, SENSORS, f"Authorization: Bearer {jwt}") == [("do-nyc3-01", name)]


def test_resolve_survives_url_encoding() -> None:
    tok = bait.token(SEED, "do-nyc3-01", "web.env.aws")
    for secret in bait.derived(tok).values():
        assert quote(secret, safe="") == secret
    encoded = urlencode({"k": bait.aws_secret_access_key(tok), "j": bait.service_jwt(tok)})
    assert bait.resolve(SEED, SENSORS, encoded) == [("do-nyc3-01", "web.env.aws")]


def test_resolve_orders_by_first_appearance_and_dedupes() -> None:
    a = bait.token(SEED, "do-nyc3-01", "web.env.db")
    b = bait.api_key(bait.token(SEED, "li-us-east-01", "web.env.apikey"))
    text = f"{b} then {a} then {b} then {a}"
    assert bait.resolve(SEED, SENSORS, text) == [
        ("li-us-east-01", "web.env.apikey"),
        ("do-nyc3-01", "web.env.db"),
    ]


def test_resolve_uppercased_token() -> None:
    tok = bait.token(SEED, "do-nyc3-01", "ssh.banner.nonce")
    assert bait.resolve(SEED, SENSORS, f"X-Ref: {tok.upper()}") == [("do-nyc3-01", "ssh.banner.nonce")]


def test_resolve_near_misses() -> None:
    tok = bait.token(SEED, "do-nyc3-01", "web.env.db")
    assert bait.resolve(SEED, SENSORS, "") == []
    assert bait.resolve(SEED, SENSORS, tok[:-1]) == []
    assert bait.resolve(SEED, SENSORS, "deadbeefdeadbeef AKIAIOSFODNN7EXAMPLE sk-test") == []
    assert bait.resolve(SEED, ["some-other-sensor"], tok) == []
    assert bait.resolve("wrong-seed", SENSORS, tok) == []


def test_cli_token_manifest_resolve() -> None:
    root = str(Path(__file__).resolve().parents[2])
    env = {**os.environ, "BAIT_SEED": SEED, "PYTHONPATH": root}
    run = lambda *args, stdin="": subprocess.run(  # noqa: E731
        [sys.executable, "-m", "deckhead_bait", *args], env=env, input=stdin, capture_output=True, text=True
    )
    tok = bait.token(SEED, "do-nyc3-01", "ssh.password.webenv")
    assert run("token", "do-nyc3-01", "ssh.password.webenv").stdout.strip() == tok
    assert run("token", "do-nyc3-01", "no.such.placement").returncode == 2
    assert tok in run("manifest", "do-nyc3-01").stdout
    out = run("resolve", ",".join(SENSORS), stdin=f"login with {tok}")
    assert out.stdout.strip() == "do-nyc3-01\tssh.password.webenv"
    env.pop("BAIT_SEED")
    assert subprocess.run([sys.executable, "-m", "deckhead_bait", "manifest", "x"], env=env).returncode == 2
