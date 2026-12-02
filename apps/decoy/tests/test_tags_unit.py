"""Each tag heuristic in isolation: a positive case and its near misses."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest
from conftest import make_jwt

from app import tags


def hs256(header_payload: str, secret: str) -> str:
    mac = hmac.new(secret.encode(), header_payload.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


# --- jwt ---


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_jwt_unsigned_variants(alg: str) -> None:
    found = tags.find_jwts("Bearer " + make_jwt({"alg": alg, "typ": "JWT"}, {"sub": "a"}))
    assert len(found) == 1 and found[0].unsigned and found[0].claims == {"sub": "a"}


def test_jwt_signed_is_not_unsigned() -> None:
    token = make_jwt({"alg": "HS256"}, {"sub": "a"}, "c2ln")
    assert [j.unsigned for j in tags.find_jwts(token)] == [False]


def test_jwt_near_misses() -> None:
    assert tags.find_jwts("Bearer sk-abc.def.ghi") == []
    assert tags.find_jwts("eyJhbGciOiJub25lIn0") == []  # one segment only
    assert tags.find_jwts("eyJub3QganNvbg.e30.") == []  # header is not JSON
    assert tags.find_jwts("") == []


def test_jwt_count_is_bounded() -> None:
    token = make_jwt({"alg": "none"}, {})
    assert len(tags.find_jwts(" ".join([token] * 50))) == tags.MAX_JWTS


def test_jwt_signed_with() -> None:
    unsigned = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "a", "role": "admin"})
    header_payload = unsigned.rsplit(".", 1)[0]
    good = tags.find_jwts(f"{header_payload}.{hs256(header_payload, 'right')}")[0]
    assert good.signed_with("right")
    assert not good.signed_with("wrong")
    assert not tags.find_jwts(unsigned)[0].signed_with("right")


# --- placeholder input ---


@pytest.mark.parametrize(
    "pairs",
    [
        [("email", "test@example.com")],
        [("email", "admin@EXAMPLE.org")],
        [("callback", "http://evil.com/x")],
        [("url", "https://sub.attacker.com:8443/a?b=c")],
        [("redirect", "//evil.com")],
        [("email", "someone@corp.test")],
        [("username", "testuser")],
        [("name", "John Doe")],
        [("user", " asdf ")],
    ],
)
def test_placeholder_positive(pairs: list[tuple[str, str]]) -> None:
    assert tags.placeholder_input(pairs)


@pytest.mark.parametrize(
    "pairs",
    [
        [],
        [("email", "alice@northwind-trading.io")],
        [("username", "admin")],
        [("username", "root")],
        [("password", "test")],  # a guess, not a placeholder identity
        [("comment", "this is a test of the system")],
        [("host", "notevil.community")],
        [("url", "https://myexample.com.evil-corp.net/")],
        [("name", "testament")],
    ],
)
def test_placeholder_near_miss(pairs: list[tuple[str, str]]) -> None:
    assert not tags.placeholder_input(pairs)


def test_flatten_is_bounded() -> None:
    wide = {f"k{i}": "v" for i in range(500)}
    assert len(list(tags.flatten(wide))) == 64
    deep: dict = {}
    node = deep
    for _ in range(50):
        node["n"] = {}
        node = node["n"]
    node["leaf"] = "x"
    assert list(tags.flatten(deep)) == []
    assert list(tags.flatten({"a": [{"email": "x@y.z"}, 5, None]})) == [("email", "x@y.z")]


# --- random-looking paths ---


@pytest.mark.parametrize(
    "path",
    [
        "/a8f3k2x9q1",
        "/xK9mQ2pL7wZ3",
        "/3f9a1c0b7d2e4f6a",
        "/c0a8f1d2-1234-4abc-9def-0123456789ab",
        "/static/Zq7Lm2Xp9Rt4.php",
        "/qzxkvbnmtrwpls",
        "/prefix/9f8e7d6c5b4a/",
    ],
)
def test_random_path_positive(path: str) -> None:
    assert tags.looks_random(path)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/wp-login.php",
        "/administrator",
        "/phpmyadmin/index.php",
        "/server-status",
        "/backup2023.zip",
        "/index_old_v2",
        "/api/v1/users",
        "/a1b2",  # too short
        "/.env",
        "/favicon.ico",
        "/deadbeef12",
    ],
)
def test_random_path_near_miss(path: str) -> None:
    assert not tags.looks_random(path)


# --- baseline then burst ---


def burst(state: tags.BaselineState, start: float, count: int, step: float = 0.1) -> list[list[str]]:
    return [state.observe(start + i * step, 404, f"/admin{i}") for i in range(count)]


def test_baseline_then_burst() -> None:
    state = tags.BaselineState()
    assert state.observe(0.0, 404, "/Zq7Lm2Xp9Rt4") == ["random_404"]
    results = burst(state, 0.1, tags.BASELINE_BURST)
    assert results[:-1] == [[]] * (tags.BASELINE_BURST - 1)
    assert results[-1] == ["baseline_404"]
    assert burst(state, 2.0, 5) == [[]] * 5  # reported once per baseline


def test_baseline_without_burst() -> None:
    state = tags.BaselineState()
    state.observe(0.0, 404, "/Zq7Lm2Xp9Rt4")
    assert burst(state, 0.1, tags.BASELINE_BURST - 1) == [[]] * (tags.BASELINE_BURST - 1)


def test_baseline_burst_too_late() -> None:
    state = tags.BaselineState()
    state.observe(0.0, 404, "/Zq7Lm2Xp9Rt4")
    late = burst(state, tags.BASELINE_WINDOW + 1, tags.BASELINE_BURST + 2)
    assert all(r == [] for r in late)


def test_burst_without_baseline() -> None:
    state = tags.BaselineState()
    assert state.observe(0.0, 404, "/wp-login.php") == []
    assert burst(state, 0.1, 30) == [[]] * 30


def test_random_path_that_exists_is_not_a_baseline() -> None:
    state = tags.BaselineState()
    assert state.observe(0.0, 200, "/Zq7Lm2Xp9Rt4") == []
    assert burst(state, 0.1, 20) == [[]] * 20


def test_several_calibration_probes_count_as_one_baseline() -> None:
    state = tags.BaselineState()
    assert state.observe(0.0, 404, "/Zq7Lm2Xp9Rt4") == ["random_404"]
    assert state.observe(0.1, 404, "/Hw3Kd8Ns5Vb1") == ["random_404"]
    results = burst(state, 0.2, tags.BASELINE_BURST - 1)
    assert results[-1] == ["baseline_404"]


# --- corrected retry ---

PREV = tags.PendingFix(seq=4, method="POST", path="/login", fields=frozenset({"email"}), data={"password": "pw"})


def test_corrected_retry_positive() -> None:
    assert tags.corrected_retry(PREV, 5, "POST", "/login", {"email": "a@b.cd", "password": "pw"}, [])


@pytest.mark.parametrize(
    ("seq", "method", "path", "data", "errors"),
    [
        (6, "POST", "/login", {"email": "a@b.cd", "password": "pw"}, []),  # not the next request
        (5, "PUT", "/login", {"email": "a@b.cd", "password": "pw"}, []),  # other method
        (5, "POST", "/register", {"email": "a@b.cd", "password": "pw"}, []),  # other path
        (5, "POST", "/login", {"email": "nope", "password": "pw"}, ["email"]),  # still wrong
        (5, "POST", "/login", {"email": "a@b.cd", "password": "other"}, []),  # changed something else
        (5, "POST", "/login", {"email": "a@b.cd", "password": "pw", "x": 1}, []),  # added something else
        (5, "POST", "/login", {"email": "a@b.cd"}, []),  # dropped something else
        (5, "POST", "/login", None, []),  # no object at all
    ],
)
def test_corrected_retry_near_miss(seq: int, method: str, path: str, data: object, errors: list[str]) -> None:
    assert not tags.corrected_retry(PREV, seq, method, path, data, errors)


def test_corrected_retry_without_previous_error() -> None:
    assert not tags.corrected_retry(None, 5, "POST", "/login", {"email": "a@b.cd"}, [])


def test_corrected_retry_after_unparseable_body() -> None:
    prev = tags.PendingFix(seq=1, method="POST", path="/login", fields=frozenset({"$body"}), data=None)
    assert tags.corrected_retry(prev, 2, "POST", "/login", {"email": "a@b.cd"}, ["password"])
    assert not tags.corrected_retry(prev, 2, "POST", "/login", None, ["$body"])
