"""Capture-time tag heuristics. Pure functions and small state holders.

Every heuristic is documented with its exact rule in apps/decoy/README.md;
keep the two in step.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

# --- JWTs -----------------------------------------------------------------------

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
MAX_JWTS = 4


@dataclass(frozen=True, slots=True)
class Jwt:
    raw: str
    header: dict[str, Any]
    claims: dict[str, Any]
    signature: str

    @property
    def alg(self) -> str:
        alg = self.header.get("alg")
        return alg if isinstance(alg, str) else ""

    @property
    def unsigned(self) -> bool:
        return self.alg.lower() == "none"

    def signed_with(self, secret: str) -> bool:
        if self.alg != "HS256" or not self.signature:
            return False
        signing_input = self.raw.rsplit(".", 1)[0].encode("ascii")
        mac = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
        expected = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return hmac.compare_digest(expected, self.signature)


def _b64url_json(segment: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw)
    except (ValueError, binascii.Error, UnicodeDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def find_jwts(text: str) -> list[Jwt]:
    """JWT-shaped strings whose header segment decodes to a JSON object."""
    out: list[Jwt] = []
    for match in _JWT_RE.finditer(text):
        header_seg, payload_seg, signature = match.group(0).split(".")
        header = _b64url_json(header_seg)
        if header is None:
            continue
        out.append(Jwt(match.group(0), header, _b64url_json(payload_seg) or {}, signature))
        if len(out) >= MAX_JWTS:
            break
    return out


# --- placeholder input ----------------------------------------------------------

_PLACEHOLDER_DOMAINS = frozenset(
    {
        "example.com", "example.org", "example.net", "test.com", "evil.com", "attacker.com",
        "hacker.com", "malicious.com", "foo.com", "bar.com", "domain.com", "email.com",
    }
)  # fmt: skip
_PLACEHOLDER_TLDS = (".example", ".test", ".invalid")
_PLACEHOLDER_NAMES = frozenset(
    {
        "test", "tester", "testuser", "test user", "test_user", "testing", "test1", "test123",
        "test1234", "foo", "bar", "baz", "foobar", "asdf", "asdfasdf", "qwerty", "john", "john doe",
        "johndoe", "jane doe", "janedoe", "user", "user1", "username", "string", "placeholder",
        "example", "dummy", "abc", "abc123", "aaa", "aaaa", "xxx", "123", "1234", "12345", "123456",
    }
)  # fmt: skip
_NAME_KEYS = frozenset(
    {"username", "user", "login", "name", "email", "first_name", "last_name", "full_name", "displayname"}
)
_HOST_RE = re.compile(r"(?<![A-Za-z0-9-])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})(?![A-Za-z0-9-])")


def _placeholder_host(host: str) -> bool:
    host = host.lower()
    if host.endswith(_PLACEHOLDER_TLDS):
        return True
    return any(host == d or host.endswith("." + d) for d in _PLACEHOLDER_DOMAINS)


def placeholder_input(pairs: Iterable[tuple[str, str]]) -> bool:
    """True if any input value is an obvious stand-in.

    A value counts when (a) it contains a host name (bare, in a URL or after
    the @ of an e-mail address) that is a known placeholder domain or uses a
    reserved TLD, or (b) its key is a name-like field and the whole value is a
    stock dummy name such as "test" or "john doe". "admin" and "root" are real
    guesses, not placeholders.
    """
    for key, value in pairs:
        if key.lower() in _NAME_KEYS and value.strip().lower() in _PLACEHOLDER_NAMES:
            return True
        for match in _HOST_RE.finditer(value):
            if _placeholder_host(match.group(1)):
                return True
    return False


def flatten(value: Any, key: str = "", depth: int = 0, budget: list[int] | None = None) -> Iterator[tuple[str, str]]:
    """(leaf key, string value) pairs of a decoded JSON document, bounded."""
    budget = [64] if budget is None else budget
    if budget[0] <= 0 or depth > 4:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flatten(v, str(k), depth + 1, budget)
    elif isinstance(value, list):
        for v in value[:16]:
            yield from flatten(v, key, depth + 1, budget)
    elif isinstance(value, str):
        budget[0] -= 1
        yield key, value[:512]


# --- random-looking paths and the baseline/burst pattern ------------------------

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_STEM_RE = re.compile(r"[A-Za-z0-9_-]{8,128}")


def _char_class(c: str) -> int:
    return 0 if c.isdigit() else 1 if c.islower() else 2


def looks_random(path: str) -> bool:
    """True if the last path segment looks machine-generated rather than a word.

    The segment is cut at its first dot. It is random-looking when it is a
    UUID, or is 8+ chars of [A-Za-z0-9_-] and, ignoring - and _, either
    switches between digit/lower/upper at least 4 times, or is 10+ letters of
    one case with at most a quarter vowels.
    """
    segment = path.rstrip("/").rsplit("/", 1)[-1]
    stem = segment.split(".", 1)[0]
    if _UUID_RE.fullmatch(stem):
        return True
    if not _STEM_RE.fullmatch(stem):
        return False
    core = stem.replace("-", "").replace("_", "")
    if len(core) < 8:
        return False
    switches = sum(1 for a, b in zip(core, core[1:], strict=False) if _char_class(a) != _char_class(b))
    if switches >= 4:
        return True
    if core.isalpha() and len(core) >= 10 and (core.islower() or core.isupper()):
        vowels = sum(1 for c in core.lower() if c in "aeiou")
        return vowels * 4 <= len(core)
    return False


BASELINE_WINDOW = 10.0  # seconds after the random 404 in which the burst must happen
BASELINE_BURST = 8  # further requests in that window that make it a burst


@dataclass(slots=True)
class BaselineState:
    """Per-session detector for "probe a nonsense path, then enumerate".

    Content-discovery tools calibrate on a path that cannot exist before a
    burst. The random 404 itself is tagged `random_404` at once; the request
    that completes the burst is tagged `baseline_404`.
    """

    armed_at: float | None = None
    followers: int = 0

    def observe(self, now: float, status: int, path: str) -> list[str]:
        tags: list[str] = []
        if self.armed_at is not None:
            if now - self.armed_at > BASELINE_WINDOW:
                self.armed_at = None
            else:
                self.followers += 1
                if self.followers >= BASELINE_BURST:
                    tags.append("baseline_404")
                    self.armed_at = None
        if status == 404 and looks_random(path):
            tags.append("random_404")
            if self.armed_at is None and "baseline_404" not in tags:
                self.armed_at = now
                self.followers = 0
        return tags


# --- corrected retry ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PendingFix:
    """A descriptive error we returned, awaiting the session's next request."""

    seq: int
    method: str
    path: str
    fields: frozenset[str]
    data: dict[str, Any] | None  # the rejected top-level object, if there was one


def corrected_retry(
    prev: PendingFix | None,
    seq: int,
    method: str,
    path: str,
    data: Any,
    error_fields: Iterable[str],
) -> bool:
    """True if this request fixes exactly what the previous error named.

    Requires: it is the very next request of the session; same method and
    path; none of the fields the error named is still in error; and every
    other top-level field is unchanged (nothing else added, removed or edited).
    """
    if prev is None or seq != prev.seq + 1 or method != prev.method or path != prev.path:
        return False
    if prev.fields & set(error_fields):
        return False
    if not isinstance(data, dict):
        return False
    if prev.data is None:
        return True
    others_before = {k: v for k, v in prev.data.items() if k not in prev.fields}
    others_now = {k: v for k, v in data.items() if k not in prev.fields}
    return others_before == others_now
