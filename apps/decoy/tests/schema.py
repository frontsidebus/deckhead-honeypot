"""A small checker for decoy events against ARCHITECTURE.md section 5.1.

`check(event)` returns a list of problems (empty when the event conforms).
Fields are addressed by dotted path. Contract fields are required where the
contract makes them unconditional; groups that the contract allows to be
absent are checked only when present. Fields the decoy adds beyond the
contract are listed in EXTRA so that nothing undocumented slips in.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from deckhead_bait import PLACEMENTS

Check = Callable[[Any], bool]

_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3,9}Z")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_SENSOR_RE = re.compile(r"[a-z0-9-]{1,32}")

SURFACES = {"web", "llm", "mcp", "docker", "generic"}
BAIT_KINDS = {None, "canary_fetch", "nonce_echo", "credential_use", "spec_route"}
TAGS = {
    "baseline_404", "random_404", "jwt_alg_none", "self_verify", "write_then_delete", "corrected_retry",
    "placeholder_input", "body_truncated", "oversize_body", "slow_body", "client_disconnect",
    "rate_limited", "handler_error", "handler_timeout", "decoy_tool_call", "agent_config_fetch",
    "llm_pull_attempt", "llm_model_mgmt", "docker_write_attempt", "invalid_http",
}  # fmt: skip


def _str(value: Any) -> bool:
    return isinstance(value, str)


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bool(value: Any) -> bool:
    return isinstance(value, bool)


def _num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0


def _port(value: Any) -> bool:
    return _int(value) and 0 <= value <= 65535


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _placements(value: Any) -> bool:
    return _str_list(value) and all(v in PLACEMENTS for v in value) and len(set(value)) == len(value)


def _matches(pattern: re.Pattern[str]) -> Check:
    return lambda v: isinstance(v, str) and pattern.fullmatch(v) is not None


def _one_of(options: set[Any]) -> Check:
    return lambda v: v in options


def _headers(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(k, str) and k == k.lower() and isinstance(v, str) for k, v in value.items())


# Unconditional contract fields.
REQUIRED: dict[str, Check] = {
    "timestamp": _matches(_TS_RE),
    "sensor": _matches(_SENSOR_RE),
    "log_type": _one_of({"decoy"}),
    "event.kind": _one_of({"http", "llm", "mcp", "tcp"}),
    "event.id": _matches(_UUID_RE),
    "event.duration_ms": _num,
    "persona": _one_of(SURFACES),
    "src_ip": _str,
    "src_port": _port,
    "dst_port": _port,
    "tls": _bool,
    "session.id": _matches(re.compile(r"[0-9a-f]{20}")),
    "session.seq": lambda v: _int(v) and v >= 1,
    "session.gap_ms": lambda v: v is None or (_int(v) and v >= 0),
    "bait.served": _placements,
    "bait.used": _placements,
    "bait.kind": _one_of(BAIT_KINDS),
    "tags": lambda v: _str_list(v) and set(v) <= TAGS and len(set(v)) == len(v),
}

# Contract fields present on every event that came through HTTP parsing.
HTTP_REQUIRED: dict[str, Check] = {
    "http.version": _one_of({"1.0", "1.1"}),
    "http.request.method": lambda v: _str(v) and v == v.upper(),
    "http.request.bytes": lambda v: _int(v) and v >= 0,
    "http.request.body": lambda v: _str(v) and len(v.encode("utf-8")) <= 16 * 1024,
    "http.request.body_sha256": _matches(_SHA_RE),
    "http.request.header_names": _str_list,
    "http.request.headers": _headers,
    "http.response.status_code": lambda v: _int(v) and 100 <= v <= 599,
    "http.response.bytes": lambda v: _int(v) and v >= 0,
    "url.path": _str,
    "url.query": _str,
    "url.original": _str,
}

# Contract fields in groups that may be absent.
OPTIONAL: dict[str, Check] = {
    "user_agent.original": _str,
    "llm.model": _str,
    "llm.auth_scheme": _str,
    "llm.stream": _bool,
    "llm.messages_count": _int,
    "llm.tools_count": _int,
    "mcp.method": _str,
    "mcp.client_name": _str,
    "mcp.client_version": _str,
    "mcp.tool": _str,
}

# Fields beyond the contract (documented in apps/decoy/README.md).
EXTRA: dict[str, Check] = {
    "http.request.body_truncated": _bool,
    "auth.scheme": _str,
    "auth.length": _int,
    "auth.sha256_prefix": _matches(re.compile(r"[0-9a-f]{12}")),
    "jwt.alg": _str,
    "jwt.claim_names": _str_list,
    "jwt.claims": _str,
    "llm.api": _one_of({"ollama", "openai"}),
    "llm.roles": _str_list,
    "llm.system_prompt_present": _bool,
    "llm.system_prompt_length": _int,
    "llm.system_prompt_preview": lambda v: _str(v) and len(v) <= 2048,
    "llm.last_user_length": _int,
    "llm.last_user_preview": lambda v: _str(v) and len(v) <= 2048,
    "mcp.methods": _str_list,
    "mcp.protocol_version": _str,
    "mcp.capabilities": _str_list,
    "docker.action": _str,
    "docker.image": _str,
    "docker.tag": _str,
    "docker.cmd": _str,
    "docker.privileged": _bool,
    "docker.binds": _str_list,
    "docker.container": _str,
    "docker.exec_id": _str,
    "tcp.first_bytes": _str,
    "tcp.first_bytes_hex": _str,
    "tcp.first_bytes_sha256": _matches(_SHA_RE),
}

_LEAF_OBJECTS = {"http.request.headers"}


def leaves(value: Any, prefix: str = "") -> dict[str, Any]:
    """Dotted path -> value for every leaf (lists and header maps are leaves)."""
    out: dict[str, Any] = {}
    for key, item in value.items():
        path = f"{prefix}{key}"
        if isinstance(item, dict) and path not in _LEAF_OBJECTS:
            out.update(leaves(item, path + "."))
        else:
            out[path] = item
    return out


def check(event: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    flat = leaves(event)
    is_tcp = flat.get("event.kind") == "tcp"
    required = dict(REQUIRED) if is_tcp else {**REQUIRED, **HTTP_REQUIRED}
    known = {**REQUIRED, **HTTP_REQUIRED, **OPTIONAL, **EXTRA}
    for path in required:
        if path not in flat:
            problems.append(f"missing {path}")
    for path, value in flat.items():
        if path not in known:
            problems.append(f"unknown field {path}")
        elif not known[path](value):
            problems.append(f"bad value for {path}: {value!r}")
        elif value is None and path not in ("session.gap_ms", "bait.kind"):
            problems.append(f"null-filled field {path}")
    # Groups are all-or-nothing for their contract fields.
    for group in ("llm", "mcp"):
        if group in event and event["event"]["kind"] != group:
            problems.append(f"{group} group on a {event['event']['kind']} event")
    if "llm" in event:
        for name in ("model", "auth_scheme", "stream", "messages_count", "tools_count"):
            if name not in event["llm"]:
                problems.append(f"missing llm.{name}")
    if not is_tcp:
        names = flat.get("http.request.header_names", [])
        headers = flat.get("http.request.headers", {})
        if {n.lower() for n in names} != set(headers):
            problems.append("header_names and headers disagree")
        original = flat.get("url.path", "") + (f"?{flat['url.query']}" if flat.get("url.query") else "")
        if flat.get("url.original") != original:
            problems.append("url.original is not path?query")
    return problems
