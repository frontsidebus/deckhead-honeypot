"""Field catalogue from the event contract (ARCHITECTURE.md section 5), used for query autocomplete.

Quickwit's describe API does not list dynamically mapped fields, so the console offers this static
list merged with the field names it sees in a sample of recent hits.
"""

from __future__ import annotations

COMMON: tuple[str, ...] = ("timestamp", "sensor", "log_type", "src_ip")

KNOWN_FIELDS: dict[str, tuple[str, ...]] = {
    "deckhead-decoy": COMMON + (
        "event.kind", "event.id", "event.duration_ms", "persona", "src_port", "dst_port", "tls",
        "session.id", "session.seq", "session.gap_ms",
        "http.request.method", "http.request.bytes", "http.request.body", "http.request.body_sha256",
        "http.request.header_names", "http.version", "http.response.status_code", "http.response.bytes",
        "url.path", "url.query", "url.original", "user_agent.original",
        "bait.served", "bait.used", "bait.kind",
        "llm.model", "llm.auth_scheme", "llm.stream", "llm.messages_count", "llm.tools_count",
        "mcp.method", "mcp.client_name", "mcp.client_version", "mcp.tool", "tags",
    ),
    "deckhead-cowrie": COMMON + (
        "eventid", "session", "protocol", "src_port", "dst_ip", "dst_port", "username", "password", "input",
        "message", "version", "hassh", "hasshAlgorithms", "kexAlgs", "duration", "duration_ms", "url", "outfile",
        "shasum", "filename", "arch", "ttylog", "width", "height",
    ),
    "deckhead-suricata": COMMON + (
        "event_type", "src_port", "dest_ip", "dest_port", "proto", "app_proto", "flow_id", "community_id", "in_iface",
        "alert.signature", "alert.signature_id", "alert.category", "alert.severity", "alert.action",
        "tls.ja4", "tls.ja3.hash", "tls.ja3s.hash", "tls.sni", "tls.version", "tls.subject", "tls.issuerdn",
        "ssh.client.hassh.hash", "ssh.client.software_version", "ssh.client.proto_version", "ssh.server.hassh.hash",
        "http.hostname", "http.url", "http.http_user_agent", "http.http_method", "http.status", "http.protocol",
        "dns.type", "dns.rrname", "dns.rrtype", "dns.rcode",
        "flow.pkts_toserver", "flow.pkts_toclient", "flow.bytes_toserver", "flow.bytes_toclient", "flow.start",
        "flow.end", "flow.age", "flow.state", "flow.reason",
    ),
}  # fmt: skip

# Default hits-table columns per index.
DEFAULT_COLUMNS: dict[str, tuple[str, ...]] = {
    "deckhead-decoy": ("timestamp", "sensor", "src_ip", "persona", "http.request.method", "url.path",
                       "http.response.status_code", "bait.kind", "tags"),
    "deckhead-cowrie": ("timestamp", "sensor", "src_ip", "eventid", "username", "password", "input"),
    "deckhead-suricata": ("timestamp", "sensor", "src_ip", "event_type", "app_proto", "dest_port", "alert.signature"),
}  # fmt: skip

# Fields offered in the facet sidebar. Each must be a fast field (see README, "Quickwit mappings").
FACET_FIELDS: dict[str, tuple[str, ...]] = {
    "deckhead-decoy": ("sensor", "src_ip", "persona", "event.kind", "http.request.method", "http.response.status_code",
                       "url.path", "user_agent.original", "bait.kind", "bait.used", "tags", "llm.model", "mcp.method",
                       "mcp.client_name", "mcp.tool"),
    "deckhead-cowrie": ("sensor", "src_ip", "eventid", "username", "password", "version", "hassh", "protocol"),
    "deckhead-suricata": ("sensor", "src_ip", "event_type", "app_proto", "dest_port", "alert.signature", "tls.ja4",
                          "tls.ja3.hash", "tls.sni", "ssh.client.hassh.hash", "ssh.client.software_version",
                          "http.http_user_agent"),
}  # fmt: skip

# ---- what a model is told when it writes a query from a question (analyst.py) ----
# All of it is written here. Field names seen in events are not offered to the model: an event's
# keys are not ours.

# Fields with the `default` tokenizer (mgmt/quickwit/indexes): a term or phrase matches words in
# them. Every other field matches its whole value only. A test compares this with the mappings.
TEXT_FIELDS: dict[str, tuple[str, ...]] = {
    "deckhead-decoy": ("http.request.body", "url.original", "url.query", "user_agent.original"),
    "deckhead-cowrie": ("input", "message", "url"),
    "deckhead-suricata": ("alert.signature", "http.http_user_agent", "http.url"),
}

ABOUT: dict[str, str] = {
    "deckhead-decoy": "One event per request to the decoys: a web application, a fake LLM API (OpenAI-style), "
                      "a fake MCP server and a fake Docker API. Carries the bait fields and the behaviour tags.",
    "deckhead-cowrie": "The SSH and telnet honeypot: connections, client versions, logins (username, password), "
                       "the commands typed (`input`) and downloads.",
    "deckhead-suricata": "Network metadata seen at the sensor: flows, TLS and SSH fingerprints, HTTP, DNS, and IDS alerts.",
}  # fmt: skip

# Values worth knowing, per field. Not exhaustive.
VALUES: dict[str, dict[str, tuple[str, ...]]] = {
    "deckhead-decoy": {
        "event.kind": ("http", "llm", "mcp", "tcp"),
        "persona": ("web", "llm", "mcp", "docker", "generic"),
        "bait.kind": ("canary_fetch", "nonce_echo", "credential_use", "spec_route"),
        "tags": ("baseline_404", "random_404", "placeholder_input", "corrected_retry", "self_verify", "jwt_alg_none",
                 "rate_limited"),
        "mcp.method": ("initialize", "tools/list", "tools/call"),
    },
    "deckhead-cowrie": {
        "eventid": ("cowrie.session.connect", "cowrie.client.version", "cowrie.client.kex", "cowrie.login.success",
                    "cowrie.login.failed", "cowrie.command.input", "cowrie.command.failed", "cowrie.session.file_download",
                    "cowrie.session.closed"),
        "protocol": ("ssh", "telnet"),
    },
    "deckhead-suricata": {
        "event_type": ("alert", "flow", "tls", "ssh", "http", "dns"),
        "app_proto": ("tls", "ssh", "http", "dns"),
        "proto": ("TCP", "UDP", "ICMP"),
    },
}  # fmt: skip
