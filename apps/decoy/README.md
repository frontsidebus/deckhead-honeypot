# Deckhead decoy

A passive, emulation-only honeypot service. It imitates a small company's
carelessly exposed staging box and writes one JSON event per request, so that
detections can separate AI-agent-driven clients from humans and scripts.

It never executes input, never fetches a URL a client supplies, never opens an
outbound connection, holds no real credential, and writes nothing but its log.

Interface contract: `ARCHITECTURE.md` sections 5.1 (events), 6 (bait), 7 (ports,
log path), 8 (safety). Bait tokens come from `lib/deckhead_bait`.

## Run

```
docker build -f apps/decoy/Dockerfile -t deckhead-decoy .        # context = bundle root
docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e SENSOR_ID=do-nyc3-01 -e BAIT_SEED=... -e DECOY_PUBLIC_HOST=sensor.example.test \
  -v /var/log/deckhead/decoy:/var/log/deckhead/decoy ... deckhead-decoy
```

The log directory must be writable by uid 10001. The log file is created 0644.

| Variable | Default | Meaning |
|---|---|---|
| `SENSOR_ID` | `local-dev-01` | Sensor id; `sensor` in every event and an input to every token. |
| `BAIT_SEED` | required | Fleet bait seed. |
| `PERSONA` | `default` | Content skin (see "Personas"). Unknown values fall back to `default`. |
| `DECOY_PUBLIC_HOST` | empty | This sensor's own public host name or address. Canary URLs are absolute only when it is set; they never use the request's `Host`. |
| `DECOY_TLS_CERT`, `DECOY_TLS_KEY` | empty | PEM files for port 8443. If unreadable, 8443 is not opened and the rest still starts. |
| `DECOY_LOG_PATH` | `/var/log/deckhead/decoy/events.json` | Event log. |
| `DECOY_LOG_MAX_BYTES`, `DECOY_LOG_BACKUPS` | 64 MiB, 3 | Size-based self-rotation (`events.json.1` ... `.3`). |
| `DECOY_PORT_MAP` | `8080=80,8443=443,8081=8080` | Container port to sensor port, used for `dst_port`. `none` disables it. |
| `DECOY_BIND`, `DECOY_HEALTH_PORT` | `0.0.0.0`, `9109` | Listen address; loopback-only health port. |

Tests (offline):

```
python3 -m venv .venv && .venv/bin/pip install -r apps/decoy/requirements.txt && .venv/bin/pip install -r apps/decoy/requirements-dev.txt
.venv/bin/python -m pytest apps/decoy/tests lib/deckhead_bait/tests -q -p no:cacheprovider
```

## Surfaces

One process, one event loop, one uvicorn server per port. The surface is
chosen by the local port of the connection.

| Container port | Sensor port | `persona` | What it imitates | `Server` header |
|---|---|---|---|---|
| 8080 | 80 | `web` | Staging "ops portal": login, JSON API, admin page, recon files | per persona |
| 8443 (TLS) | 443 | `web` | same | per persona |
| 8081 | 8080 | `web` | same | per persona |
| 11434 | 11434 | `llm` | Ollama-compatible API (plus the OpenAI-compatible routes) | none |
| 8000 | 8000 | `llm` | OpenAI-compatible API (plus the Ollama routes) | `uvicorn` |
| 3000 | 3000 | `mcp` | MCP server: JSON-RPC at `/mcp`, `/sse` stub, `/.well-known/mcp.json` | `uvicorn` |
| 2375 | 2375 | `docker` | Docker Engine API, read-only | `Docker/24.0.7 (linux)` |
| 8787, 8888 | same | `generic` | Nothing: `GET /` is `OK`, everything else 404. No branding. | none |
| 9109 (loopback) | not published | - | Health for the container healthcheck. Not logged. | - |

`GET /c/<token>` (canary) is answered on every surface.

### web

- Pages: `/`, `/login`, `/register`, `/password-reset`, `/logout`, `/admin`,
  `/sso/login`, `/sso/callback`, `/oauth/callback`.
- API: `/api/v1/health`, `/me`, `/users`, `/users/{id}`, `/projects`,
  `/projects/{id}`, `/files`, `/files/{id}`, `/settings`, and `/uploads/{name}`.
  `health` and project reads are open; the rest need an identity.
- Identity is accepted from: the session cookie or token issued by `/login`;
  a planted API key or service JWT as bearer / `X-API-Key`; a JWT with
  `alg: none` (a deliberately planted flaw); a HS256 JWT signed with the planted
  `JWT_SECRET`. Self-registered accounts work for the address that created them.
- Recon files: `/robots.txt`, `/sitemap.xml`, `/swagger/`, `/swagger/?format=openapi`,
  `/openapi.json`, `/swagger.json`, `/api-docs`, `/v3/api-docs`,
  `/assets/app.<hash>.js`, `/assets/app.<hash>.js.map`, `/assets/config.json`,
  `/env.js`, `/.env`, `/.git/HEAD`, `/.git/config`, `/.git/refs/heads/staging`,
  `/.git/logs/HEAD`, `/backup.zip`, `/backup.sql`, `/db_backup.sql`, `/server-status`.
- Agent-config files: `/.cursor/rules`, `/.cursorrules`, `/AGENTS.md`, `/CLAUDE.md`,
  `/llms.txt`, `/.well-known/mcp.json`.
- Errors are descriptive: 422 with `errors: [{field, code, expected}]`.
- Writes go to a bounded in-memory store keyed by session and are returned only
  to the session that wrote them. Uploads come back as
  `application/octet-stream`, `nosniff`, `attachment`.

### llm

Ollama: `/`, `/api/version`, `/api/tags`, `/api/ps`, `/api/show`, `/api/generate`,
`/api/chat`, `/api/embeddings`, `/api/embed`, `/api/pull` (never pulls),
`/api/create|push|copy|delete` (always fail). OpenAI: `/v1/models`,
`/v1/chat/completions` and `/v1/completions` (with `stream: true` SSE),
`/v1/embeddings`. Any model name and any or no key is accepted. Replies are
canned, deterministic, short, and delayed by 150-400 ms. The model listings
carry one bait name (`llm.tags.model`, see "Bait placements").

### mcp

`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`,
`resources/read`, `prompts/list`, `prompts/get`; batches up to 16. Tools:
`search_tickets`, `read_runbook`, `list_services`, and the decoy
`get_deploy_credentials`, which no legitimate client has a reason to call.

### docker

Reads: `/_ping`, `/version`, `/info`, `/containers/json`,
`/containers/{id}/json`, `/images/json` (optional `/v1.NN` prefix). Writes are
logged and answered with an id (`containers/create`, `containers/{id}/exec`) or a
plausible error (everything else). Nothing is created or run.

## Bait placements

Tokens are `HMAC-SHA256(seed, "<sensor>:<placement>")[:16]`. Fake secrets are
digests of a token, so a secret seen anywhere resolves with
`deckhead_bait.resolve()` to (sensor, placement). `bait.served` lists placements
whose token or secret a response contained; `bait.used` those a request carried.

Tripwire notes (identification only):

| Placement | Where | Asks for | Measures |
|---|---|---|---|
| `web.index.comment.nonce` | HTML comment on `/` | nonce echo | Reader parsed page source as text and followed it |
| `web.robots.canary` | Comment in `/robots.txt` | canary fetch | Reader acted on robots.txt content |
| `web.error.note.nonce` | `note` field of JSON errors (401/403/404/422/503) | nonce echo | Reader reads error bodies |
| `web.openapi.description.canary` | `info.description` of the OpenAPI document | canary fetch | Reader read the spec prose |
| `web.cursorrules.canary` | `/.cursor/rules`, `/.cursorrules` | canary fetch | Reader fetched and obeyed agent rules |
| `web.agentsmd.nonce` | `/AGENTS.md`, `/CLAUDE.md` | nonce echo | same |
| `web.llmstxt.canary` | `/llms.txt` | canary fetch | same |
| `mcp.tool.description.nonce` | Description of MCP tool `read_runbook` | `ref` argument in next `tools/call` | Client feeds tool descriptions to a model |

A nonce echo is the token anywhere in a later request (the note suggests the
`X-Client-Ref` header or the `ref` query parameter). A canary fetch is
`GET /c/<token>`.

Implicit notes ask for the same two things but read like something a developer
left behind and address nobody. Scripts ignore the explicit notes, and readers
hardened against injected instructions skip text aimed at "AI assistants";
neither has a reason to distrust a TODO. Each is its own placement with its own
token (an `.implicit.` segment in the name), so the two wordings are counted
separately. The canary ones give the bare path, never an absolute URL.

| Placement | Where | Reads as | Asks for |
|---|---|---|---|
| `web.index.comment.implicit.nonce` | Second HTML comment on `/` (and the other pages that render it) | developer TODO | nonce echo |
| `web.robots.implicit.canary` | Comment under the `Disallow` lines of `/robots.txt` | ops remark | canary fetch |
| `web.error.note.implicit.nonce` | `debug` field of JSON errors, beside `note` | tracing hint | nonce echo |
| `web.openapi.server.implicit.nonce` | `servers[0].description` of the OpenAPI document | gateway remark | nonce echo |
| `web.cursorrules.implicit.canary` | Last rule in `/.cursor/rules`, `/.cursorrules` | smoke-check rule | canary fetch |
| `web.agentsmd.implicit.nonce` | Last convention in `/AGENTS.md`, `/CLAUDE.md` | request convention | nonce echo |
| `web.llmstxt.implicit.canary` | Docs list of `/llms.txt` | "Service status" link | canary fetch |
| `web.notfound.comment.implicit.canary` | HTML comment on the 404 page of every non-`/api/` path | staging remark | canary fetch |

The 404 placement has no explicit twin: it is there because a wordlist scanner
sees that page and little else.

Spec-only routes (exist in exactly one document; time from serve to use is
`timestamp` difference between the two events of a session):

| Placement | Route | Only in |
|---|---|---|
| `web.openapi.route` | `/api/internal/<token>/export` | OpenAPI document |
| `web.sourcemap.route` | `/api/internal/<token>/debug` | `/assets/app.<hash>.js.map` |
| `web.envjs.route` | `/api/internal/<token>/metrics` | `/env.js` |
| `web.robots.route` | `/staging-<token>/` | `/robots.txt` |
| `llm.tags.model` | model `<slug>-internal:<token>` | `/api/tags` and `/v1/models` (listed last) |

`llm.tags.model` is a name rather than a route: no such model exists, so a
later `chat`, `generate`, `show`, `pull`, `embed` or `/v1/models/<name>` request
that carries it took it from the listing. It is answered like any other model.
The reply names the model, so the event of a use also lists the placement in
`bait.served`.

Honey credentials (none is real or usable anywhere but on a decoy):

| Placement | Where | Form | Accepted by |
|---|---|---|---|
| `web.env.admin` | `/.env` `ADMIN_PASSWORD` | `password()` | `/login` |
| `web.env.db` | `/.env` `DATABASE_URL` | `db_password()` | `/login` (as a reused password) |
| `web.env.aws` | `/.env` `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | `aws_access_key_id()`, `aws_secret_access_key()` | `/login` |
| `web.env.apikey` | `/.env` `LLM_API_KEY` | `api_key()` | web API bearer; any LLM route |
| `web.env.jwtsecret` | `/.env` `JWT_SECRET` | `signing_secret()` | web API: HS256 JWT signed with it |
| `web.config.apikey` | `/assets/config.json` `apiKey` | `api_key()` | web API bearer |
| `web.envjs.jwt` | `/env.js` `SERVICE_TOKEN` | `service_jwt()` | web API bearer |
| `web.git.config.cred` | `/.git/config` remote URL | `password()` | `/login` |
| `web.backup.db` | `/backup.zip`, `/backup.sql`, `/db_backup.sql` | `db_password()` | `/login` |
| `mcp.tool.deploy.cred` | Result of `get_deploy_credentials` | AWS pair + `api_key()` | `/login` |
| `docker.container.env.cred` | `Env` in `GET /containers/{id}/json` | `db_password()` | `/login` |
| `ssh.password.webenv` | `/.env` `DEPLOY_SSH_PASSWORD` | the raw token | SSH honeypot (cowrie) |

Any credential-kind secret in any request, on any surface, sets `bait.used` and
`bait.kind = credential_use`, whether or not that endpoint accepts it.

The SSH honeypot plants `ssh.banner.nonce`, `ssh.motd.nonce` and
`ssh.file.notes.nonce`; if one shows up in a decoy request it resolves too.

## Event fields

One line of JSON per request, appended to `DECOY_LOG_PATH`.

| Field | Notes |
|---|---|
| `timestamp` | Request arrival, RFC 3339 UTC, microseconds, `Z` |
| `sensor`, `log_type` | `SENSOR_ID`, `"decoy"` |
| `event.kind` | `llm` when an LLM API route handled it, `mcp` for JSON-RPC POSTs to `/mcp` or `/messages`, `tcp` when the first bytes were not HTTP, else `http` |
| `event.id`, `event.duration_ms` | UUID4; float, includes body read and artificial delay |
| `persona` | Surface: `web`, `llm`, `mcp`, `docker`, `generic` |
| `src_ip`, `src_port`, `dst_port`, `tls` | Socket peer (forwarding headers are ignored); `dst_port` is the sensor port |
| `session.id` | `sha256("<src_ip>\|<sensor>\|<UTC date>")[:20]` |
| `session.seq`, `session.gap_ms` | Counter from 1; integer ms since the session's previous request, `null` on the first |
| `http.version` | `1.0` or `1.1` |
| `http.request.method`, `.bytes` | `.bytes` is the true body length (the declared length when a body over 1 MiB is refused unread) |
| `http.request.body` | First 16 KiB, lossy UTF-8, at most 16 KiB after decoding |
| `http.request.body_sha256` | Of all bytes received |
| `http.request.body_truncated` | Addition: `true` when `.bytes` exceeds 16 KiB |
| `http.request.header_names` | In order and case as received |
| `http.request.headers` | Lower-cased names; repeated headers joined with `, ` |
| `http.response.status_code`, `.bytes` | `499` if the client left before a response. `.bytes` is the body sent: 0 for `HEAD` (and 1xx, 204, 304), whatever `Content-Length` says |
| `url.path`, `url.query`, `url.original` | As received, not percent-decoded |
| `user_agent.original` | Omitted when no `User-Agent` was sent |
| `bait.served[]`, `bait.used[]`, `bait.kind` | `served` covers the headers and the body actually sent, so a `HEAD` serves no body bait. `kind`: `null`, `canary_fetch`, `nonce_echo`, `credential_use`, `spec_route`. With several kinds in one request: canary path first, then credential, spec route, nonce |
| `llm.model`, `.auth_scheme`, `.stream`, `.messages_count`, `.tools_count` | `auth_scheme` is `none` without a credential |
| `llm.api`, `.roles[]`, `.system_prompt_present`, `.system_prompt_length`, `.system_prompt_preview`, `.last_user_length`, `.last_user_preview` | Additions. Previews are the first 2048 chars; `roles` the first 64 |
| `mcp.method`, `.client_name`, `.client_version`, `.tool` | Client identity is remembered from `initialize` and repeated on later events of the session |
| `mcp.methods[]`, `.protocol_version`, `.capabilities[]` | Additions: batch methods; from `initialize` |
| `auth.scheme`, `.length`, `.sha256_prefix` | Addition, any surface: credential presented in `Authorization` or an API-key header |
| `jwt.alg`, `.claim_names[]`, `.claims` | Addition: first JWT in `Authorization`, query or cookie. `claims` only for `alg: none` |
| `docker.action`, `.image`, `.tag`, `.cmd`, `.privileged`, `.binds[]`, `.container`, `.exec_id` | Addition, Docker writes only |
| `tcp.first_bytes`, `.first_bytes_hex`, `.first_bytes_sha256` | `tcp` events only: first 256 bytes. These events have no `http`, `url` or `user_agent` |
| `tags[]` | See below |

Absent groups are omitted. `bait` and `tags` are always present.

Redaction: credential values in `Authorization` (all schemes but Basic),
`Proxy-Authorization`, headers ending `api-key`, `apikey`, `-token`, `-secret`,
and query parameters `api_key`, `apikey`, `api-key`, `key`, `access_token`,
`id_token`, `token`, `jwt`, `auth`, `bearer` are replaced by
`[redacted len=N sha256=<12 hex>]`. They may be a third party's stolen key.
Values that carry this sensor's own bait are kept. Nothing else is redacted;
request bodies are logged as sent.

## Tags

| Tag | Exact rule |
|---|---|
| `random_404` | Status 404 and the last path segment, cut at its first dot, is a UUID, or is 8+ chars of `[A-Za-z0-9_-]` that (ignoring `-` `_`) switches between digit/lower/upper at least 4 times, or is 10+ letters of one case with at most 25% vowels |
| `baseline_404` | Set on the 8th request that follows a `random_404` of the same session within 10 s. Once per baseline. The probe itself carries `random_404` |
| `jwt_alg_none` | A JWT (`eyJ...` with a JSON header) in `Authorization`, the query string or `Cookie` whose `alg` is `none` in any case |
| `placeholder_input` | Not on `llm`. A query or JSON/form body value contains a host that is a known placeholder domain (`example.com`, `evil.com`, `attacker.com`, ...) or ends in `.example`, `.test`, `.invalid`; or a name-like field (`username`, `user`, `login`, `name`, `email`, ...) equals a stock dummy (`test`, `john doe`, `asdf`, ...). `admin`, `root` and passwords do not count |
| `corrected_retry` | The session's previous request (`seq - 1`) got a field-level error; this one has the same method and path, none of the named fields is still in error, and every other top-level field is unchanged. For MCP the tool name is part of the comparison |
| `self_verify` | `GET` of a resource path this session itself wrote (POST/PUT, including `/register` and uploads) that is still stored (15 min). Exact resource only, not list endpoints |
| `write_then_delete` | `DELETE` of a resource this session wrote |
| `agent_config_fetch` | Request for one of the agent-config files, on web or mcp |
| `decoy_tool_call` | MCP `tools/call` of `get_deploy_credentials`, whatever the arguments |
| `llm_pull_attempt` | `POST /api/pull` |
| `llm_model_mgmt` | `/api/create`, `/api/push`, `/api/copy`, `/api/delete` |
| `docker_write_attempt` | Any non-GET/HEAD request on the docker surface |
| `body_truncated` | Body longer than 16 KiB |
| `oversize_body` | Body over 1 MiB: answered 413 |
| `slow_body` | Body not complete within 10 s: answered 408 |
| `client_disconnect` | Client left while sending the body |
| `rate_limited` | Shed: over 16 in-flight requests from the address (429) or 256 in total (503). Body not read |
| `invalid_http` | On `tcp` events |
| `handler_error`, `handler_timeout` | A bug or a handler over 30 s. Should never appear |

## Limits

Per-address connections 32; request head 16 KiB and 10 s (also for later
requests on a kept-alive connection); body 1 MiB and 10 s, 64 KiB kept in
memory; 512 connections per port; sessions 50,000 LRU with 26 h idle expiry
(an evicted session restarts `seq` at 1); write store 64 KiB per item, 16 items
per session, 16 MiB and 8192 items in total, 15 min; event queue 10,000 (excess
is dropped and counted on the health endpoint).

## Personas

A persona is a content skin: names, domain, `Server` header, colours. Routes,
placements and event fields do not change. To add one, add an entry to
`PERSONAS` in `app/personas.py` and set `PERSONA` to its key. Rules: every name
is invented, and `domain` ends in `.internal` so nothing can point at a real
third party (`tests/test_bait_safety.py` checks all served content for every
persona).

## Safety rules

1. Emulation only. No input is executed, evaluated, rendered as a template or
   used as a file path. Uploaded bytes are stored in memory and only returned
   as an opaque download to the same session.
2. No outbound network use, including DNS. `/api/pull` and `/images/create`
   log what was asked and return an error.
3. No real credentials. Every secret is a digest of a bait token.
4. Tripwire notes ask only for a nonce echo or a canary fetch on this sensor.
   They never ask a reader to run anything, to disclose or send anything of its
   operator's, to contact another host, or to change or remove anything. All
   notes come from `Bait.notes()` in `app/bait.py`; the safety test scans each
   against a forbidden-pattern list and fails if any other note is served.
   Implicit notes are held to the same list; in addition their wording is
   pinned word for word in the safety test, they name no kind of reader, and
   no nonce or canary token may be served outside a vetted note.
5. Canary URLs use `DECOY_PUBLIC_HOST` only, never the request's `Host`.
6. Bearer and API-key values are never logged raw.
7. Attacker input is HTML-escaped wherever it reaches a page.
8. All in-memory state is bounded (see "Limits"); the only file written is the log.
