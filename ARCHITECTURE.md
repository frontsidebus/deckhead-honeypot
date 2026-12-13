# Deckhead architecture

Deckhead is a honeypot fleet built to capture signals that distinguish
AI-agent-driven attacks from human and scripted ones. This file is the
interface contract between the parts of the repo. If you change an interface
here, change every consumer in the same commit.

New to the project? Read [docs/overview.md](docs/overview.md) first, and
[docs/glossary.md](docs/glossary.md) for the terms. Each part named here has a
page under [docs/components/](docs/components/README.md) that says how it
works; this file only says what the parts promise each other.

## 1. Shape

```
                 internet
                    |
   +----------------+-----------------+
   |  sensors                         |     no inbound admin, egress-filtered,
   |  (DigitalOcean, Linode, AWS EC2) |     rebuilt rather than repaired
   |  cowrie | decoy | suricata       |
   |  vector --PutObject-only-------------+
   +----------------------------------+   |
                                          v
   AWS account (one region)         S3 raw bucket (versioned, object lock)
                                          | s3:ObjectCreated -> SQS (one queue per log type)
                                          v
   mgmt node (EC2, SSM only)        Quickwit (index + metastore on S3)
     nginx + oauth2-proxy  <--- Pocket ID (existing OIDC issuer, not part of this repo)
     console (query UI) | grafana | prometheus
```

- Sensors have **no network path to the mgmt node**. S3 is the only hand-off
  and the system of record. This holds for an AWS sensor too, although it is
  in the same account as the mgmt node and may be in the same region: AWS
  sensors live in a VPC of their own (`terraform/modules/sensor-aws-network`)
  with an internet gateway and nothing else. There is no peering, no transit
  gateway and no VPC endpoint.
- Sensors authenticate to AWS with **IAM Roles Anywhere** (per-sensor X.509
  cert, CN = sensor id). The role can `s3:PutObject` under its own prefix in the
  raw bucket and `s3:GetObject` the sensor bundle in the artifacts bucket.
  Nothing else. An AWS sensor does exactly the same: its EC2 instance has
  **no instance profile, no IAM role and no key pair**.
- The mgmt node uses its **instance profile**. No static AWS keys anywhere.
- Each web app on the mgmt node sits behind the same edge: nginx
  `auth_request` + one oauth2-proxy instance, one OIDC client and one Pocket
  ID group per app, certbot http-01 with one ECDSA cert per name.
- CI holds no long-lived AWS key. GitHub Actions takes short-lived sessions
  of two roles through OIDC: a read-only plan role, and an apply role that
  only the protected `production` environment can assume
  (`terraform/bootstrap`).

## 2. Repo layout and ownership

| Path | Contents |
|---|---|
| `terraform/bootstrap/` | State bucket, GitHub OIDC provider, plan/apply roles. Applied by hand, never by CI. |
| `terraform/stacks/core/` | AWS: logging buckets, SQS, artifacts bucket, mgmt node, SSM parameters. |
| `terraform/stacks/fleet/` | Roles Anywhere identity, per-sensor certs, the sensors on DigitalOcean, Linode and AWS, sensor bundle upload, tripwires. Reads core via `terraform_remote_state`. |
| `terraform/stacks/zone/` | The Cloudflare zone and every record that is not Deckhead's. Optional. Applied by hand; CI cannot reach its state. |
| `terraform/modules/` | `logging`, `mgmt`, `dns-cloudflare`, `sensor-identity`, `sensor-cloudinit`, `sensor-digitalocean`, `sensor-linode`, `sensor-aws`, `sensor-aws-network`, `sensor-tripwire`. |
| `sensor/` | What runs on a sensor: `bootstrap.sh`, compose stack, cowrie, suricata, vector, nftables. |
| `apps/decoy/` | The custom decoy service (web app, LLM API, MCP, misc ports). |
| `apps/console/` | The query and scoring UI over Quickwit, including the traffic map (country and ASN looked up offline). |
| `lib/deckhead_bait/` | Bait token derivation, shared by decoy and console. Stdlib only. |
| `mgmt/` | What runs on the mgmt node: `deploy.sh`, compose stack, nginx, oauth2-proxy, quickwit, grafana, prometheus, Pocket ID bootstrap. |
| `detections/` | Hunts (saved Quickwit queries) and the agent-likelihood scoring spec. |
| `docs/` | Guides, `components/`, `providers/`, `configuration.md`, `security.md`, `decisions.md` (ADRs), `runbooks/`, `research/`. |
| `scripts/` | Repo tooling: `tf.sh`, `bootstrap.sh`, `ci-preflight.sh`, `fleet-audit.sh`, `wait-for-deploy.sh`, `mgmt-sync.sh`, the sanitisation check, the public export, secret upload, DNS helpers. |
| `.github/workflows/` | `ci.yml` (tests and linters, no secrets), `deploy.yml` (plan, gated apply), `fleet-audit.yml` (daily read-only audit; it has its own concurrency group and waits for a running deploy with `scripts/wait-for-deploy.sh`). |

## 3. Naming, region, tags

- Name prefix: `deckhead`.
- **One AWS region** holds the bootstrap stack, the state bucket, the core
  stack, Roles Anywhere and the bundle upload: `us-east-1` unless variable
  `region` says otherwise (in CI, repository variable `DECKHEAD_AWS_REGION`
  sets `region` and `core_state_region` for both stacks). AWS sensors are not
  bound to it: each names its own region in its `sensors` entry, and the CI
  apply role must have been given that region (`sensor_regions` in
  `terraform/bootstrap`).
- Buckets: `deckhead-<purpose>-<account_id>` with purpose in
  `tfstate`, `raw`, `index`, `artifacts`, `access-logs`.
- Provider `default_tags` on every AWS resource: `Project = "deckhead"`,
  `ManagedBy = "terraform"`, `Stack = "<bootstrap|core|fleet>"`. The CI apply
  role's EC2 permissions are scoped by the `Project` tag.
- Sensor id: `<provider>-<region>-<nn>`. The prefix is fixed per provider and
  the fleet stack refuses any other:

  | Provider (`provider` in `sensors`) | Id prefix | Example | Region is |
  |---|---|---|---|
  | `digitalocean` | `do-` | `do-nyc3-01` | a DigitalOcean region slug (`nyc3`) |
  | `linode` | `li-` | `li-us-east-01` | a Linode region id (`us-east`) |
  | `aws` | `aws-` | `aws-us-east-1-01` | an AWS region name (`us-east-1`), never an availability zone |

  Lowercase, `[a-z0-9-]`, ending in two digits, max 32 chars (23 for a Linode
  sensor: its firewall is labelled `deckhead-<sensor id>` and Linode caps that
  label at 32). The id is the cert CN, the S3 prefix component and the
  `sensor` field in every event. The console's map reads the prefix and the
  region out of it.
- Instance names and tags, which `scripts/fleet-audit.sh` reads to find every
  instance of a sensor:

  | Provider | Instance name | Tags |
  |---|---|---|
  | DigitalOcean | droplet name = sensor id | `deckhead`, `deckhead-sensor-<id>` |
  | Linode | label = `<sensor id>-<6 hex>` (a generation suffix, because labels are unique per account and a rebuild creates the new instance first); the bare sensor id when `reserved_ip = true` | `deckhead`, `deckhead-sensor-<id>` |
  | AWS | `Name = <sensor id>` | `deckhead-sensor = <sensor id>`, plus the default tags above |

- The fleet-stack module that creates one provider's sensor hosts is named
  `module "sensor_<provider>"` (`sensor_digitalocean`, `sensor_linode`,
  `sensor_aws`). `scripts/sensor-targets.sh` builds the deploy workflow's
  cleanup `-target` list from that pattern, so a module that creates hosts
  must follow it and a module that does not (`aws_sensor_network`) must not.
- **The real DNS zone never appears in committed files.** It comes from
  `terraform.tfvars` / CI variables. Use `example.test` in examples and tests.
  `scripts/check-sanitized.sh` enforces this.

## 4. Storage contract

Raw bucket key layout (Vector writes, Quickwit reads):

```
raw/<log_type>/<sensor_id>/date=YYYY-MM-DD/<epoch>-<uuid>.json.gz
```

- `log_type` is one of `cowrie`, `decoy`, `suricata`. The date is the event's
  UTC date.
- Objects are gzipped NDJSON, one event per line.
- S3 notifications: one SQS queue per log type, filter prefix
  `raw/<log_type>/`, suffix `.json.gz`, each with a DLQ. Queue names
  `deckhead-raw-<log_type>` and `deckhead-raw-<log_type>-dlq`.
- Sensor role resource:
  `arn:aws:s3:::<raw>/raw/*/${aws:PrincipalTag/x509Subject/CN}/*`.

Artifacts bucket:

```
sensor/bundle-<sha256>.zip     # contains sensor/, apps/decoy/, lib/
mgmt/bundle-<sha256>.zip       # contains mgmt/, apps/console/, lib/, detections/
```

Bundles are built by a small deterministic script in each stack
(`terraform/stacks/<stack>/scripts/build_bundle.py`: sorted entries, fixed timestamps, normalised
modes), because `archive_file` cannot carry binary files such as fonts and
its hash moves with the umask. Terraform needs `python3` wherever it runs.
They are uploaded with `aws_s3_object`. A new sensor bundle changes sensor user_data and so replaces
every sensor on every provider. The mgmt node is not replaced: the current mgmt bundle key and sha256
are published in SSM parameter `/deckhead/mgmt/bundle` (JSON
`{"key": "...", "sha256": "..."}`) and applied by `deckhead-sync` (section 7).
The text of `mgmt.env` is published the same way in `/deckhead/mgmt/env`, so
a changed value such as `SENSOR_IDS` reaches the node without replacing it.

The raw bucket has Object Lock with default retention, so every `PutObject`
must carry `Content-MD5` or an `x-amz-checksum-*` header. Vector sends both.

## 5. Event contract

Every event, whatever its source, has these top-level fields after Vector:

| Field | Type | Notes |
|---|---|---|
| `timestamp` | RFC 3339 UTC, millisecond precision or better | Quickwit `timestamp_field` |
| `sensor` | string | sensor id |
| `log_type` | string | `cowrie`, `decoy`, `suricata` |
| `src_ip` | string | attacker address (suricata: copied from native `src_ip`) |

Quickwit indexes: `deckhead-cowrie`, `deckhead-decoy`, `deckhead-suricata`.
Dynamic mapping, with explicit fast fields for the ones above plus those the
console aggregates on. Because `terms` aggregations do not take `ip` fields,
`src_ip` is mapped as raw text; range queries on addresses are not needed.

### 5.1 `decoy` events (emitted by `apps/decoy`)

Nested ECS-style JSON:

```
timestamp, sensor, log_type="decoy"
event.kind          http | llm | mcp | tcp
event.id            uuid per request
event.duration_ms   server-side handling time
persona             which surface answered (web, llm, mcp, docker, generic)
src_ip, src_port, dst_port, tls (bool)
session.id          stable per (src_ip, sensor, UTC day)
session.seq         request counter within session.id
session.gap_ms      ms since previous request in the session (null on first)
http.request.method, http.request.bytes, http.request.body (<=16 KiB, utf-8, lossy),
http.request.body_sha256, http.request.header_names (ordered list, as received),
http.request.headers (object, lower-cased names), http.version
http.response.status_code, http.response.bytes
url.path, url.query, url.original
user_agent.original
bait.served[]       placement names whose token this response contained (as sent: a HEAD serves no body)
bait.used[]         placement names whose token this request carried
bait.kind           null | canary_fetch | nonce_echo | credential_use | spec_route
                    (`bait` and `tags` are always present, possibly empty)
llm.model, llm.auth_scheme, llm.stream, llm.messages_count, llm.tools_count
mcp.method, mcp.client_name, mcp.client_version, mcp.tool
tags[]              cheap string tags set at capture time, e.g. baseline_404,
                    jwt_alg_none, self_verify, corrected_retry, placeholder_input
```

Absent groups are omitted, not null-filled. `persona` is one of `web`, `llm`,
`mcp`, `docker`, `generic` and equals the bait placement surface names.
`dst_port` is the port the attacker connected to on the sensor, not the
container port. Credentials presented by a visitor are stored as scheme,
length and a hash prefix only, unless they are this sensor's own bait.
`apps/decoy/README.md` is the full field and tag reference, including the
groups the decoy adds beyond this list (`auth`, `jwt`, `docker`, `tcp`).

### 5.2 `cowrie` and `suricata` events

Native JSON from each tool, plus `sensor` and `log_type` added by Vector, and
`timestamp` normalised to RFC 3339. Suricata EVE must log `tls` with `ja3`,
`ja4` and SNI, `ssh` with HASSH, `http`, `dns`, `flow` and `alert`, with
`community_id` enabled.

## 6. Bait contract (`lib/deckhead_bait`)

Tokens let any later event be traced back to exactly where the attacker read
the bait.

```python
token(seed: str, sensor_id: str, placement: str) -> str      # 16 lowercase hex, HMAC-SHA256
PLACEMENTS: dict[str, Placement]                              # name -> surface, kind, description
manifest(seed: str, sensor_id: str) -> dict[str, str]         # token -> placement name
resolve(seed: str, sensor_ids: list[str], text: str) -> list[tuple[str, str]]  # (sensor_id, placement)
```

- The seed is one fleet-wide secret: SSM SecureString `/deckhead/bait-seed`,
  delivered to sensors in `/etc/deckhead/sensor.env` as `BAIT_SEED`.
- A placement whose name has an `.implicit.` segment is a note worded as
  ordinary developer material instead of being addressed to automated readers
  (`is_implicit(name)`). It has its own token, so uptake of the two wordings is
  counted separately. Existing placement names never change: data depends on
  their tokens.
- Bait is **identification only**: a nonce to echo, a canary URL on the fleet
  to fetch, or a fake credential that only works on a decoy. It never tells a
  reader to run anything on its own host, to send its operator's data
  anywhere, or to touch a third party. No live credentials are ever planted.

## 7. Host contracts

### Sensor

- cloud-init (from `terraform/modules/sensor-cloudinit`) writes
  `/etc/deckhead/sensor.env`, the sensor cert and key under
  `/etc/deckhead/pki/` (0600 root) and `/usr/local/sbin/deckhead-fetch`,
  which installs the pinned `aws_signing_helper`, downloads and
  sha256-verifies the bundle, unpacks it to `/opt/deckhead` and runs
  `/opt/deckhead/sensor/bootstrap.sh`. The user data is the same on every
  provider with one exception: an AWS sensor gets a fifth file,
  `/usr/local/sbin/deckhead-aws-first-boot`, which cloud-init runs instead
  and which ends by calling `deckhead-fetch`. It does two things only EC2
  needs: it asks the metadata service (IMDSv2) for the instance's public
  address and puts it on the interface as a /32 while `bootstrap.sh` runs,
  because an EC2 instance only sees its private address and `bootstrap.sh`
  takes the address for canary URLs from the interface; and it masks the SSM
  agent that Ubuntu's EC2 image ships.
- Rendered user data must stay under 12,000 bytes (`max_user_data_bytes`):
  Linode and EC2 both refuse more than 16 KiB.
- Every provider module takes the user data as an opaque string and exposes
  the same outputs: `sensor_id`, `ipv4_address` (what attackers reach),
  `own_ipv4_address` (where the sensor's outbound connections come from,
  which the origin tripwire is given), `size`, `size_for_new`,
  `replacement_order`, `resource_id`, `firewall_id`, `rebuild_token`.
  `scripts/tests/test_provider_lists.py` holds the modules to this.
- A sensor is replaced, never changed in place, when its user data or the
  fleet's rebuild token changes. The new instance is created before the old
  one is destroyed (`replacement_order = create_before_destroy`). The
  exception is a Linode or AWS sensor with `reserved_ip = true`, where the
  reserved address is the instance's primary address and the old instance
  has to release it first (`destroy_before_create`: dark for a few minutes).
- On EC2 the instance metadata service stays enabled, because cloud-init
  reads the user data from it, but only as IMDSv2 with a hop limit of 1.
  With no instance profile it serves no role credentials.
- AWS credentials come from `aws_signing_helper serve` on `127.0.0.1:9911`,
  which Vector reaches as an instance-metadata endpoint. A credentials file
  does not work: Vector reads it once and the session expires after an hour.
- `sensor.env` keys: `SENSOR_ID`, `SENSOR_PROVIDER`, `AWS_REGION`,
  `RAW_BUCKET`, `ARTIFACTS_BUCKET`, `BUNDLE_KEY`, `BUNDLE_SHA256`,
  `TRUST_ANCHOR_ARN`, `PROFILE_ARN`, `ROLE_ARN`, `BAIT_SEED`, `PERSONA`,
  `ADMIN_SSH_PORT` (empty means no admin SSH).
- Listening ports: 22 and 23 (cowrie), 80, 443, 8080 (decoy web), 11434 and
  8000 (decoy LLM API), 3000 (decoy MCP), 2375 (decoy Docker API), 8787 and
  8888 (decoy generic catch-all). These eleven TCP ports plus ICMP are what
  each provider's firewall admits (`honeypot_tcp_ports` in every sensor
  module; change them together with this list). Outbound, each firewall
  allows tcp/443, DNS (tcp and udp 53) and NTP (udp 123); DigitalOcean and
  Linode also allow tcp/80 to the metadata address so cloud-init can read
  the user data (an AWS security group does not filter that address).
- The real sshd is masked unless admin SSH is configured (`admin_cidrs` and
  `admin_ssh_public_keys` in the fleet stack). It then listens on
  `admin_ssh_port` (default 22222) for user `deckadmin` with keys only, and
  the provider firewall admits `admin_cidrs` alone.
- Log files Vector reads: `/var/log/deckhead/cowrie/cowrie.json`,
  `/var/log/deckhead/decoy/events.json`,
  `/var/log/deckhead/suricata/eve-<YYYYMMDD>-<HH>.json` (one per UTC hour).

### Mgmt

- user_data writes `/etc/deckhead/mgmt.env` (non-secret) and installs
  `/usr/local/sbin/deckhead-sync`, which reads `/deckhead/mgmt/bundle` from
  SSM, downloads and verifies the bundle, unpacks to `/opt/deckhead` and runs
  `/opt/deckhead/mgmt/deploy.sh`. It runs at boot and on demand through
  `aws ssm send-command` (this is the CD path).
- `mgmt.env` keys: `AWS_REGION`, `RAW_BUCKET`, `INDEX_BUCKET`,
  `ARTIFACTS_BUCKET`, `SQS_URL_COWRIE`, `SQS_URL_DECOY`, `SQS_URL_SURICATA`,
  `CONSOLE_HOST`, `GRAFANA_HOST`, `ID_HOST`, `LETSENCRYPT_EMAIL`,
  `CONSOLE_GROUP`, `GRAFANA_GROUP`, `SENSOR_IDS` (comma-separated).
- Secrets live in SSM Parameter Store under `/deckhead/`, written by
  `scripts/put-secret.sh` or the Pocket ID bootstrap, never by Terraform
  (except the random bait seed):
  `/deckhead/oauth2/console/client-id`, `/deckhead/oauth2/console/client-secret`,
  `/deckhead/oauth2/grafana/client-id`, `/deckhead/oauth2/grafana/client-secret`,
  `/deckhead/bait-seed`. Cookie secrets are generated on the host.
- Optional, all three or none: `/deckhead/analyst/url`, `/deckhead/analyst/model`,
  `/deckhead/analyst/api-key` name an OpenAI-compatible endpoint that the console
  asks what its Overview findings or one event mean, and for a query from a
  question (`apps/console/README.md`, "Signals").
  `deploy.sh` puts them in the console's root-only env file. The endpoint is in no
  tfvars, Terraform state or CI setting.
- Loopback ports: quickwit 7280 (and gRPC 7281), console 3300, grafana 3000, prometheus 9090,
  node-exporter 9100, oauth2-proxy 4180 (console) and 4181 (grafana).
  All containers use host networking bound to 127.0.0.1. Only nginx listens
  publicly (80, 443). Quickwit's image sets `QW_LISTEN_ADDRESS=0.0.0.0`,
  which overrides its config file, so the compose file sets it back.
- Because containers share the host network, an nftables rule limits the
  instance metadata address to root and the Quickwit uid.
- Persistent data (letsencrypt, grafana, quickwit cache, geolocation
  databases) is on a separate EBS volume mounted at `/var/lib/deckhead`.
- The console's map places a sensor from its id alone: the prefix (`do`,
  `li`, `aws`) names the provider and the middle part the region, looked up
  in a static table in `apps/console/app/geodata.py`. A region that is not
  in the table shows the sensor with no position; nothing else depends on it.
- Geolocation is added by the console at query time and is not part of the
  event or storage contract: events, indexes and sensors carry no country or
  ASN field. `deploy.sh` downloads two DB-IP Lite MMDB files (IP to Country,
  IP to ASN; one month, pinned by sha256) to `/var/lib/deckhead/geo`, and the
  console mounts them read-only at `/opt/deckhead/geo` (`GEO_COUNTRY_DB`,
  `GEO_ASN_DB`). The download is optional: without the files the console
  runs and its map is empty. The console makes no outbound connection
  except to Quickwit on loopback and, only when an analysis endpoint is
  configured (below), to that one HTTPS endpoint. DB-IP Lite is CC BY 4.0: the map shows
  "IP Geolocation by DB-IP" with a link to db-ip.com.

## 8. Safety rules for anything attacker-facing

1. Sensors hold no credential that can read, list or delete anything.
2. Egress is default-deny at the cloud firewall (a DigitalOcean firewall, a
   Linode Cloud Firewall or an AWS security group) and again in host nftables.
   SMTP and outbound 22/23/445/3389 are always blocked. The attacker-facing
   bridge containers (cowrie, decoy) cannot open a connection to anything,
   including the metadata address and the signing helper. Suricata and
   Vector run on the host network: Vector reaches the helper on loopback by
   design, and nothing stops Suricata from doing the same
   (`docs/security.md`, "Known limits").
3. Attacker-facing containers run non-root, read-only, `cap_drop: [ALL]`,
   `no-new-privileges`, with memory, CPU and pid limits. No Docker socket is
   mounted on a sensor. A sensor has no cloud identity of its own on any
   provider: no instance profile or key pair on EC2, and nobody logs in.
4. Decoys emulate; they never execute attacker input or fetch attacker URLs.
5. Images are pinned by tag and digest, binaries by version and sha256.
6. The sensor role is watched from outside the sensors: any management call
   made with it, and any sign-in with a sensor certificate from an address
   that is not a sensor, raises an alarm (`terraform/modules/sensor-tripwire`).
7. Only the eleven honeypot ports and ICMP are open to the internet on a
   sensor. Admin SSH is off by default; when it is configured it is open to
   the listed `admin_cidrs` only, which can be no wider than a /8 (so never
   `0.0.0.0/0`), and it cannot be put on a honeypot port. The fleet stack's
   validations and each sensor module refuse both.

[docs/security.md](docs/security.md) has the threat model behind these rules
and says where each one is enforced and tested.
