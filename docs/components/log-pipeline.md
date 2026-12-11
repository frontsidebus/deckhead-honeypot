# Log pipeline

## In plain language

The log pipeline is the conveyor belt that carries what sensors record to
the place where analysts can search it. It has four stations:

1. On each sensor, a shipping program (**Vector**) reads the three log files
   and uploads them in small compressed batches, about once a minute.
2. The batches land in a storage area in AWS (the **raw bucket** in S3). This
   is the permanent record. Sensors can add to it but cannot read, change or
   delete anything in it, and for the first 30 days nothing in it can be
   deleted by anyone without a special override that no part of Deckhead has.
3. Each arrival puts a note on a waiting list (an **SQS queue**).
4. The search engine on the management node (**Quickwit**) works through the
   waiting list, reads each new batch and adds it to a searchable index.

An event is normally searchable a minute or two after it happened.

Why it is built this way: the sensors are the part attackers control. A
one-way hand-off through storage means there is never a network connection
between a sensor and the system analysts use, and that an attacker who takes
over a sensor cannot destroy or alter the evidence already collected. It also
means nothing is lost if the management node is down: batches wait in
storage and are indexed when it comes back.

What it costs: storage for the logs (by default kept for one year, moved to
cheaper storage after 30 days), a small amount for the queues, and the index.
Volume depends entirely on how much traffic the sensors attract. Two alarms
watch for runaway volume. **These are AWS charges that scale with use; check
current S3 pricing and watch the bill in the first weeks.**

Decisions for a manager: how long to keep raw logs (`raw_retention_days`,
default 365) and for how long they are undeletable (`raw_lock_days`, default
30). Logs contain source IP addresses and attacker input, so your data
retention policy applies.

## The path of one event

```
sensor                                   AWS                              mgmt node
------                                   ---                              ---------
cowrie.json   \
events.json    > vector --PutObject--> S3 raw bucket --notification--> SQS queue --> Quickwit
eve-*.json    /   (gzip NDJSON,        raw/<type>/<sensor>/date=.../      (per log type,  (index in the
                   60 s batches)       Object Lock, versioned              with a DLQ)     S3 index bucket)
```

### 1. Vector, on the sensor

`sensor/vector/vector.yaml`. Image `timberio/vector`, pinned by tag and
digest, running as uid 871 on the host network.

- **Reads** `/var/log/deckhead/cowrie/cowrie.json`,
  `/var/log/deckhead/decoy/events.json` and
  `/var/log/deckhead/suricata/eve-<YYYYMMDD>-<HH>.json`, read-only. It
  identifies a file by a checksum of its first line, which is what makes
  rotation safe.
- **Normalises** every event to carry `timestamp` (RFC 3339 UTC), `sensor`,
  `log_type` and `src_ip`. The configuration file includes its own unit
  tests for this.
- **Writes** gzipped NDJSON (one JSON event per line) to
  `raw/<log_type>/<sensor_id>/date=YYYY-MM-DD/<epoch>-<uuid>.json.gz`. A
  batch closes after 60 seconds.
- **Buffers** up to 512 MB per log type on disk when S3 cannot be reached,
  and retries. The buffer and the read positions survive a restart.
- **Credentials** come from the signer on `127.0.0.1:9911`
  ([identity-and-tripwires.md](identity-and-tripwires.md)). They last an
  hour and allow `PutObject` under this sensor's own prefix only.
- Every upload carries a checksum header, which Object Lock requires.

### 2. The raw bucket

`terraform/modules/logging/buckets.tf`. Named `deckhead-raw-<account id>`.

| Property | Value |
|---|---|
| Versioning | on |
| Object Lock | GOVERNANCE mode, default retention `raw_lock_days` (30). It can never be turned off for this bucket. |
| Lifecycle | to STANDARD_IA storage at 30 days; expired at `raw_retention_days` (365) |
| Encryption | SSE-S3. Not a customer KMS key, because every writer would then need a KMS permission and the writers are the sensors. |
| Access | Public access blocked; TLS required; server access logging to `deckhead-access-logs-<account id>` |
| Who can write | Each sensor, under `raw/*/<its own id>/` only |
| Who can read | The management node's instance role. Neither CI role can read objects. |

Three other buckets belong to the same module: `deckhead-index-<account id>`
(Quickwit's index and metastore; disposable, it can be rebuilt from raw),
`deckhead-artifacts-<account id>` (the sensor and mgmt bundles) and
`deckhead-access-logs-<account id>` (90-day expiry).

### 3. The queues

`terraform/modules/logging/queues.tf`. One queue per log type:
`deckhead-raw-cowrie`, `deckhead-raw-decoy`, `deckhead-raw-suricata`, each
with a dead-letter queue (`-dlq`).

- An S3 notification on `s3:ObjectCreated:*` with prefix `raw/<log_type>/`
  and suffix `.json.gz` feeds each queue.
- Only the raw bucket may send to a queue.
- A notification that fails 5 times moves to the dead-letter queue, where it
  is kept for 14 days.
- Encrypted at rest (SQS-managed).

### 4. Quickwit, on the management node

`mgmt/quickwit/`. One node, listening on `127.0.0.1:7280` only.

- Three indexes: `deckhead-cowrie`, `deckhead-decoy`, `deckhead-suricata`
  (`mgmt/quickwit/indexes/*.yaml`). Mapping is dynamic, with explicit fast
  fields for the common fields and for those the console aggregates on.
  `src_ip` is mapped as raw text, because Quickwit's terms aggregation does
  not take IP-typed fields.
- Each index has an SQS file source (`mgmt/quickwit/sources/sqs-*.yaml.tmpl`)
  that reads the queue, fetches the named object from the raw bucket and
  indexes it.
- The index and metastore are in the S3 index bucket; the node keeps a cache
  on its data volume.
- Indexed events are searchable for `RETENTION_DAYS` (180). The raw objects
  outlive the index.
- `mgmt/quickwit/apply.sh` creates missing indexes and sources at each
  deploy and updates an index whose configuration changed. It never deletes
  an index or a source, and never updates an existing source by itself.

Quickwit has no authentication of its own. It is safe because it listens on
loopback only and its one client is the console
([console.md](console.md)).

## Inputs, outputs and interfaces

| Interface | Contract |
|---|---|
| Object key layout | `ARCHITECTURE.md` section 4 |
| Common event fields | `ARCHITECTURE.md` section 5 |
| Decoy event fields | `ARCHITECTURE.md` section 5.1, `apps/decoy/README.md` |
| Fields the console depends on being "fast" | `apps/console/README.md`, "Quickwit mappings the console depends on" |
| Queue names and URLs | core stack outputs `queue_urls`, `queue_arns`, `dlq_urls`; on the node `SQS_URL_*` in `mgmt.env` |

One more thing travels the same road: each sensor's fingerprint report, at
`raw/health/<sensor_id>/latest.json`. It does not match the notification
filter, so it is not indexed; the management node reads it directly.

## Configuration

| Setting | Where | Default |
|---|---|---|
| `raw_lock_days` | core stack | 30 |
| `raw_retention_days` | core stack | 365 |
| `raw_size_alarm_gb` | core stack | 50 |
| `silence_alarm_hours` | core stack | cowrie 3, decoy 12, suricata 3 |
| `alarm_email` | core stack / secret `DECKHEAD_ALARM_EMAIL` | none |
| Index retention `RETENTION_DAYS` | `mgmt.env` (see the note in [../configuration.md](../configuration.md#settings-on-the-hosts)) | 180 |

## How it fails and how you notice

Alarms go to the SNS topic `deckhead-alerts` (email, if `alarm_email` is
set) and their state is shown in the console's Overview.

| Failure | Alarm or sign | What to do |
|---|---|---|
| No object of a log type from any sensor for hours | `deckhead-raw-<type>-silent` | Sensors are down, or cannot sign in (expired certificates, fleet not applied). [sensors.md](sensors.md). Expected between the first core apply and the first sensor. |
| Quickwit is not consuming | `deckhead-raw-<type>-queue-age` (oldest message older than an hour) | Is the management node up? `make mgmt-sync` and read the output. |
| Objects cannot be indexed | `deckhead-raw-<type>-dlq-depth` (anything in a dead-letter queue) | Read the Quickwit log on the node for the object key and the reason. |
| Something is flooding the bucket | `deckhead-raw-bucket-size` (above `raw_size_alarm_gb`) | Find the sensor and log type by prefix size. Consider removing that sensor. |
| An event no longer fits the index mapping | Prometheus alert `RejectedDocuments` on the node (Grafana, Alerting) | Fix the emitter or the mapping in `mgmt/quickwit/indexes/`. |
| One index stops receiving while others continue | Prometheus alert `NoIngest`; the console's fleet table shows `stale` | Check that log type's dead-letter queue, then the Quickwit log. |
| One sensor stops shipping | Console fleet table: `stale` or `no_data` for that sensor | Replace the sensor. |

Nothing in the pipeline deletes on failure. A batch that could not be
indexed is still in the raw bucket and can be indexed again. If the index
were lost entirely it can be rebuilt from the raw bucket, for as long as the
raw objects are retained.

## Code and tests

| What | Where |
|---|---|
| Shipping | `sensor/vector/vector.yaml` (includes its own unit tests) |
| Buckets, queues, alarms | `terraform/modules/logging/` |
| Index and source definitions | `mgmt/quickwit/` |
| Tests | `sensor/tests/test_vector.py`; `terraform/modules/logging/tests/security.tftest.hcl`; `mgmt/tests/` |
| Index definitions against a real Quickwit (needs Docker) | `make quickwit-validate` |
| Rotation end to end (needs Docker) | `make sensor-rotation` |
