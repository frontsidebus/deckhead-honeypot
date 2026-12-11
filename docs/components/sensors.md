# Sensors

## In plain language

A sensor is one small rented server on the public internet that pretends to
be a carelessly exposed company machine. It offers several fake services (a
web application, a remote login, an AI model API and others), records in
detail what every visitor does, and sends the records to storage in AWS
within about a minute.

A sensor is built to be lost. It holds no real data and no useful
credential, it cannot connect out to attack anyone else, nobody ever logs in
to it, and by default each one is destroyed and replaced by a fresh copy
every week. If one misbehaves, the fix is to replace it, not to repair it.

Why it exists: it is the only part of Deckhead that attackers touch.
Everything else exists to collect and read what sensors record.

What it costs: one small server per sensor, billed by the cloud provider
that hosts it. See [../providers/README.md](../providers/README.md).

## What is on a sensor

An Ubuntu 24.04 x86-64 host with about 2 GB of memory, running:

| Piece | Runs as | Role | Page |
|---|---|---|---|
| `decoy` container | uid 10001, Docker bridge | The custom honeypot: web, LLM API, MCP, Docker API and catch-all ports. Built on the sensor from the bundle. | [decoy.md](decoy.md) |
| `cowrie` container | uid 999, Docker bridge | SSH (22) and Telnet (23) honeypot. Emulated shell only. | [cowrie-suricata.md](cowrie-suricata.md) |
| `suricata` container | root at start, then uid 998, host network | Passive capture of all traffic: alerts, HTTP, DNS, TLS and SSH fingerprints, flows. | [cowrie-suricata.md](cowrie-suricata.md) |
| `vector` container | uid 871, host network | Ships the three logs to the S3 raw bucket. | [log-pipeline.md](log-pipeline.md) |
| `deckhead-signer.service` | uid 870 | Turns the sensor's certificate into one-hour AWS credentials for Vector, on `127.0.0.1:9911`. | [identity-and-tripwires.md](identity-and-tripwires.md) |
| `deckhead-nftables.service` | root | Loads the host firewall, `table inet deckhead`. | below |
| `deckhead-watchdog.timer` | root | Every five minutes: restarts unhealthy containers and a Vector that has stopped reading; removes old capture files. | below |
| `deckhead-fingerprint.timer` | root | Every five minutes: hashes what should not change on the sensor and reports it. | [identity-and-tripwires.md](identity-and-tripwires.md) |

Listening ports, all of which are honeypots:

| Port | Service |
|---|---|
| 22, 23 | cowrie: SSH, Telnet |
| 80, 443, 8080 | decoy: web |
| 11434, 8000 | decoy: LLM API (Ollama- and OpenAI-compatible) |
| 3000 | decoy: MCP server |
| 2375 | decoy: Docker API |
| 8787, 8888 | decoy: catch-all |

Nothing else listens publicly.

## How a sensor comes to exist

1. **Terraform** (`terraform/stacks/fleet`) reads the `sensors` map and, for
   each entry, issues a certificate (`sensor-identity`), renders the user
   data (`sensor-cloudinit`) and creates a firewall and an instance with the
   module for that provider (`sensor-digitalocean`, `sensor-linode` or
   `sensor-aws`).
2. **cloud-init** on the new instance writes `/etc/deckhead/sensor.env`, the
   certificate and key under `/etc/deckhead/pki/` and the script
   `/usr/local/sbin/deckhead-fetch`, then runs it. On AWS it runs
   `/usr/local/sbin/deckhead-aws-first-boot`, which does two EC2-specific
   things and then runs `deckhead-fetch`
   ([../providers/aws.md](../providers/aws.md), "First boot").
3. **`deckhead-fetch`** downloads the pinned `aws_signing_helper` and checks
   its sha256, uses the certificate to get temporary credentials, downloads
   `sensor/bundle-<sha256>.zip` from the artifacts bucket, checks its sha256
   and unpacks it to `/opt/deckhead`. Any mismatch stops the boot there:
   nothing from the bundle runs unverified.
4. **`sensor/bootstrap.sh`** points apt at HTTPS mirrors, installs Docker and
   unattended upgrades, renders configuration from `sensor.env`
   (`sensor/render.py`), creates the service users, locks the root account,
   masks the SSH service (or moves it, if admin SSH is configured), loads the
   firewall, starts the signer, makes the decoy's self-signed certificate,
   pulls the pinned images, builds the decoy image and runs
   `docker compose up -d`.

About five minutes after creation the sensor is answering and shipping.

## How it is locked down

Three layers, each of which holds by itself:

**The provider firewall** (a DigitalOcean firewall, a Linode Cloud Firewall
or an AWS security group, one per sensor, in place before the instance has an
address). Inbound: the eleven honeypot TCP ports and ICMP. Outbound: tcp/443,
DNS and NTP. Nothing else in either direction.

**The host firewall** (`sensor/nftables/deckhead.nft`). Default drop in and
out.

- Containers on the Docker bridge can answer connections and cannot start
  any: not to the internet, the metadata address, the host or each other.
- Outbound tcp/443 is allowed only for root (image pulls), `_apt`, the signer
  and Vector, matched by user id.
- Ports 22, 23, 25, 445, 465, 587 and 3389 are refused outbound for
  everyone, root included.
- The metadata address is reachable by root only.
- Drops are logged with the prefixes `deckhead container-out drop:` and
  `deckhead host-out drop:`.

**The containers** (`sensor/compose.yaml`). The attacker-facing ones run as
non-root users with a read-only root filesystem, all capabilities dropped,
`no-new-privileges`, and memory, CPU and process limits. No Docker socket is
mounted anywhere. Images are pinned by tag and digest.

On top of that: no administrative access by default, no cloud identity of
the sensor's own, and a role that can only add log objects
([identity-and-tripwires.md](identity-and-tripwires.md)).

## How it is replaced

A sensor is never changed in place. It is replaced when:

| Trigger | How often |
|---|---|
| The scheduled rebuild: `rebuild_every_days` (default 7) has passed and the fleet stack is applied. The weekly run of the deploy workflow does this. | weekly |
| Its user data changed. That is any change to the sensor bundle, to `sensor-cloudinit`, to the bucket names, or the renewal of its certificate. | on deploy |
| An operator replaces it by hand. | on demand |

The new instance is created first and the old one is destroyed at the end of
the same apply, so the sensor id keeps answering. The exception is a Linode
or AWS sensor with `reserved_ip = true`, which is unreachable for a few
minutes ([../providers/README.md](../providers/README.md)).

Nothing is lost in a rebuild except what Vector had not yet shipped, at most
its 60-second batch. A sensor without a reserved address comes back with a
new address.

## Inputs, outputs and interfaces

| Direction | What | Contract |
|---|---|---|
| In | `/etc/deckhead/sensor.env`, 13 keys | `ARCHITECTURE.md` section 7 |
| In | Certificate and key in `/etc/deckhead/pki/` | [identity-and-tripwires.md](identity-and-tripwires.md) |
| In | The sensor bundle, `sensor/bundle-<sha256>.zip` | `ARCHITECTURE.md` section 4 |
| Out | Gzipped log objects under `raw/<log_type>/<sensor_id>/date=YYYY-MM-DD/` | `ARCHITECTURE.md` sections 4 and 5 |
| Out | A fingerprint report at `raw/health/<sensor_id>/latest.json` | `sensor/README.md` |
| Terraform outputs of every sensor module | `sensor_id`, `ipv4_address`, `own_ipv4_address`, `size`, `size_for_new`, `replacement_order`, `resource_id`, `firewall_id`, `rebuild_token` | `ARCHITECTURE.md` section 7 |

## Configuration

| Setting | Where | Default |
|---|---|---|
| Which sensors exist, where, what size | `sensors` in the fleet stack / `DECKHEAD_SENSORS` | none |
| Rebuild schedule | `rebuild_every_days` | 7 |
| Admin SSH | `admin_cidrs`, `admin_ssh_public_keys`, `admin_ssh_port` | off |
| Decoy content skin | `persona` per sensor | `default` |

Full list: [../configuration.md](../configuration.md). There is nothing to
configure on a sensor itself.

## How it fails and how you notice

| Failure | How you notice | What to do |
|---|---|---|
| First boot stopped (a download failed, a checksum did not match, credentials were refused) | The sensor never appears in the console's fleet table; after some hours the `-silent` alarms may fire. `/var/log/cloud-init-output.log` on the host has the reason (on AWS: the instance's system log in the EC2 console). | Replace it. If it repeats, read the log through the provider's console. |
| One container unhealthy | The watchdog restarts it. One log type goes `stale` for that sensor in the console. | Usually nothing. If it persists, replace the sensor. |
| Cannot write to S3 (certificate expired, sensor id not in the role's trust, clock skew) | All log types go `stale` for that sensor. Vector buffers up to 512 MB per log type on disk and retries. | Apply the fleet stack (renews certificates). Check the sensor id is in the `sensors` map CI uses. |
| Something on the sensor changed that should not have | The console's "Sensor integrity and alarms" panel names the item. | Replace the sensor. |
| A rebuild failed half-way, leaving two instances | The daily `fleet-audit` run fails with `LEFTOVER`. | `scripts/tf.sh fleet apply` with the `-target` it prints. |
| The fleet was not applied for more than 30 days (certificates last 90 days and renew only in their last 30) | Certificates expire; every sensor stops shipping; `-silent` alarms. | Apply the fleet stack. Check that the scheduled workflow is still enabled. |

[../runbooks/operations.md](../runbooks/operations.md) has the procedures.
`sensor/README.md` has host-level troubleshooting for the rare case where
admin SSH is turned on.

## Code and tests

| What | Where |
|---|---|
| Host setup | `sensor/bootstrap.sh`, `sensor/render.py`, `sensor/compose.yaml`, `sensor/systemd/` |
| Host firewall | `sensor/nftables/deckhead.nft` |
| Watchdog, fingerprint | `sensor/watchdog.py`, `sensor/fingerprint.py` |
| User data | `terraform/modules/sensor-cloudinit/` |
| Provider modules | `terraform/modules/sensor-digitalocean/`, `sensor-linode/`, `sensor-aws/`, `sensor-aws-network/` |
| Host tests (offline) | `sensor/tests/` : `python3 -m pytest sensor/tests -q -p no:cacheprovider` |
| Infrastructure tests (mock providers) | `terraform/stacks/fleet/tests/` : `terraform -chdir=terraform/stacks/fleet init -backend=false && terraform -chdir=terraform/stacks/fleet test` |
| Log rotation end to end (needs Docker) | `make sensor-rotation` |
| Detailed host reference | [`sensor/README.md`](../../sensor/README.md) |

Note: `sensor/README.md` still describes sensors as running on "DigitalOcean
or Linode". It is part of the sensor bundle, so correcting that sentence
would replace every running sensor; it will be corrected the next time the
bundle changes for another reason. AWS is supported as described here.

For the same reason a comment in `sensor/nftables/deckhead.nft` is out of
date. It says the signing helper has no listener. The helper does listen, on
`127.0.0.1:9911`, and Suricata and Vector, which run on the host network,
can both reach it ([../security.md](../security.md), "Known limits"). The
rules in the file are as described on this page; only the comment is stale.
