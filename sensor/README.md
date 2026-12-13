# Sensor

What runs on a Deckhead sensor: an Ubuntu 24.04 host on DigitalOcean or Linode
that exposes honeypots, records what reaches them, and writes the records to
S3. It holds nothing worth stealing and is replaced, not repaired.

Read `ARCHITECTURE.md` sections 5 to 8 first. This directory implements them.

## What is on the host

| Piece | Runs as | Role |
|---|---|---|
| `cowrie` container | uid 999, bridge | SSH (22) and Telnet (23) honeypot. Emulated shell only. |
| `decoy` container | uid 10001, bridge | `apps/decoy`: web, LLM API, MCP, Docker API and catch-all ports. Built on the host from the bundle. |
| `suricata` container | root at start, then uid 998, host network | Passive capture: EVE JSON with alerts, HTTP, DNS, TLS (JA3, JA4, SNI), SSH (HASSH), flows, community id. |
| `vector` container | uid 871, host network | Tails the three logs, normalises `timestamp`, `sensor`, `log_type`, `src_ip`, writes gzipped NDJSON to the raw bucket. |
| `deckhead-signer.service` | uid 870 | `aws_signing_helper serve` on `127.0.0.1:9911`. Turns the sensor certificate into one-hour credentials for Vector. |
| `deckhead-nftables.service` | root | Loads `table inet deckhead`. |
| `deckhead-watchdog.timer` | root | Every five minutes: restarts unhealthy containers and a Vector that has stopped reading, removes old EVE files. |
| `deckhead-fingerprint.timer` | root | Every five minutes: hashes what should not change on the sensor and reports it to the raw bucket. |

## Layout

| Repo path | On the sensor | Notes |
|---|---|---|
| `sensor/bootstrap.sh` | `/opt/deckhead/sensor/bootstrap.sh` | Entry point. Run by cloud-init as `bash bootstrap.sh`. |
| `sensor/render.py` | same, under `/opt/deckhead` | Renders everything below `/etc/deckhead` from `sensor.env`. |
| `sensor/compose.yaml` | same | Project `deckhead`, env file `/etc/deckhead/compose.env`. |
| `sensor/cowrie/cowrie.cfg` | `/etc/deckhead/cowrie/cowrie.cfg` | Overlay on the image's defaults. |
| `sensor/cowrie/userdb.txt.tmpl` | `/etc/deckhead/cowrie/userdb.txt` | Honey credential filled in. |
| `sensor/cowrie/honeyfs/**.tmpl` | `/etc/deckhead/cowrie-honeyfs/**`, then inside `/etc/deckhead/cowrie/fs.pickle` | Banner, MOTD and notes carrying the nonces. |
| `sensor/cowrie/build_fs.py` | run inside the cowrie image | Adds the rendered files to Cowrie's filesystem pickle. |
| `sensor/suricata/deckhead.yaml` | `/etc/deckhead/suricata/deckhead.yaml` | Loaded with `--include`. `suricata.yaml` beside it is copied out of the pinned image. |
| `sensor/suricata/rules/` | `/etc/deckhead/suricata/rules/` | `deckhead.rules` (ours, SIDs 9900000+) and `threatdefence/` (vendored, MIT, see its `NOTICE`). |
| `sensor/vector/vector.yaml` | mounted from `/opt/deckhead` | Includes its own unit tests. |
| `sensor/nftables/deckhead.nft` | `/etc/deckhead/deckhead.nft` | Plus rendered `/etc/deckhead/deckhead-local.nft` (admin port, if any). |
| `sensor/systemd/*` | `/etc/systemd/system/` | Signer, firewall and watchdog units. |
| `sensor/watchdog.py` | same, under `/opt/deckhead` | Run by `deckhead-watchdog.timer`. |
| `sensor/fingerprint.py` | same, under `/opt/deckhead` | Run by `deckhead-fingerprint.timer`. |
| (cloud-init) | `/etc/deckhead/sensor.env`, `/etc/deckhead/pki/sensor.{crt,key}`, `/usr/local/bin/aws_signing_helper` | Written by `terraform/modules/sensor-cloudinit`. |
| (rendered) | `/etc/deckhead/{compose,decoy,signer}.env`, `/etc/deckhead/tls/{cert,key}.pem` | `decoy.env` holds the bait seed and is root-only. |
| (runtime) | `/var/log/deckhead/{cowrie,decoy,suricata}`, `/var/lib/deckhead/{cowrie,vector}` | Logs Vector reads; Cowrie state; Vector checkpoints and disk buffers. |

## Ports

| Host port | Container | Surface |
|---|---|---|
| 22, 23 | cowrie 2222, 2223 | SSH, Telnet |
| 80, 443, 8080 | decoy 8080, 8443, 8081 | web |
| 11434, 8000 | decoy, same | LLM API |
| 3000 | decoy, same | MCP |
| 2375 | decoy, same | Docker API |
| 8787, 8888 | decoy, same | catch-all |

Nothing else listens publicly. The real sshd is masked unless `ADMIN_SSH_PORT`
is set, in which case it listens there with keys only for user `deckadmin`,
and the cloud firewall admits `admin_cidrs` only.

## Deploy

Sensors are created by `terraform/stacks/fleet`. First boot does this:

1. cloud-init writes `sensor.env` and the certificate, downloads
   `aws_signing_helper` and checks its sha256, gets temporary credentials,
   downloads `sensor/bundle-<sha256>.zip`, checks its sha256, unpacks it to
   `/opt/deckhead`. Any mismatch stops the boot there.
2. `bootstrap.sh` points apt at HTTPS mirrors, installs Docker and
   unattended-upgrades, renders configuration, creates the service users,
   masks or moves sshd, loads the firewall, starts the signer, makes the
   decoy's self-signed certificate, pulls the pinned images, builds the decoy
   image and runs `docker compose up -d`.

To change anything, change the repo and apply the fleet stack: a new bundle
changes user data and replaces the sensors.

## Verify

On a sensor with admin SSH enabled (or from the provider console before
`bootstrap.sh` locks root):

```
cloud-init status --long
docker compose -p deckhead ps                       # four services, healthy
systemctl status deckhead-signer deckhead-nftables
nft list table inet deckhead                        # counters on the drop chains
tail -n1 /var/log/deckhead/{cowrie/cowrie.json,decoy/events.json} /var/log/deckhead/suricata/eve-*.json
journalctl -u deckhead-watchdog --since -1h        # silent unless it restarted or removed something
docker logs deckhead-vector-1 --since 10m           # no S3 errors
```

From the management side, objects appear under
`raw/<log_type>/<sensor_id>/date=YYYY-MM-DD/` within about a minute of the
first event.

Off a sensor:

```
python3 -m pytest sensor/tests -q -p no:cacheprovider
python3 tests/e2e/suricata_rotation.py              # real suricata and vector across log rotations; needs docker
DECOY_ENV_FILE=/dev/null SENSOR_ID=do-nyc3-01 AWS_REGION=us-east-1 RAW_BUCKET=b \
  SURICATA_IFACE=eth0 SURICATA_HOME_NET='[192.0.2.1]' \
  docker compose -f sensor/compose.yaml config -q
docker run --rm -e VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true \
  -e SENSOR_ID=do-nyc3-01 -e RAW_BUCKET=b -e AWS_REGION=us-east-1 \
  -v "$PWD/sensor/vector/vector.yaml:/etc/vector/vector.yaml:ro" \
  <vector image from compose.yaml> test /etc/vector/vector.yaml
bash sensor/bootstrap.sh --destdir /tmp/x   # needs /tmp/x/etc/deckhead/sensor.env and DECKHEAD_IFACE, DECKHEAD_PUBLIC_IP
```

## Logs, rotation and the watchdog

Nothing truncates a log that Vector is reading, and nothing on the host
rotates one.

| Log | Rotated by | Removed by |
|---|---|---|
| `suricata/eve-<YYYYMMDD>-<HH>.json` | Suricata: a new file every UTC hour | the watchdog: after two days, or oldest first above 8 GiB |
| `cowrie/cowrie.json` | Cowrie: renamed to `cowrie.json.<date>` at midnight | systemd-tmpfiles after three days |
| `decoy/events.json` | the decoy: renamed at 64 MiB, three backups | the decoy |

Vector identifies a file by the checksum of its first line. Do not use
`device_and_inode`, and do not put `logrotate` with `copytruncate` on any of
these: Vector then keeps its old offset in the emptied file and ships nothing
until the file has grown past it. That stopped Suricata data on every sensor
at the second midnight after creation.

`deckhead-watchdog.timer` runs `watchdog.py` every five minutes. It restarts
a container Docker reports unhealthy (Suricata is unhealthy when no EVE file
was written to for 30 minutes) and restarts Vector when a log has data that
Vector has not read 15 minutes later. If the raw bucket is unreachable for
long enough to fill a 512 MB disk buffer, that second rule restarts Vector
every 15 minutes until it is reachable again; the buffer and the read
positions are on disk and survive it.

## The fingerprint report

Nobody logs in to a sensor, so the sensor says what it looks like.
`deckhead-fingerprint.timer` runs `fingerprint.py` every five minutes. It
hashes the things that should not change between one rebuild and the next:

| Item | What is hashed |
|---|---|
| `firewall` | `nft list table inet deckhead`, without packet counters |
| `images` | the image id of every running container of the stack |
| `bundle` | every file under `/opt/deckhead` |
| `config` | every file under `/etc/deckhead` |
| `units` | every file and link under `/etc/systemd/system` |
| `accounts` | `/etc/passwd` and `/etc/group` |
| `access` | `authorized_keys` files, sshd and sudoers configuration, crontabs |

It also reports the TCP ports the host listens on, whether an SSH server is
running, the kernel release and the boot time. The first report after a
build is saved as the baseline (`/var/lib/deckhead/fingerprint/`); each later
report names the items that differ from it. Rebuilding the sensor starts a new
baseline.

The report is a few hundred bytes of JSON, hashes only, written to
`raw/health/<sensor id>/latest.json` in the raw bucket with the sensor's own
credentials. The mgmt node reads it and the console's Overview shows it under
"Sensor integrity and alarms".

Know what it is worth. It catches drift, a careless change, and anything done
by something that is not root. Root on the sensor can make it say anything.
The credential tripwires and the scheduled rebuild do not depend on the
sensor's word; this does.

## Troubleshoot

| Symptom | Look at |
|---|---|
| Sensor never reports | `/var/log/cloud-init-output.log`. A sha256 mismatch or a failed credential request stops before `bootstrap.sh`. |
| No objects in S3, containers healthy | `journalctl -u deckhead-signer` (certificate expired, sensor id not in the role's trust policy, clock skew), then `docker logs deckhead-vector-1`. Vector buffers up to 512 MB per log type on disk and retries. |
| `AccessDenied` on PutObject | The key must be under `raw/*/<certificate CN>/`. `SENSOR_ID` and the certificate CN must be the same string. |
| Something cannot connect out | `journalctl -k | grep deckhead`. Only root, `_apt`, the signer and Vector may open TCP 443; containers on the bridge may open nothing. This is intended. |
| One log type stops arriving, the others continue | `journalctl -u deckhead-watchdog`, `docker compose -p deckhead ps`. See the section above. From outside, the last object under `raw/<log_type>/<sensor_id>/` gives the time it stopped. |
| Suricata exits at start | It needs `SETUID`, `SETGID`, `SETPCAP` once, to drop to uid 998. `SURICATA_IFACE` in `/etc/deckhead/compose.env` must be the public interface. |
| Port 22 already in use | The real sshd was not moved. `systemctl status ssh.socket ssh.service`. |
| Cowrie shows no notes files | `fs.pickle` was not rebuilt: rerun `bootstrap.sh`. |

`bootstrap.sh` is idempotent and can be rerun as root. The usual fix is still
to replace the sensor.

## Updating pins

- Images: change tag and digest together in `compose.yaml` and the two
  constants at the top of `bootstrap.sh` (a test compares them). Resolve
  digests with `docker buildx imagetools inspect <image>:<tag>`.
- Suricata: after a version change run `suricata -T` in the new image with
  `deckhead.yaml` and the rules; an included file replaces whole top-level
  sections, so check `--dump-config` if you add one.
- Vector: rerun `vector validate` and `vector test`. Credentials come from
  the signer through the instance-metadata provider; a credentials file is
  not refreshed by Vector 0.62 and must not be used.
- ThreatDefence rules: `sensor/suricata/sync-rules.sh <checkout>` and review
  the diff.
- `aws_signing_helper`: version and sha256 are variables of
  `terraform/modules/sensor-cloudinit`.

## Safety notes

- The sensor role can `PutObject` under its own prefix and `GetObject` the
  bundle. It cannot read, list or delete. The sensor key is readable by uid
  870 only; no container sees it.
- Egress is denied by default twice: the cloud firewall, and `table inet
  deckhead`. SMTP and outbound 22/23/445/3389 are refused even for root.
  Containers cannot start a connection to anything, including the metadata
  address, the host and each other.
- Cowrie's `wget`/`curl` emulation would fetch for real and has no off
  switch. It is contained by the two firewalls above, so the attempt is
  logged with its URL and then times out. Do not loosen the forward chain.
- SSH forwarding requests are logged and discarded. Never enable
  `forward_redirect`, `forward_tunnel`, the `proxy` backend or the `llm`
  backend.
- Bait identifies and does nothing else: a nonce to echo or to quote in a
  comment, and one password that works only in the emulated shell.
  `sensor/tests/test_bait.py` scans every bait string; read
  `docs/decisions.md` entry 7 before editing one.
- User data contains the sensor key and the bait seed. Anyone with API
  access to the cloud account, or root on the sensor, can read both.
- No Docker socket is mounted anywhere. Do not add one.
