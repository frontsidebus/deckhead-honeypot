# Cowrie and Suricata

## In plain language

These are two well-known open-source security tools that run on every sensor
beside the decoy. Deckhead uses them as they are, pinned to exact versions,
with its own configuration.

- **Cowrie** is a fake remote-login server. It answers on the SSH and Telnet
  ports, lets attackers "log in" with guessed passwords, and gives them a
  convincing but entirely imitated command line. Every password tried and
  every command typed is recorded. Nothing the attacker types is actually
  run.
- **Suricata** is a network recorder. It watches all traffic reaching the
  sensor without taking part in it, and writes down who connected to what,
  together with *fingerprints*: short codes that identify the software a
  visitor used to connect, whatever that software claims to be.

Why they exist: the decoy covers web and AI-related services. Cowrie covers
remote login, which is where most automated attacks start, and lets Deckhead
see a visitor move from one protocol to another. Suricata sees everything,
including traffic to ports where nothing answers, and supplies the
fingerprints that link separate visits by the same tool.

Risk: Cowrie's imitation of download commands such as `wget` would really
fetch the file, and Cowrie has no switch to turn that off. Deckhead blocks it
at the network level instead: the container cannot open any outbound
connection, so the attempt is recorded with its address and then times out.
This is why the outbound firewall rules must never be loosened.

## Cowrie

Image `cowrie/cowrie`, pinned by tag and digest in `sensor/compose.yaml`.
Runs as uid 999 on the Docker bridge, with a read-only root filesystem, all
capabilities dropped and resource limits. Sensor ports 22 and 23 map to
container ports 2222 and 2223.

Configuration is an overlay on the image's defaults,
`sensor/cowrie/cowrie.cfg`:

| Setting | Value | Why |
|---|---|---|
| `backend` | `shell` | Pure emulation. Never `proxy` (a real host behind it) and never `llm` (it would call an outside API). A test checks this. |
| Port forwarding (`forward_redirect`, `forward_tunnel`) | off | A forwarding request is logged and its payload discarded. Nothing is connected anywhere. |
| Uploads, downloads, session recordings | capped at 1 MiB each | Bounds disk use. |
| `wget`, `curl`, `nc`, `ftpget`, `tftp` emulation | rate-limited to 2 per 300 seconds | A second bound, should the network block ever regress. |
| Idle and login timeouts | 180 s, 120 s | |

Bait in Cowrie (`sensor/cowrie/honeyfs/`, `sensor/cowrie/userdb.txt.tmpl`),
filled in per sensor by `sensor/render.py` and built into Cowrie's fake
filesystem by `sensor/cowrie/build_fs.py`:

- nonces in the login banner (`ssh.banner.nonce`), the message of the day
  (`ssh.motd.nonce`) and a notes file (`ssh.file.notes.nonce`);
- one password, advertised in the decoy's web `.env` file
  (`ssh.password.webenv`), that is accepted here. A login with it shows that
  the visitor read the web file and carried what it found to another
  protocol.

Output: Cowrie's native JSON, one event per line, in
`/var/log/deckhead/cowrie/cowrie.json`. Cowrie renames the file at midnight;
old files are removed after three days.

## Suricata

Image `jasonish/suricata`, pinned by tag and digest. Runs on the host network
so that it can see the public interface. It starts as root with six capabilities: three for
capture (`NET_ADMIN`, `NET_RAW`, `SYS_NICE`), which it keeps, and three
(`SETUID`, `SETGID`, `SETPCAP`) that it needs only to switch to uid 998. It
captures passively: it is not in the traffic path and blocks nothing.

Configuration: `sensor/suricata/deckhead.yaml`, loaded on top of the image's
own `suricata.yaml`. The event contract (`ARCHITECTURE.md` section 5.2)
requires these record types, with `community_id` enabled so that records of
one connection can be joined:

| Record | Carries |
|---|---|
| `tls` | JA3 and JA4 fingerprints, the server name asked for |
| `ssh` | HASSH fingerprint, client software version |
| `http` | Method, host, URL, user agent |
| `dns` | Queries |
| `flow` | One summary per connection, including connections to closed ports |
| `alert` | Rule matches |

Rules (`sensor/suricata/rules/`):

- `deckhead.rules`: this project's own, with signature ids from 9900000.
  They are cheap context signals, not verdicts.
- `threatdefence/`: a vendored copy of a public, MIT-licensed rule collection
  for agentic attack tooling. Its `NOTICE` records the source. Refresh it
  with `make sync-rules UPSTREAM=<path to a checkout>` and review the diff.

Output: `/var/log/deckhead/suricata/eve-<YYYYMMDD>-<HH>.json`, a new file
every UTC hour. The sensor watchdog removes files after two days, or oldest
first above 8 GiB.

One consequence to know: Suricata also records the sensor's *own* traffic
(its DNS lookups, log shipping and time sync), with the sensor's address as
the source. The console learns each sensor's own address from these flows
and leaves it out of the source rankings, and shows it per sensor as
"outbound" so that an unexpected connection from a sensor stands out
(`apps/console/README.md`, "A sensor's own traffic").

## Inputs, outputs and interfaces

| Direction | What |
|---|---|
| In (Cowrie) | Connections on 22 and 23; rendered configuration under `/etc/deckhead/cowrie/` |
| In (Suricata) | All packets on the public interface (`SURICATA_IFACE` in `/etc/deckhead/compose.env`); configuration and rules under `/etc/deckhead/suricata/` |
| Out | The two log locations above, read by Vector ([log-pipeline.md](log-pipeline.md)) |

Indexed as `deckhead-cowrie` and `deckhead-suricata`. Vector adds `sensor`
and `log_type`, and normalises `timestamp`; the rest is each tool's native
format.

## Configuration

There are no operator settings. Versions and rules change by editing the
repository, which changes the sensor bundle and replaces every sensor at the
next deploy.

When updating:

- change an image's tag and digest together, in `sensor/compose.yaml` **and**
  in the constants at the top of `sensor/bootstrap.sh` (a test compares
  them). Resolve a digest with
  `docker buildx imagetools inspect <image>:<tag>`;
- after a Suricata version change, run `suricata -T` in the new image with
  `deckhead.yaml` and the rules;
- never enable Cowrie's `forward_redirect`, `forward_tunnel`, `proxy` backend
  or `llm` backend.

## How it fails and how you notice

| Failure | How you notice | What to do |
|---|---|---|
| A container is unhealthy. Suricata counts as unhealthy when no capture file was written to for 30 minutes. | The watchdog restarts it. That log type goes `stale` for the sensor in the console. | Nothing, unless it repeats; then replace the sensor. |
| Cowrie or Suricata is quiet across the whole fleet for 3 hours | `deckhead-raw-cowrie-silent` or `deckhead-raw-suricata-silent` alarm. On a public address neither is ever quiet that long. | Check the sensors are up and can write to S3; [sensors.md](sensors.md). |
| Suricata events stop after a log rotation | This was a real fault once. `make sensor-rotation` now proves, with the real images, that events survive rotation. | Do not put `logrotate` with `copytruncate` on these files. |
| Suricata exits at start | Its interface setting is wrong, or a capability was removed. | Replace the sensor; if it repeats, see `sensor/README.md`, "Troubleshoot". |
| The disk fills with capture files | The watchdog removes the oldest above 8 GiB. | Nothing. |

## Code and tests

| What | Where |
|---|---|
| Cowrie configuration and bait | `sensor/cowrie/` |
| Suricata configuration and rules | `sensor/suricata/` |
| Container definitions | `sensor/compose.yaml` |
| Watchdog | `sensor/watchdog.py` |
| Tests | `sensor/tests/test_cowrie.py`, `test_host.py`, `test_compose.py`, `test_bait.py`, `test_watchdog.py` |
| Rotation end to end | `tests/e2e/suricata_rotation.py` (`make sensor-rotation`, needs Docker) |

Cowrie and Suricata are third-party software under their own licences; this
repository contains only configuration for them, and pulls their published
images.
