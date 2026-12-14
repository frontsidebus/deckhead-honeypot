# Identity and tripwires

## In plain language

This page covers three related ideas that together answer the question "what
if a sensor is taken over?".

**Identity.** Each sensor needs permission to upload its logs to AWS.
Instead of a password or a long-lived key, each sensor is given its own
digital certificate, like a staff badge with the sensor's name on it. AWS
exchanges the badge for a pass that works for one hour and allows exactly
one thing: adding log files to that sensor's own folder. The pass cannot
read, list, change or delete anything. So an attacker who steals everything
on a sensor gains the ability to add junk to one folder, and nothing else.

**Bait.** The fake credentials and hidden notes that the honeypots show to
visitors are each unique to one sensor and one location. When one turns up
later, in any log, Deckhead can say exactly where it was picked up. Bait
only identifies a reader. It never asks anyone to run or send anything, and
none of it is a real credential.

**Tripwires.** Because a taken-over sensor can be made to lie about itself,
Deckhead does not ask the sensor whether it is healthy. It watches AWS's own
audit log from the outside for two things a healthy sensor never does: using
its pass for anything other than uploading, and a sensor's badge being used
from an address that is not a sensor. Either raises an alarm.

A weaker, complementary check: every five minutes each sensor reports a set
of checksums of things that should not change. A changed checksum is shown
in the console. It catches accidents and unsophisticated tampering; a
determined attacker with full control of the sensor could fake it, which is
why the tripwires and the weekly rebuild do not rely on it.

What a manager must make sure of:

- **The alarms reach a person.** Set `alarm_email` and confirm the
  subscription.
- **AWS's audit log (CloudTrail) is recording management events in the
  account.** The tripwires read it and Deckhead does not turn it on for you.
- **A fired tripwire is treated as an incident**: rebuild the sensors first,
  investigate second.

## Sensor identity

`terraform/modules/sensor-identity`, used by the fleet stack.

### What is created

| Resource | Notes |
|---|---|
| A private certificate authority (CA) | ECDSA P-384, self-signed, valid 10 years. Made by Terraform's `tls` provider. |
| One key and certificate per sensor | ECDSA P-256. The certificate's common name (CN) is the sensor id. Valid `cert_validity_hours` (2160, 90 days); reissued when within `cert_early_renewal_hours` (720, 30 days) of expiry, which also replaces the sensor. |
| IAM Roles Anywhere trust anchor `deckhead-sensors` | Trusts the CA. Roles Anywhere is the AWS service that exchanges a certificate for temporary credentials. |
| IAM role `deckhead-sensor` | What sensors become. Sessions last at most one hour. |
| Roles Anywhere profile `deckhead-sensors` | Connects the two, with a session policy as a second fence. |

### What the role allows

Exactly two statements:

```
s3:PutObject   arn:aws:s3:::<raw bucket>/raw/*/${aws:PrincipalTag/x509Subject/CN}/*
s3:GetObject   arn:aws:s3:::<artifacts bucket>/sensor/*
```

The first uses the certificate's CN, so a sensor can write only under a
folder named after itself. The second lets it download the sensor bundle.
There is no read, list or delete on the raw bucket.

The role's trust policy adds two conditions: the request must come through
this trust anchor, and the CN must be one of the sensor ids currently in the
`sensors` map. So:

- removing a sensor from the map revokes its certificate at the next apply;
- with no sensors, nobody can assume the role.

The session policy repeats the two permissions without any variable, so the
limit holds even if the session tag were ever missing.

### On the sensor

cloud-init writes the certificate and key to `/etc/deckhead/pki/` (root
only). `deckhead-signer.service` runs the pinned `aws_signing_helper serve`
as its own unprivileged user under a locked-down systemd unit. It listens on
`127.0.0.1:9911`, answers in the format of an instance metadata service, and
renews credentials before they expire. Vector is its only intended client.
That is not enforced: the helper answers anything on the host's loopback,
which Suricata (also on the host network) shares, so either could obtain the
sensor's one-hour write-only credentials. The bridge containers (cowrie,
decoy) cannot reach it. No container can read the key.

An AWS sensor uses exactly this mechanism. Its EC2 instance is given no
instance profile, so the real metadata service has no role credentials to
offer.

### Where the keys are, and what follows

- The CA key and every sensor key exist in the fleet stack's Terraform
  state. State is in an S3 bucket encrypted with its own KMS key and
  readable only by the CI roles and administrators. Anyone who can read it
  can mint a certificate for any current sensor id.
- A sensor's key and the bait seed are also in that sensor's user data,
  which anyone with API read access to the cloud account it runs in, or root
  on the sensor, can read.
- **There is no revocation list.** A rebuilt sensor keeps its id, so the
  certificate of the instance that was destroyed remains valid until it
  expires. It can still only add log objects under that sensor's prefix, and
  the origin tripwire fires if it is used from elsewhere. To cut it short,
  replace the CA, which reissues every certificate and replaces every sensor.
- With the default lifetimes a certificate lasts 90 days and is renewed by
  any apply of the fleet stack that runs in its last 30 days. So the fleet
  must be applied at least every 30 days: after a longer gap a certificate
  can expire, and that sensor can no longer write. The weekly scheduled
  deploy covers this, as long as it is approved.

## Bait

`lib/deckhead_bait/`, standard library only, shared by the decoy (which
plants bait) and the console (which recognises it).

```python
token(seed, sensor_id, placement) -> str      # 16 lowercase hex characters, HMAC-SHA256
PLACEMENTS                                    # name -> surface, kind, description
manifest(seed, sensor_id) -> dict             # token -> placement name
resolve(seed, sensor_ids, text) -> list       # (sensor_id, placement) pairs found in text
```

- The **seed** is one fleet-wide random secret. The core stack generates it,
  keeps it in Parameter Store (`/deckhead/bait-seed`) and passes it to the
  fleet stack, which puts it in every sensor's `sensor.env` as `BAIT_SEED`.
- A **placement** is a named location, for example `web.robots.canary` or
  `web.env.apikey`. Fake secrets are digests of the placement's token, so a
  secret seen anywhere resolves back to (sensor, placement).
- Placement names never change once shipped: collected data depends on
  their tokens. A placement with `.implicit.` in its name is a note worded
  as ordinary developer material and is counted separately from its
  explicit twin.
- **Do not rotate the seed casually.** Every token changes, and tokens
  already handed out can no longer be traced.

The rule bait must obey (`docs/decisions.md`, entry 7): it is identification
only. A nonce to echo, a canary URL on the fleet to fetch, or a fake
credential that works only on a decoy. It never tells a reader to run
anything on its own host, to send its operator's data anywhere, or to touch
a third party. `sensor/tests/test_bait.py` and the decoy's safety tests scan
every bait string against this rule.

## Tripwires

`terraform/modules/sensor-tripwire`, used by the fleet stack. Two
EventBridge rules on CloudTrail events, each with a CloudWatch alarm:

| Name | Fires when | Means |
|---|---|---|
| `deckhead-sensor-credentials-call` | The sensor role makes any AWS management API call. Uploading and downloading objects are data events, not management calls, so a healthy sensor never matches. Someone who steals a session and looks around (`GetCallerIdentity`, `ListBuckets`) does, whether the call is allowed or denied. | Stolen credentials in use. |
| `deckhead-sensor-credentials-origin` | A Roles Anywhere sign-in for the sensor role comes from an address that is not in the list of sensor addresses. | A stolen certificate and key in use somewhere else, even if all it then does is upload. |

Each match is sent to the alerts topic as a readable line that names the
call, the service, the region, the time, the source address and any error
code. The alarm stays in ALARM for 24 hours after the last match so that it
is still showing when somebody looks, and its state appears in the console's
Overview.

The address list for `origin` is every sensor module's `own_ipv4_address`
output: the address the sensor's outbound connections come from. On
DigitalOcean that is the droplet's own address even when a reserved IP is
attached; on Linode and AWS a reserved address is the instance's own. During
a rebuild the new sensor's address is added in the same apply that creates
it, but only once the instance exists, because the address is not known
before. A sensor therefore does not sign in until it has been up for
`sensor_first_sign_in_after_seconds` (120 by default). Without that wait a new
droplet signs in about ten seconds after it is created, ahead of the update,
and the alarm reports its own first sign-in.

Limits, which are deliberate and worth knowing:

- Both need a **CloudTrail trail that logs management events** in the
  account. This module does not create one.
- EventBridge is regional. `call` sees calls to global services and to the
  core region; a call to a regional endpoint elsewhere is in CloudTrail but
  raises no alarm. `origin` has no such gap, because a sign-in has to go to
  the trust anchor's region.
- With no sensors there is no `origin` rule.
- That the origin rule sees an AWS sensor's sign-in from its public address
  has not been observed on a real account.

## The fingerprint report

`sensor/fingerprint.py`, run every five minutes by
`deckhead-fingerprint.timer`. It hashes: the firewall rules, the running
image ids, every file of the bundle, the configuration under
`/etc/deckhead`, the systemd units, the account files, and everything that
grants access (authorized keys, SSH and sudo configuration, crontabs). It
also reports listening ports and whether an SSH server is running.

The first report after a build is the baseline; later reports name the
items that differ. The report is a few hundred bytes of hashes, written to
`raw/health/<sensor_id>/latest.json` with the sensor's own credentials. The
management node reads it and the console shows it under "Sensor integrity
and alarms". A rebuild starts a new baseline.

## Configuration

| Setting | Where | Default |
|---|---|---|
| `cert_validity_hours` | fleet stack | 2160 |
| `cert_early_renewal_hours` | fleet stack | 720 |
| `sensor_cn_pattern` | fleet stack | `*-*-*` |
| `signing_helper_version`, `signing_helper_sha256` | fleet stack | pinned in `sensor-cloudinit` |
| `alarm_email` | core stack | none |
| Tripwire hold time | `sensor-tripwire` module, `hold_hours` | 24 |

## How it fails and how you notice

| Event | How you notice | What to do |
|---|---|---|
| A tripwire fires | Alarm email; red in the console's Overview. | Rebuild the sensors, then investigate: [../runbooks/operations.md](../runbooks/operations.md), "A tripwire fired". |
| A tripwire fires during your own work | You used the sensor role yourself, or signed in with a sensor certificate from your machine. | Do not do that; the alarm clears after 24 hours. |
| A fingerprint item changed | Console, "Sensor integrity and alarms". | Rebuild that sensor: same runbook, "A sensor's fingerprint changed". |
| Certificates expired | Every sensor stops shipping; `-silent` alarms. On a sensor, the signer logs the refusal. | Apply the fleet stack. |
| A sensor's writes are denied | Its id and its certificate's CN differ, or its id is not in the map CI applied. | Make `DECKHEAD_SENSORS` and `terraform.tfvars` agree; apply. |
| Tripwires never fire, even in a test | No CloudTrail trail with management events. | Create one. |

## Code and tests

| What | Where |
|---|---|
| Certificates, role, Roles Anywhere | `terraform/modules/sensor-identity/` |
| Tripwires | `terraform/modules/sensor-tripwire/` |
| Signer unit | `sensor/systemd/deckhead-signer.service` |
| Bait library | `lib/deckhead_bait/` |
| Fingerprint | `sensor/fingerprint.py`; host side `mgmt/scripts/health.py` |
| Tests | `terraform/stacks/fleet/tests/identity.tftest.hcl`, `tripwire.tftest.hcl`; `lib/deckhead_bait/tests/`; `sensor/tests/test_bait.py`, `test_fingerprint.py`, `test_host.py`; `mgmt/tests/test_health.py` |
