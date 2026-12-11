# Security model

## In plain language

Deckhead puts machines on the internet whose whole purpose is to be attacked.
That is safe only if three things stay true:

1. **A break-in at a sensor gains the attacker nothing.** A sensor holds no
   data, no useful credential and no route to anything else you own. The
   worst an attacker who fully controls one can do is write misleading log
   files and waste the sensor's small amount of compute until it is rebuilt.
2. **A sensor is of little use against someone else.** Its outbound traffic
   is filtered twice, at the cloud provider's firewall and on the sensor
   itself. Mail, SSH, Telnet, Windows file sharing (SMB) and remote desktop
   (RDP) are always blocked, and the attacker-facing containers cannot
   connect out at all. What remains open is HTTPS (tcp/443), DNS and NTP, so
   an attacker with root on a sensor could make web requests, to any
   address, until the sensor is rebuilt.
3. **Only your own people see what was collected**, and nobody can change the
   collected evidence, including an attacker who has taken over a sensor.

The design assumes that a sensor *will* be broken into one day. Sensors are
therefore thrown away and rebuilt every week by default, are never logged in
to, and are watched from the outside for signs that their identity is being
used somewhere else.

What a manager must decide or accept:

| Decision | Why it matters |
|---|---|
| Use cloud accounts that hold nothing else. | The whole model depends on there being nothing next to a sensor. This is the single most important control and it is not something the software can enforce. |
| Who is allowed into the console. | The console shows everything attackers typed. Passwords tried over SSH and Telnet are shown as typed, and some are real passwords of third parties. Membership of two groups in your sign-in system decides who sees it. |
| How long logs are kept (default one year, undeletable for the first 30 days). | Logs contain IP addresses and attacker input, which is personal data in many jurisdictions. |
| Who approves deployments. | One GitHub setting (required reviewers on the `production` environment) is the only gate in front of the role that can change the AWS account. GitHub's documentation says a private repository has this setting only on GitHub Enterprise. |
| Which repository deployments run from. | It should be private. The deploy logs contain sensor addresses, the management node's address, bucket names and the AWS account id. |
| Whether to send event data to an outside AI service. | Off by default. If turned on, findings and selected events are sent to an endpoint you choose. |
| Whether honeypots are permitted at all. | Check each cloud provider's acceptable-use policy and your own legal and security contacts before deploying. See [overview.md](overview.md). |

What has not been proven: the AWS and Linode sensor modules, and the CI
permissions for AWS sensors, have passed tests on mock providers only. They
have not been exercised against real accounts. The section
[Known limits](#known-limits-and-residual-risk) lists this and every other
gap we know about.

To report a weakness in Deckhead itself, see [`SECURITY.md`](../SECURITY.md).
Terms are defined in [glossary.md](glossary.md).

The rest of this page is for the engineers who deploy and review it:

- [What is being protected](#what-is-being-protected)
- [Who we expect to attack it](#who-we-expect-to-attack-it)
- [Trust boundaries](#trust-boundaries)
- [Controls, and where each is enforced](#controls-and-where-each-is-enforced)
- [Detection](#detection)
- [Known limits and residual risk](#known-limits-and-residual-risk)
- [Hardening checklist](#hardening-checklist)
- [What an operator must never do](#what-an-operator-must-never-do)
- [If something goes wrong](#if-something-goes-wrong)

## What is being protected

| Asset | Where it lives | Why it matters |
|---|---|---|
| The operator's other systems | Outside Deckhead | The main thing at stake. Deckhead must never become a way in to them. |
| Third parties on the internet | Outside Deckhead | A honeypot that can be used to attack others is a liability. |
| Raw evidence | S3 raw bucket | It is the system of record. If a sensor could alter or delete it, the data would be worthless. |
| The bait seed | Terraform state, Parameter Store `/deckhead/bait-seed`, every sensor's `/etc/deckhead/sensor.env` | Anyone who has it can tell bait from real content, and can forge bait uses. It is not a credential to anything. |
| Sensor private keys and the private CA key | Terraform state (fleet); each sensor has its own key | A sensor key allows writing log objects under that sensor's prefix and reading the sensor bundle. The CA key allows minting a certificate for any current sensor id. |
| The CI apply role | AWS IAM, assumable from GitHub | It can change the AWS side of the deployment. |
| Provider write tokens | GitHub `production` environment secrets | They can create and destroy instances in the DigitalOcean and Linode accounts. |
| Site identity (real domain, addresses, account ids) | Untracked files, GitHub secrets | Publishing it tells attackers which hosts are honeypots and where the operator's real systems are. |
| The collected data | Raw and index buckets, the console | Contains source addresses and attacker input. |

## Who we expect to attack it

| Adversary | Assumed capability | Main defences |
|---|---|---|
| Any visitor to a sensor, human, script or AI agent | Sends arbitrary input to every honeypot port. May find and exploit a real bug in cowrie, the decoy, Suricata or the kernel. | Emulation only; hardened containers; default-deny egress twice; no credential worth having; weekly rebuild. |
| An attacker with root on a sensor | Reads everything on the sensor, including its key and the bait seed. Controls what the sensor reports. | The sensor role is write-only to one prefix; Object Lock; tripwires watched from outside; no path to the management node; rebuild. |
| An attacker who plants hostile content in the logs | Every string in every event is attacker-chosen. | The console never treats event text as markup; strict Content-Security-Policy; read-only Quickwit client; CSV export neutralised. |
| An outsider on GitHub | Opens pull requests from a fork. | `pull_request` trigger only; no secrets or OIDC for forks; exact OIDC subjects; reviewer-gated environment. |
| Someone who obtains a provider read token or the plan role | Lists and describes resources. | Read-only by construction; the plan role cannot read log objects or the bootstrap state. |
| An unauthenticated visitor to the management node | Reaches ports 80 and 443. | Everything is behind OIDC sign-in and a group check; unknown host names are refused; nothing else listens. |

Out of scope: an attacker who already has administrator access to the
operator's AWS, DigitalOcean, Linode, Cloudflare or GitHub account, and the
security of the Pocket ID instance, which Deckhead uses but does not deploy.

## Trust boundaries

```
 UNTRUSTED                    |  WRITE-ONLY HAND-OFF  |  TRUSTED
                              |                       |
 internet -> sensor           |                       |
   cowrie, decoy (emulate)    |                       |
   suricata (observes)        |                       |
   vector --- PutObject ----------> S3 raw bucket ---------> Quickwit on mgmt node
   (one prefix, no read,      |    (Object Lock)      |        |
    no list, no delete)       |                       |      console <- nginx <- oauth2-proxy <- browser
                              |                       |                              |
                              |                       |                          Pocket ID (yours)
```

- The only thing that crosses from the untrusted side to the trusted side is
  a gzipped log object in S3. There is no network route from a sensor to the
  management node, on any provider.
- Everything read out of that bucket is treated as hostile data.
- Deployment is a second path into the trusted side: GitHub Actions to AWS
  through OIDC. It is gated by the `production` environment.

## Controls, and where each is enforced

"Tested by" names the offline test that would fail if the control were
removed. `terraform test` suites run on mock providers: they prove what the
configuration asks for, not how a real cloud behaves.

### Sensors

| Control | Enforced in | Tested by |
|---|---|---|
| The sensor role allows exactly `s3:PutObject` under `raw/*/<certificate CN>/` and `s3:GetObject` on `sensor/*` in the artifacts bucket. No read, list or delete of evidence. | `terraform/modules/sensor-identity` (role policy, plus a session policy as a second fence) | `terraform/stacks/fleet/tests/identity.tftest.hcl` |
| Only certificates whose common name is a currently configured sensor id can assume the role. Removing a sensor from the map revokes it at the next apply. | `sensor-identity` trust policy | `identity.tftest.hcl` |
| Sensor credentials last one hour and are renewed by a local helper that runs as its own user under a locked-down systemd unit. No container can read the key. | `sensor/systemd/deckhead-signer.service` | `sensor/tests/test_host.py` |
| Inbound: only the eleven honeypot TCP ports and ICMP. | Provider firewall in `sensor-digitalocean`, `sensor-linode`, `sensor-aws`; host `nftables` input chain | `tests/firewalls.tftest.hcl`, `tests/aws.tftest.hcl`, `scripts/tests/test_provider_lists.py` |
| Outbound from the provider firewall: tcp/443, DNS, NTP (and tcp/80 to the metadata address on DigitalOcean and Linode). Nothing else. | Same modules | Same tests |
| Outbound on the host: default drop. Ports 22, 23, 25, 445, 465, 587 and 3389 are refused for every user including root. tcp/443 is allowed only for root, `_apt`, the signing helper and Vector. | `sensor/nftables/deckhead.nft` | `sensor/tests/test_host.py` |
| The attacker-facing bridge containers (cowrie, decoy) cannot open a connection to anything: the internet, the metadata address, the signing helper, the host or each other. They can only answer. Suricata and Vector are not covered by this: they run on the host network (see "Known limits"). | `deckhead.nft` forward and input chains | `sensor/tests/test_host.py` |
| Attacker-facing containers run as non-root users with a read-only root filesystem, all capabilities dropped, `no-new-privileges`, and memory, CPU and process limits. No Docker socket is mounted. | `sensor/compose.yaml` | `sensor/tests/test_compose.py` |
| Decoys emulate. They never execute input, fetch a supplied URL or open an outbound connection. | `apps/decoy/app/` | `apps/decoy/tests/` |
| Bait only identifies a reader. It never asks for anything to be run, sent elsewhere or done to a third party, and no real credential is planted. | `lib/deckhead_bait`, decoy content, cowrie honeyfs | `sensor/tests/test_bait.py`, `lib/deckhead_bait/tests/` |
| No administrative access by default: the real SSH service is masked and the root account is locked. If `admin_cidrs` is set, SSH moves to a high port, accepts keys only, and the provider firewall admits those ranges alone. A range wider than /8, or a honeypot port, is refused. | `sensor/bootstrap.sh`; fleet stack and module validations | `tests/fleet.tftest.hcl`, `tests/firewalls.tftest.hcl`, `tests/aws.tftest.hcl` |
| First boot fails closed: nothing from the bundle runs unless the signing helper and the bundle each match a pinned sha256. Downloads are HTTPS with TLS 1.2 or later. | `terraform/modules/sensor-cloudinit/templates/deckhead-fetch.sh` | `tests/cloudinit.tftest.hcl`: the sha256 checks, the absence of `http://` and `--insecure`, and the `--proto '=https' --tlsv1.2` flags on the one line that runs `curl` |
| Every sensor is replaced on a schedule (default weekly) and whenever its software changes. | `time_rotating.rebuild` in the fleet stack; each sensor module | `tests/rebuild.tftest.hcl` |
| Container images are pinned by tag and digest. The Docker apt repository key is checked against a fixed fingerprint before it is trusted. | `sensor/compose.yaml`, `sensor/bootstrap.sh` | `sensor/tests/test_compose.py` (images); the key check is not covered by a test |

### AWS sensors specifically

An AWS sensor shares an AWS account with the management side, so these
controls stand in for the account boundary the other providers give for free.

| Control | Enforced in | Tested by |
|---|---|---|
| No instance profile, no IAM role, no EC2 key pair. The sensor signs in with its certificate like every other sensor. | `terraform/modules/sensor-aws/main.tf` (never sets them) | `tests/aws.tftest.hcl` (reads the module source, because a mock would invent values) |
| Its own VPC per region, with an internet gateway and nothing else: no peering, no endpoint, no route to the management VPC. | `terraform/modules/sensor-aws-network` | `tests/aws_network.tftest.hcl` |
| Instance metadata service: IMDSv2 only, hop limit 1, no IPv6 endpoint, no instance tags. It cannot be turned off, because cloud-init reads its user data from it. The host firewall allows the address to root only. | `sensor-aws/main.tf`, `deckhead.nft` | `tests/aws.tftest.hcl` |
| Encrypted gp3 root volume. | `sensor-aws/main.tf` | `tests/aws.tftest.hcl` |
| The Systems Manager agent that Ubuntu's EC2 image ships is disabled and masked, so the account cannot be given a shell on a sensor. | `sensor-cloudinit/templates/deckhead-aws-first-boot.sh` | `tests/cloudinit.tftest.hcl` (the two `systemctl` lines are in the wrapper, as text); not tried on a real instance |
| The image is found by name **and** by Canonical's owner id, so a look-alike image published by someone else cannot be picked. | `sensor-aws/main.tf` | `tests/aws.tftest.hcl` |
| CPU credits are `standard` on burstable types (a name that is `t` followed by a digit: `t2`, `t3`, `t3a`): a sensor under load slows down instead of running up a bill. | `sensor-aws/main.tf` | `tests/aws.tftest.hcl` |
| The modules create no IAM resource, key pair, Systems Manager resource, VPC peering, VPC endpoint or transit gateway. | `sensor-aws`, `sensor-aws-network` | `tests/aws.tftest.hcl` (reads the modules' source) |

### Storage

| Control | Enforced in | Tested by |
|---|---|---|
| Raw bucket: versioned, Object Lock in GOVERNANCE mode with default retention (`raw_lock_days`, 30). No Deckhead role has the bypass permission. | `terraform/modules/logging/buckets.tf` | `terraform/modules/logging/tests/security.tftest.hcl` |
| All four buckets: public access blocked, TLS required by bucket policy, encrypted at rest (SSE-S3). | Same | Same |
| Ingest queues accept messages from the raw bucket only; encrypted at rest; failed notifications go to a dead-letter queue. | `terraform/modules/logging/queues.tf` | Same |
| Terraform state: its own bucket, versioned, encrypted with a dedicated KMS key with rotation on, TLS only, writes not encrypted with that key refused, `prevent_destroy`. | `terraform/bootstrap/state.tf` | `terraform/bootstrap/tests/security.tftest.hcl` |

The log buckets use SSE-S3 and not a customer KMS key on purpose: with KMS
every writer needs `kms:GenerateDataKey`, and the writers are the sensors,
which hold nothing beyond `s3:PutObject`.

### Management node

| Control | Enforced in | Tested by |
|---|---|---|
| No SSH and no key pair. Administration is through AWS Systems Manager only. | `terraform/modules/mgmt` | `terraform/modules/mgmt/tests/security.tftest.hcl` |
| Security group: inbound 80 and 443 only; outbound 80, 443, DNS to the VPC resolver, NTP. | `terraform/modules/mgmt/network.tf` | Same |
| IMDSv2 only with hop limit 1; encrypted volumes; VPC flow logs on by default. | `terraform/modules/mgmt/instance.tf`, `network.tf` | Same |
| The instance role reads raw events, the ingest queues, its bundle, `deckhead-*` alarm states and `/deckhead/*` parameters, and writes only the index bucket. | `terraform/modules/mgmt/iam.tf` | Same |
| Only root and Quickwit can reach the instance metadata address. The console and Grafana containers have no AWS credentials. | `mgmt/systemd/imds-guard.nft` | `mgmt/tests/test_deploy.py` |
| Every service listens on loopback. Only nginx is public. Requests for an unknown host name are dropped. | `mgmt/compose.yaml.tmpl`, `mgmt/nginx/` | `mgmt/tests/test_deploy.py` |
| Each app is behind its own oauth2-proxy instance, its own OIDC client (confidential, PKCE) and its own group. A session for one app does not open the other. A missing client means HTTP 500, not open access. | `mgmt/oauth2-proxy/`, `mgmt/nginx/sites-available/` | `mgmt/tests/test_deploy.py` |
| The bundle the node runs is the one whose sha256 Terraform published; it is verified before unpacking. Downloaded binaries and plugins are sha256-pinned. | `terraform/modules/mgmt/files/deckhead-sync.sh`, `mgmt/deploy.sh` | `terraform/modules/mgmt/tests/security.tftest.hcl`, `mgmt/tests/test_deploy.py` |
| Secrets come from Parameter Store into root-only files and reach oauth2-proxy through systemd credentials. None is in the repository, the bundle or user data. | `mgmt/deploy.sh`, `mgmt/oauth2-proxy/oauth2-proxy@.service` | `mgmt/tests/test_deploy.py` |

### Console

| Control | Enforced in | Tested by |
|---|---|---|
| Event text is never parsed as markup; no `innerHTML`, `eval` or similar anywhere in the shipped JavaScript. | `apps/console/app/static/js/dom.js` | `apps/console/tests/test_static_safety.py` |
| Content-Security-Policy with no inline script or style, `frame-ancestors 'none'`, and the other headers on every response. | `apps/console/app/main.py` | `apps/console/tests/test_security.py` |
| The Quickwit client can express three read-only requests against an allowlist of three indexes. | `apps/console/app/quickwit.py` | `apps/console/tests/test_security.py` |
| No outbound connection except Quickwit on loopback and, only if configured, the one analysis endpoint. | `apps/console/app/analyst.py`, `geo.py` | `apps/console/tests/` |
| Values derived from the bait seed never appear in a response, an error or a log line. | `apps/console/app/bait.py`, `service.py` | `apps/console/tests/test_bait_visibility.py` |
| Non-root, read-only container with all capabilities dropped. | `mgmt/compose.yaml.tmpl` | `mgmt/tests/test_deploy.py` |

[`apps/console/README.md`](../apps/console/README.md), "Security model", has
the detail.

### Deployment (CI/CD)

| Control | Enforced in | Tested by |
|---|---|---|
| No long-lived AWS key in CI. Jobs take one-hour sessions through GitHub OIDC. | `terraform/bootstrap/oidc.tf`, workflows | `scripts/tests/test_repo_hygiene.py` |
| The plan role is read-only and is trusted only for this repository's pull requests and `main`. The apply role is trusted only for the `production` environment. Subjects are exact matches on GitHub's immutable owner and repository ids: no wildcards. | `terraform/bootstrap/oidc.tf` | `terraform/bootstrap/tests/security.tftest.hcl` |
| Neither CI role can read objects in the raw or index buckets, or the bootstrap stack's own state. The apply role is denied any change to the CI roles and their policies. | `terraform/bootstrap/ci_policies.tf` | Same |
| The apply role's EC2 and Roles Anywhere permissions are limited to resources tagged `Project = deckhead`; IAM, SQS, SNS, alarms, log groups and parameters to `deckhead`-prefixed names; AWS sensor statements to `region` plus `sensor_regions`. | `terraform/bootstrap/ci_policies.tf` | Same |
| Workflows never use `pull_request_target`. The default token is read-only. `id-token: write` exists only in the two deploy jobs and the audit job. The audit job also has `actions: read`, and its audit step receives `GITHUB_TOKEN: ${{ github.token }}`, so that it can ask whether a deploy run is in progress; that token can read the repository and the list of workflow runs and nothing more. Only the gated apply job is given the apply role. | `.github/workflows/*.yml` | `scripts/tests/test_repo_hygiene.py` |
| The plan job skips pull requests from forks and from Dependabot. Fork pull requests run `ci.yml` only, which needs no secret. | `.github/workflows/deploy.yml` | `scripts/tests/test_repo_hygiene.py` |
| Write-capable provider tokens are secrets of the `production` environment; the repository holds only read-only ones. | Operator setup; checked by name | `scripts/tests/test_ci_preflight.py` |
| An unset or empty sensor map stops the workflow before anything is planned. | `scripts/ci-preflight.sh` | `scripts/tests/test_ci_preflight.py` |
| Saved plans are deleted at the end of the job and never passed between jobs: they contain the bait seed and sensor keys. | `.github/workflows/deploy.yml` | Reviewed, not tested |
| Actions are pinned by commit SHA; lint images by digest. | Workflows, `Makefile` | `scripts/tests/test_repo_hygiene.py` |

### The repository

| Control | Enforced in | Tested by |
|---|---|---|
| No real domain, address, account id, name or key is committed. | `scripts/check-sanitized.sh` (`make sanitized`), CI job `sanitized` | `scripts/tests/test_check_sanitized.py` |
| Secret scanning on every pull request. | CI job `gitleaks`, `scripts/secrets-scan.sh` | CI |
| A public copy is made from committed files only, without history, and only if it passes both checks with the operator's site patterns. | `scripts/export-public.sh` | `scripts/tests/test_export_public.py` |
| Terraform is scanned for misconfiguration (HIGH and CRITICAL fail). | CI job `terraform-lint` (tflint, trivy) | CI |

## Detection

Prevention is assumed to fail eventually, so these watch for it.

| Signal | What it means | Where it shows |
|---|---|---|
| Tripwire `call` (`deckhead-sensor-credentials-call`) | The sensor role made an AWS management API call. Sensors never do. Treat it as stolen credentials. | Alarm email, console Overview |
| Tripwire `origin` (`deckhead-sensor-credentials-origin`) | A sensor certificate was used to sign in from an address that is not a sensor. | Same |
| Sensor fingerprint changed | Something that should not change between rebuilds did (firewall, images, bundle, configuration, accounts, SSH access). | Console Overview, "Sensor integrity and alarms" |
| `deckhead-raw-<type>-silent` | No log of that type arrived from any sensor for hours. | Alarm email, console |
| Dead-letter queue depth, queue age, raw bucket size | The pipeline is stuck, or someone is flooding it. | Alarm email, console |
| Daily fleet audit fails | An instance tagged as Deckhead's is not the one instance of a configured sensor: a leftover from a failed rebuild, or something nobody created through Terraform. | Failed `fleet-audit` workflow run |
| Sensor outbound traffic | Suricata on each sensor records the sensor's own connections; the console lists them per sensor. | Console Overview |

Tripwire alarms stay in alarm for 24 hours after the last event so that they
are still showing when somebody looks.

## Known limits and residual risk

These are the gaps we know about. None is hidden by a default.

**Not exercised against real accounts**

- The Linode and AWS sensor modules and the fleet audit's Linode and AWS code
  have passed mock-provider and fake-API tests only. Sensor first boot on EC2
  has never run on a real instance: the public-address workaround is tested
  only as text, and so is the Systems Manager agent mask
  (`tests/cloudinit.tftest.hcl` checks that the wrapper carries the two
  `systemctl` lines, not that they work).
- The CI apply role's permissions for AWS sensors were written from
  documentation. A missing action shows up as an access-denied on the first
  apply; fix it in `terraform/bootstrap/ci_policies.tf` and re-apply
  bootstrap by hand.
- The name of the Systems Manager agent's unit on Ubuntu's EC2 image is
  assumed. If it differs, the mask does nothing. The agent would still have
  no role to register with, unless the account has Default Host Management
  Configuration turned on. Do not turn that on in the Deckhead account.

**By design**

- **User data holds the sensor's key and the bait seed.** Anyone with API
  read access to the cloud account a sensor is in, or root on the sensor, can
  read both. This is why the sensor key can do so little.
- **Terraform state holds secrets**: the bait seed, the private CA key, every
  sensor key and the unused Linode root password. Anyone who can read the
  fleet state can mint a certificate for any sensor id. State access is
  limited to the two CI roles and administrators.
- **There is no certificate revocation list.** A rebuilt sensor keeps its id,
  so the certificate of the destroyed instance stays usable until it expires
  (90 days by default). The `origin` tripwire is what notices it being used.
  To cut it short, replace the CA, which reissues every certificate and
  replaces every sensor.
- **The apply role is only as safe as the `production` environment.** It can
  create other `deckhead*` roles with any inline policy and pass them to EC2.
  Required reviewers and the `main`-only rule are the control.
- **Object Lock is in GOVERNANCE mode.** An account administrator with the
  bypass permission can still delete evidence. No Deckhead role has it.
- **The fingerprint report is the sensor's own word.** Root on a sensor can
  make it say anything. The tripwires and the scheduled rebuild do not depend
  on it.
- **The management node's sign-in page is reachable from the whole internet**
  by default (`web_ingress_cidrs`), because Let's Encrypt validation needs
  port 80.
- **AWS sensors share the AWS account with the evidence.** The controls in
  "AWS sensors specifically" replace the account boundary. For the strongest
  separation use DigitalOcean or Linode sensors, or accept this.
- **Outbound HTTPS is open to any address.** tcp/443 is allowed out at every
  provider firewall, and on the host for root, `_apt`, the signing helper and
  Vector, with no restriction on the destination, because log delivery and
  package updates need it. An attacker with root on a sensor can therefore
  reach, scan or attack any HTTPS service, and use HTTPS for command and
  control, until the sensor is rebuilt. DNS and NTP are open in the same way.
- **Suricata and Vector share the host's network namespace.** Both run with
  host networking, Suricata to see the public interface and Vector to reach
  the signing helper on `127.0.0.1:9911`. The host firewall accepts all
  loopback traffic and does not filter that port by user, so either process
  can ask the helper for the sensor's credentials. Vector is the only
  intended client; Suricata, which parses all attacker traffic, could do the
  same if it were exploited. What it would get is the sensor's one-hour,
  write-only credentials. Suricata's own outbound traffic is otherwise
  limited to DNS and NTP.
- **The provider firewalls describe IPv4 only.** IPv6 is not enabled on
  sensors.
- **Cowrie's `wget` and `curl` emulation would really fetch**, and has no off
  switch. The two egress firewalls contain it: the attempt is logged and
  times out. Do not loosen the forward chain.

**Depends on something outside this repository**

- **The tripwires need a CloudTrail trail that records management events** in
  the account. Deckhead does not create one. Without it the two tripwire
  alarms never fire.
- The `call` tripwire sees calls to global services and to the core region.
  A call to a regional endpoint elsewhere is in CloudTrail but raises no
  alarm.
- **Pocket ID** is your own instance. Its patching, its administrators and
  its group membership are yours to look after.
- **The weekly rebuild and certificate renewal happen only when the deploy
  workflow runs.** GitHub documents that it disables scheduled workflows in a
  public repository after 60 days without repository activity; check their
  current documentation. If the schedule stops, or its runs are not
  approved, sensors stop being rebuilt. Certificates last 90 days and are
  renewed by any deploy that runs in their last 30 days, so a certificate
  has between 30 and 90 days left after the last deploy. Never let more than
  30 days pass without an approved deploy; after that a sensor's certificate
  can expire and it stops delivering logs. The `-silent` alarms then fire.
- The daily audit finds an AWS leftover only in a region that still has a
  configured AWS sensor, in the core region, or in a region named in
  `DECKHEAD_AWS_REGIONS`.
- The optional analysis endpoint receives event data. Its confidentiality is
  that service's.

## Hardening checklist

Before the first deployment:

- [ ] A dedicated AWS account, and dedicated DigitalOcean and Linode accounts
      or projects, that contain nothing else.
- [ ] Each provider's acceptable-use policy read; legal and security contacts
      informed; a decision on log retention recorded.
- [ ] A CloudTrail trail with management events enabled in the AWS account.
- [ ] Default Host Management Configuration (Systems Manager) left off in the
      AWS account if any sensor is on AWS.
- [ ] Multi-factor authentication on every administrator of the AWS,
      DigitalOcean, Linode, Cloudflare and GitHub accounts and on Pocket ID.

GitHub:

- [ ] The repository that deploys is private. Its deploy logs contain sensor
      addresses, the management node's address, bucket names and the AWS
      account id. A public repository holds the code only (the exported
      copy), with `AWS_PLAN_ROLE_ARN` unset so that the deploy and audit
      jobs skip.
- [ ] Environment `production` exists, has required reviewers with "Prevent
      self-review" ticked, and allows deployments from `main` only.
      `scripts/bootstrap.sh status` prints `'production' environment requires
      a reviewer`. (GitHub documents required reviewers for a private
      repository on GitHub Enterprise only. Without them, do not switch the
      deploy workflow on.)
- [ ] `main` is a protected branch that needs a reviewed pull request and
      refuses force pushes.
- [ ] Write tokens (`DIGITALOCEAN_TOKEN`, `LINODE_TOKEN`,
      `CLOUDFLARE_API_TOKEN`) are secrets of `production`, not of the
      repository. The repository has only the `_READ` ones.
- [ ] Provider tokens have the smallest scope that works
      ([providers/README.md](providers/README.md)) and an expiry date.
- [ ] Private vulnerability reporting is on.
- [ ] Workflow runs from outside contributors need approval.
- [ ] `make ci-preflight` reports nothing missing.

Deployment settings:

- [ ] `admin_cidrs` is empty.
- [ ] `rebuild_every_days` is left at 7 or lower.
- [ ] `alarm_email` (or `DECKHEAD_ALARM_EMAIL`) is set and the subscription
      was confirmed from the mailbox.
- [ ] The two Pocket ID groups contain only the people who should read
      attacker data.
- [ ] `.sanitize-patterns` exists on every operator machine, with the real
      zone, account id and names, and `make sanitized` passes.

Afterwards, regularly:

- [ ] The weekly `deploy` run and the daily `fleet-audit` run are green.
- [ ] No tripwire alarm, and no sensor shows a changed fingerprint.
- [ ] An approved deploy has run within the last 30 days (certificates).
- [ ] Pinned images and binaries are updated. Dependabot opens pull requests
      for actions, Python requirements, Terraform providers, the two
      Dockerfiles and the sensor's compose file. Updated by hand, because
      Dependabot does not see them: the management node's images
      (`mgmt/compose.yaml.tmpl`), oauth2-proxy and the Grafana plugin
      (`mgmt/deploy.sh`), `aws_signing_helper` (`signing_helper_version`),
      the AWS CLI on the management node (`awscli_version`) and the
      geolocation pin (`scripts/geo-db-pin.sh`).
- [ ] Provider tokens are rotated before they expire.

## What an operator must never do

1. **Never deploy into an account that holds anything else.**
2. **Never plant a real credential, a real host name of yours or a real
   person's name** in a decoy to make it more convincing.
3. **Never open the egress rules**, at the provider firewall or in
   `deckhead.nft`, to debug something. Rebuild instead.
4. **Never attach an instance profile, an IAM role or a key pair to a
   sensor**, and never peer the sensor VPC with anything.
5. **Never log in to a sensor to fix it.** Replace it. If you turned on
   `admin_cidrs` to look at something, turn it off again.
6. **Never give the sensor role any read, list or delete permission.**
7. **Never run or open what you find in the logs** on a machine that matters.
   Commands, payloads and links in events were written by attackers.
8. **Never commit a real domain, address, account id or name**, and never
   publish a copy of the repository by any means other than
   `scripts/export-public.sh`. Never make the working repository itself
   public or push its branches to a public remote: its history, including
   the author name and email address on every commit, is covered by no
   check.
9. **Never remove the required reviewers** from `production`, widen the OIDC
   trust with a wildcard, or move a write token to a repository secret.
10. **Never rotate the bait seed casually.** Tokens already handed out can no
    longer be traced.
11. **Never mount the Docker socket** into any container, on a sensor or on
    the management node.
12. **Never probe other people's sensors or the addresses in your data.**
    Sources in the logs are evidence, not targets.

## If something goes wrong

| Event | First action | Runbook |
|---|---|---|
| A tripwire fired | Rebuild the sensors, then find out which certificate was used and from where. | [runbooks/operations.md](runbooks/operations.md), "A tripwire fired" |
| A sensor's fingerprint changed | Rebuild that sensor. | Same file, "A sensor's fingerprint changed" |
| A sensor is suspected to be compromised | Rebuild it. Do not log in. The evidence is already in S3. | Same file, "Rebuild a sensor" |
| The fleet audit failed | Finish the interrupted replacement, or destroy what nobody created. | Same file, "Leftover droplets" |
| A secret was committed or published | Rotate it first, then clean up. History that was public cannot be taken back. | [runbooks/operations.md](runbooks/operations.md), "A secret was committed or published" |
| A token or the apply role may be exposed | Revoke the token at the provider; for the role, remove the reviewers' ability to approve until the trust is checked, then read CloudTrail. | [runbooks/operations.md](runbooks/operations.md), "Rotate secrets" |
