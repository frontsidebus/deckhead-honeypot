# Questions and troubleshooting

The first part answers questions people ask before running Deckhead, in plain
language. The second part is for engineers: symptoms, causes and fixes, in
the order you would meet them while following
[getting-started.md](getting-started.md). Terms are in the
[glossary](glossary.md).

## Common questions

### What is Deckhead for?

Recording how attackers, and in particular AI-agent-driven attack tools,
behave when they find a vulnerable-looking system, and ranking each visitor
by how agent-like its behaviour is. [overview.md](overview.md) has the full
picture.

### Does it protect my systems?

No. It is a research and detection-engineering tool. It observes attackers
on decoy servers; it does not sit in front of anything real.

### Is it ready for production? Has it been audited?

It is run by its maintainers, with conservative defaults and an automated
test suite. It has not had an independent security audit, and it makes no
claim to be production ready. The management side and DigitalOcean sensors
have been deployed for real in one AWS region. Linode sensors, AWS sensors
and other AWS regions have passed tests against simulated providers only.

### Can a sensor be used to attack other people?

The design works hard to prevent it: decoys never execute what they are
sent, outbound connections are denied by default at two layers, mail and
other commonly abused ports are always blocked, and sensors are rebuilt every
week. Outbound encrypted web traffic on port 443 has to stay open so that a
sensor can deliver its logs, so the risk is reduced, not zero. See
[overview.md](overview.md), "Risks".

### Does it attack or trick the attacker?

It plants *bait* that identifies who read it: a harmless code to repeat, an
address on the sensor itself to fetch, or a fake credential that works only
on the decoys. It never tells a visitor's software to do anything on its own
machine or to anyone else. `docs/decisions.md`, entry 7, records why.

### What personal data does it hold?

The IP address of every visitor, what they sent, and network metadata. In
many jurisdictions IP addresses are personal data. Decide who may see the
console and how long data is kept before you deploy; the defaults are 365
days for raw logs and 180 days for the searchable index.

### What does it cost?

Roughly 40 to 70 USD a month for the management side plus 10 to 25 USD per
sensor, as an estimate from remembered list prices. See the table in
[getting-started.md](getting-started.md) and check current provider pricing.

### Which cloud providers can run sensors?

DigitalOcean, Linode and AWS. The management side is always on AWS.
[providers/README.md](providers/README.md) compares them.

### Do I need Pocket ID?

You need an OpenID Connect identity provider that Deckhead can use for
sign-in. Pocket ID is the only one it has been run with. Another provider
should work if its issuer address is a bare host name and it sends a `groups`
claim; that is untested. See stage 5 of
[getting-started.md](getting-started.md).

### Do I need Cloudflare?

No. Cloudflare is optional and only automates the two DNS records. With any
other DNS provider you create the two records by hand, once.

### Do I need GitHub Actions?

No, but it is recommended where your GitHub plan allows a private repository
to have required reviewers (GitHub documents that for GitHub Enterprise
only; see [getting-started.md](getting-started.md), stage 1). Everything can
be applied from a workstation with `make apply-core` and `make apply-fleet`.
Without the scheduled workflow you must apply the fleet yourself: weekly if
you want the weekly rebuild, and in any case at least every 30 days.
Certificates last 90 days and are renewed only by an apply that runs in
their last 30 days, so after a longer gap a sensor's certificate can expire
and it stops delivering logs.

### Can I run it without the AI analysis feature?

Yes. The console ranks and explains its findings without any AI model. The
optional analysis is switched on only by storing three parameters
([runbooks/operations.md](runbooks/operations.md)).

### Why does a new copy of the repository show green workflow runs that did nothing?

The `deploy` and `fleet-audit` workflows skip every job until the repository
variable `AWS_PLAN_ROLE_ARN` is set. That is deliberate: a fork or a fresh
clone must not try to deploy.

## Troubleshooting

### Bootstrap

| Symptom | Cause | Fix |
|---|---|---|
| `no usable AWS credentials` | Not signed in to AWS | Sign in, or pass `--profile <name>` |
| `gh is not signed in` | GitHub CLI has no session | `gh auth login` |
| `cannot tell which GitHub repository this is` | The checkout has no GitHub remote `gh` recognises | `scripts/bootstrap.sh up --repo your-org/deckhead` |
| `--region ignored` | `terraform/bootstrap/terraform.tfvars` already exists | Edit `region` in that file |
| `terraform/bootstrap/backend.tf exists but backend.hcl does not, so the state bucket is not known` (ends with `nothing was changed`) | First bootstrap of a new account: the `backend.tf` came with the clone and belongs to another deployment | Delete `terraform/bootstrap/backend.tf` and run `scripts/bootstrap.sh up` again; the migrate step writes it back |
| The same message | Second checkout of a repository that is already bootstrapped: `backend.hcl` is git-ignored and did not come with it | Copy `terraform/bootstrap/backend.hcl.example` to `backend.hcl` and fill it in |
| Unsure how far it got | - | `scripts/bootstrap.sh status` |

### Core stack and the mgmt node

| Symptom | Cause | Fix |
|---|---|---|
| `no backend settings: set TF_STATE_BUCKET or create .../backend.hcl` | Bootstrap did not write the file | `scripts/bootstrap.sh backends` |
| `make mgmt-sync` says `found 0` instances | Wrong region, or the node is not running yet | `export AWS_REGION=<region>`; check the core apply finished |
| `make mgmt-sync` ends with `status Failed` | The node set itself up but listed problems, usually a certificate or the sign-in client | Read the log it printed. Fix DNS or stage 5, then run it again |
| The site answers only on port 80, or TLS fails | The certificate could not be issued | The DNS name must resolve to the node's address and port 80 must be open to the internet. Then `make mgmt-sync` |
| Every page answers 500 | The sign-in gate has no client id or secret. It fails closed on purpose | Complete stage 5 in the right region, then `make mgmt-sync` |
| Sign-in loops, or 403 after signing in | You are not in the group; or the provider sends no `groups` claim; or the stored client id is wrong | Add yourself to `deckhead-console` and `deckhead-grafana`; check the client |
| The console's Map says the country database is not installed | The pinned geolocation data is no longer online | `scripts/geo-db-pin.sh`, commit, deploy |
| `aws` fails on the node with "Unable to locate credentials" | Only root may use the node's role | `sudo aws ...` |
| `-silent` alarms in ALARM straight after the core apply | No sensor has sent anything yet | Expected until the first sensor is up |

`mgmt/README.md` has a longer table for the node itself.

### Sensors

| Symptom | Cause | Fix |
|---|---|---|
| `Sensor ids start with do- for digitalocean, li- for linode and aws- for aws` | Id prefix and provider disagree | Rename the entry before it is first applied |
| `A Linode sensor id can be at most 23 characters` | Linode limits the firewall label | Use a shorter id |
| `The region of an aws sensor must be an AWS region name` | An availability zone such as `us-east-1a` was given | Use `us-east-1` |
| `must be an x86-64 instance type` | An Arm instance type was chosen | Use an x86-64 type such as `t3.small` |
| GitHub Actions is denied creating an AWS sensor | The sensor's region is not allowed for the apply role | Add it to `sensor_regions` in `terraform/bootstrap/terraform.tfvars`, then `scripts/bootstrap.sh apply` |
| A sensor is up but nothing arrives in the console | It needs about five minutes after creation; otherwise it is not sending, or the node is not reading | [runbooks/operations.md](runbooks/operations.md), "No data from a sensor" |
| The sensor's own address appears under Sources | The console has not yet learned the address of a new or rebuilt sensor | Wait; it learns after enough different sources have reached it |
| A sensor shows `changed` on the Overview | Something on it differs from when it was built | [runbooks/operations.md](runbooks/operations.md), "A sensor's fingerprint changed". Rebuild it |
| A sensor vanished after a deployment from GitHub Actions | It was missing from `DECKHEAD_SENSORS` | Add it to the variable and deploy. Its data is still in storage |
| A sensor with a reserved address on Linode or AWS goes offline for a few minutes each week | Expected: the old server must release the address before the new one can take it | Remove `reserved_ip` if continuity matters more than a fixed address |
| DigitalOcean emails a root password for each new sensor | No SSH key is registered on the droplet | Harmless (the real SSH service is off). `digitalocean_ssh_key_ids` stops the email |

### GitHub Actions

| Symptom | Cause | Fix |
|---|---|---|
| Every job is skipped | `AWS_PLAN_ROLE_ARN` is not set | Stage 10 of the getting-started guide |
| `Preflight failed: ... missing or unusable` | A variable or secret is not set, or `DECKHEAD_SENSORS` is empty or malformed | `make ci-preflight` lists the names; set them |
| `DECKHEAD_SENSORS ... has a sensor whose provider is not digitalocean, linode or aws` | A typing error in the variable | Fix the JSON |
| The plan wants to change settings you did not touch | Actions passes only a fixed set of settings; anything else you set locally reverts to its default | See "GitHub Actions passes only these settings" in stage 10 |
| A Cloudflare token works locally and is refused in Actions | The token is restricted to your IP address | Create tokens for Actions limited by zone, not by address |
| Access denied during plan or apply | A permission is missing from the CI roles | Add it in `terraform/bootstrap/ci_policies.tf`, then `scripts/bootstrap.sh apply`. The apply role can decode the message: `aws sts decode-authorization-message --encoded-message ...` |
| The plan job is skipped on a pull request from a fork | Deliberate: forks get no secrets and no role | A maintainer pushes the branch to the main repository |
| The Monday run no longer appears | GitHub switched off scheduled workflows after a long quiet period | Re-enable the workflow on the Actions tab |
| The apply waits for ever | Nobody approved the `production` deployment | A required reviewer approves or rejects it |
| The `fleet-audit` run failed | It found a server billed but not in use, or could not look | Read its summary; [runbooks/operations.md](runbooks/operations.md), "Leftover droplets" |

### Working on the code

| Symptom | Cause | Fix |
|---|---|---|
| `check-sanitized: no site patterns` | You have no `.sanitize-patterns` file | `make sanitized` runs the generic checks without one; or create the file from `scripts/sanitize-patterns.example` |
| The sanitisation check flags an address or an account id in your change | A real-looking value in a committed file | Use `example.com`, `203.0.113.x`, `123456789012` |
| `terraform test` fails to load a module | The directory was not initialised since new tests were added | `make test-terraform`, which initialises first |
| Python tests fail on import | The two apps need separate virtual environments | [../CONTRIBUTING.md](../CONTRIBUTING.md), "Set up" |

## Where else to look

- [runbooks/operations.md](runbooks/operations.md): day-to-day procedures and
  what each alarm means.
- [runbooks/investigate-a-source.md](runbooks/investigate-a-source.md): how to
  read a source's score.
- [security.md](security.md): what an operator must never do.
- [../SECURITY.md](../SECURITY.md): reporting a weakness privately.
