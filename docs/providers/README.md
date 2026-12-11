# Sensor providers

## In plain language

A *sensor* is one small rented server that runs the honeypots. Deckhead can
rent sensors from three cloud providers: **DigitalOcean**, **Linode** (Akamai
Cloud) and **Amazon Web Services (AWS)**. A fleet can mix all three, and every
sensor behaves the same way whichever provider it is on: the same decoys, the
same firewall rules, the same weekly rebuild, the same write-only path for its
logs.

The *management side* (log storage, search and the console) always runs on
AWS, whichever providers host the sensors. So every deployment needs an AWS
account; DigitalOcean and Linode accounts are needed only if you put sensors
there.

Why offer a choice:

- **Coverage.** Attack traffic differs by network and by region. Sensors on
  several providers see more of it.
- **Separation.** A DigitalOcean or Linode sensor is in a different company's
  cloud from your evidence. An AWS sensor is in the same AWS account as the
  evidence, kept apart by network and identity controls instead of by an
  account boundary. See [../security.md](../security.md).
- **Convenience.** An AWS sensor needs no extra account and no API token.

What a manager must decide:

| Decision | Notes |
|---|---|
| Which providers, how many sensors, which regions | Each sensor is billed by its provider for as long as it exists. Start with one or two. |
| Whether a sensor keeps a fixed address (`reserved_ip`) | Costs a little more. Useful when you want to study one address over months. Without it a sensor gets a new address at each weekly rebuild. |
| Whether each provider permits honeypots | Read the provider's acceptable-use policy first. |

How well each has been proven:

| Provider | Status |
|---|---|
| DigitalOcean | The module the existing fleet was built with. |
| Linode | Passes its tests on mock providers. **Not yet applied to a real Linode account by this project.** |
| AWS | Passes its tests on mock providers. **Not yet applied to a real AWS account by this project.** Expect to fix a permission or a first-boot detail on the first real deployment; [aws.md](aws.md) lists the likely places. |

Cost: every sensor needs a machine with about 2 GB of memory. As a rough
guide only, such a machine has cost in the region of 10 to 20 USD a month on
DigitalOcean, 10 to 15 on Linode and 20 to 25 on AWS. With no size set, a
DigitalOcean sensor takes the cheapest 2 GB size the region has, up to a
ceiling of 30 USD a month. **This is an estimate, not a quote.**
Prices change and differ by region; check each provider's current price list.
A reserved address, and on AWS the root disk and data transfer, are billed in
addition.

Per-provider setup, tokens and limits:

- [digitalocean.md](digitalocean.md)
- [linode.md](linode.md)
- [aws.md](aws.md)

The rest of this page is the comparison engineers need.

## What is the same on every provider

All of this is asserted by `scripts/tests/test_provider_lists.py` and
`terraform/stacks/fleet/tests/parity.tftest.hcl`.

- One entry in the `sensors` map per sensor
  ([../configuration.md](../configuration.md#the-sensor-map)).
- Ubuntu 24.04, x86-64, about 2 GB of memory.
- The same user data from `terraform/modules/sensor-cloudinit`, and the same
  sensor bundle. (AWS adds one small wrapper script.)
- Inbound: the eleven honeypot TCP ports (22, 23, 80, 443, 2375, 3000, 8000,
  8080, 8787, 8888, 11434) and ICMP, from anywhere. IPv4 only.
- Outbound: tcp/443, DNS (tcp and udp 53) and NTP (udp 123). Nothing else.
- The firewall exists before the instance has an address.
- Identity: an X.509 certificate through IAM Roles Anywhere. No provider
  gives a sensor any identity of its own.
- No administrative access unless `admin_cidrs` is set, and then the same
  `deckadmin` user and port on every provider.
- A running sensor is never resized.
- Replaced when its user data or the rebuild token changes.

## Feature matrix

| | DigitalOcean | Linode | AWS |
|---|---|---|---|
| `provider` value | `digitalocean` | `linode` | `aws` |
| Sensor id prefix | `do-` | `li-` | `aws-` |
| Sensor id length | up to 32 | up to 23 | up to 32 |
| `region` is | region slug (`nyc3`) | region id (`us-east`) | region name (`us-east-1`) |
| Terraform module | `sensor-digitalocean` | `sensor-linode` | `sensor-aws` and `sensor-aws-network` |
| Credentials to deploy | API token | API token | The AWS credentials already in use. No token. |
| GitHub secrets | `DIGITALOCEAN_TOKEN_READ`, `DIGITALOCEAN_TOKEN` | `LINODE_TOKEN_READ`, `LINODE_TOKEN` | none |
| One-time setup beyond the token | none | none | Only for a region other than the core region: add it to `sensor_regions` in `terraform/bootstrap` and apply bootstrap by hand |
| Default size when `size` is left out | The cheapest size with at least 2 GB that the region offers when the droplet is created, asked from the API at plan time | `g6-standard-1` | `t3.small` |
| Size restrictions | any droplet slug | any plan id | x86-64 instance types only |
| Firewall | DigitalOcean cloud firewall, selects the droplet by tag | Linode Cloud Firewall, inbound and outbound policy DROP, attached at creation | Security group per sensor, with no default egress rule |
| Outbound tcp/80 to the metadata address | allowed (cloud-init needs it) | allowed (cloud-init needs it) | not a rule: a security group does not filter that address |
| Network | provider default | provider default | A VPC per region with a sensor, one public subnet, an internet gateway and nothing else |
| Root access at creation | Optional `digitalocean_ssh_key_ids`, only to stop the root-password email; root is locked at first boot | A random 48-character root password that is never output (it is in Terraform state); root is locked at first boot | None: no key pair |
| Disk encryption | not offered by the droplet resource | on by default (`disk_encryption`) | on (gp3, account default EBS key) |
| Instance metadata service | provider default; host firewall allows it to root only | provider default; host firewall allows it to root only | IMDSv2 required, hop limit 1; host firewall allows it to root only |
| Rebuild, without `reserved_ip` | new first, then old destroyed | new first, then old destroyed | new first, then old destroyed |
| Rebuild, with `reserved_ip` | new first; the reserved IP is then pointed at the new droplet | **old destroyed first: dark for a few minutes** | **old destroyed first: dark for a few minutes** |
| What `reserved_ip` is | A reserved IP object assigned to the droplet. Outbound traffic still comes from the droplet's own address. | A reserved IPv4 that is the instance's primary address, so outbound comes from it too. The account needs IP reservation enabled. | An Elastic IP on a network interface that is kept across rebuilds. It is the instance's only public address. |
| Instance name | sensor id | `<sensor id>-<6 hex>`; bare sensor id with `reserved_ip` | `Name` tag = sensor id |
| Tags the audit reads | `deckhead`, `deckhead-sensor-<id>` | `deckhead`, `deckhead-sensor-<id>` | `Project = deckhead`, `deckhead-sensor = <id>` |
| Replace one sensor by hand | `-replace='module.sensor_digitalocean["<id>"].digitalocean_droplet.this'` | `-replace='module.sensor_linode["<id>"].random_id.generation'` (with `reserved_ip`: `.linode_instance.fixed[0]`) | `-replace='module.sensor_aws["<id>"].aws_instance.this[0]'` (with `reserved_ip`: `.aws_instance.fixed[0]`) |
| Daily audit | droplets by tag; counts unassigned reserved IPs in the whole account (they carry no tag) | instances by tag; counts unassigned reserved IPs tagged `deckhead` | EC2 instances by tag in each sensor's region, the core region and `DECKHEAD_AWS_REGIONS`; counts idle Elastic IPs tagged for Deckhead |
| Position on the console's map | from a table of DigitalOcean regions | from a table of Linode regions | from a table of 29 AWS regions; another region shows no position |
| Tested against a real account | yes | no (mock providers) | no (mock providers) |

The "replace by hand" commands are arguments to
`scripts/tf.sh fleet apply`. For example:

```
scripts/tf.sh fleet apply -replace='module.sensor_linode["li-us-east-01"].random_id.generation'
```

## Tokens at a glance

Each token-based provider needs two tokens when the fleet is deployed by CI:
a read-only one for plans and the daily audit, and a read-write one that only
the approved apply job can see.

| Provider | Read-only token | Read-write token |
|---|---|---|
| DigitalOcean | GitHub repository secret `DIGITALOCEAN_TOKEN_READ` | `production` environment secret `DIGITALOCEAN_TOKEN` |
| Linode | repository secret `LINODE_TOKEN_READ` | `production` environment secret `LINODE_TOKEN` |
| AWS | none: the plan role (`AWS_PLAN_ROLE_ARN`) through OIDC | none: the apply role (`AWS_APPLY_ROLE_ARN`) through OIDC |

By hand, export `DIGITALOCEAN_TOKEN` and `LINODE_TOKEN` for the providers in
use before `make plan-fleet` or `make apply-fleet`. A provider with no sensor
in the map makes no API call, so its token can be left unset.

The scopes each token needs are on the provider's page. They were worked out
from the resources each module manages; the providers name and group their
scopes themselves and change them from time to time. If a call is refused,
the error names the missing permission: add that one, not a broader token.

## Adding or removing a sensor

1. Add or remove the entry in `terraform/stacks/fleet/terraform.tfvars`
   **and** in the `DECKHEAD_SENSORS` repository variable.
2. Deploy the fleet (`make apply-fleet`, or merge and approve).
3. Bring the core stack's `sensor_ids` in step, so that the console knows the
   new id. CI does this by itself from `DECKHEAD_SENSORS`. By hand: paste
   `terraform output -raw core_sensor_ids_tfvars` (run in the fleet stack)
   into the core stack's `terraform.tfvars`, then
   `make apply-core && make mgmt-sync`.

To move a sensor to another region, remove it, apply, and add it again with a
new id. [../runbooks/operations.md](../runbooks/operations.md) has the
day-to-day procedures.

## Adding a provider

A fourth provider is named in several places that cannot import one another.
The checklist is in [`CONTRIBUTING.md`](../../CONTRIBUTING.md), "A new sensor
provider". In short: a `module "sensor_<provider>"` in the fleet stack with
the common outputs, the `sensors` validations, `sensor_provider` in
`sensor-cloudinit`, `scripts/ci-preflight.sh`, an `audit_<provider>` function
in `scripts/fleet-audit.sh`, and the console's map table.
`scripts/tests/test_provider_lists.py` fails until they agree.
