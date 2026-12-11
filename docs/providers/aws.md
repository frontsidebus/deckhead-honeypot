# AWS sensors

## In plain language

A Deckhead sensor on Amazon Web Services is one EC2 virtual server (an
*instance*) in a small private network of its own, with a firewall (a
*security group*) around it. Deckhead creates, replaces and destroys the
instances for you; nobody logs in to them.

What makes AWS different from the other two providers:

- **No extra account and no API token.** Every deployment already has an AWS
  account for the management side. AWS sensors are created with the same
  credentials.
- **The sensor is in the same AWS account as your evidence.** On DigitalOcean
  or Linode a sensor is in another company's cloud. On AWS the separation is
  made by design instead: the sensor has a network of its own with no route
  to the management network, and it is given no AWS identity at all. It signs
  in with the same limited certificate as every other sensor, which can add
  log files and nothing else. Whether that is enough is a decision for your
  security lead; [../security.md](../security.md) sets out the reasoning.

What it costs: per sensor, one `t3.small` instance (the default), a 30 GB
encrypted disk, one public IPv4 address, and data transfer out. As a rough
estimate this has been on the order of 20 to 25 USD a month in a United
States region; **check current AWS pricing for your region**. The instance is
set so that heavy load slows it down instead of adding charges (CPU credits
`standard`). An Elastic IP (`reserved_ip = true`) is billed as a public
address like any other, and keeps being billed if it is ever left unattached.

**Read this first: the AWS sensor modules have not been applied to a real AWS
account by this project.** They pass their tests on mock providers, which
prove what the configuration asks for and not how EC2 or IAM respond. Expect
the first real deployment to need a fix, most likely to a CI permission.
Deploy one AWS sensor first. [Not yet proven](#not-yet-proven) lists what to
watch.

What a manager must decide:

| Decision | Notes |
|---|---|
| Is a sensor in the evidence account acceptable? | If not, use DigitalOcean or Linode sensors only. |
| Which AWS regions | A region other than the one the management side is in needs a one-time, hand-applied permission change (step 1). |
| Fixed address or not | With `reserved_ip = true` the sensor is unreachable for a few minutes at each weekly rebuild. |

## Set up

### 1. Allow the region (only for regions other than the core region)

The role CI deploys with may create AWS sensors only in the region of the
bootstrap stack (the *core region*, `us-east-1` by default) and in the
regions listed in `sensor_regions`. To put a sensor anywhere else, edit
`terraform/bootstrap/terraform.tfvars`:

```hcl
sensor_regions = ["eu-central-1"]
```

and apply the bootstrap stack by hand, with administrator credentials:

```
scripts/bootstrap.sh apply
```

Do this **before** the deploy that adds the sensor, or that deploy is denied.
`scripts/ci-preflight.sh` prints a note when a sensor is outside the core
region, but it cannot check that this step was done.

The region must also be enabled for the AWS account (the opt-in regions are
off by default).

**Existing installations:** the permissions for AWS sensors are in a managed
policy, `deckhead-gha-apply-sensors`, that older bootstrap applies did not
create. Run `scripts/bootstrap.sh apply` once before your first AWS sensor,
even for the core region. The plan should show one policy and one attachment
to add and nothing to change or destroy.

A deployment by hand with administrator credentials does not need this step;
it applies to the CI role only.

### 2. Add a sensor

In `terraform/stacks/fleet/terraform.tfvars` and in `DECKHEAD_SENSORS`:

```hcl
sensors = {
  "aws-us-east-1-01" = { provider = "aws", region = "us-east-1" }
}
```

- The id starts with `aws-`, ends in two digits and is at most 32 characters.
- `region` is an AWS region name. An availability zone such as `us-east-1a`
  is refused.
- `size` is optional and is an EC2 instance type. Left out, it is `t3.small`.
  It must be an x86-64 type: Arm (Graviton) types such as `t4g.small` are
  refused, because the image and the pinned signing helper are x86-64 builds.
- `reserved_ip = true` gives the sensor an Elastic IP that survives rebuilds.

No secret, token or GitHub variable is needed.

### 3. Deploy

By hand, with your AWS credentials in the environment:

```
make plan-fleet
make apply-fleet
make sensors
```

Or merge to `main` and approve the run on the `production` environment.

### Optional: the address range

Each region's sensor network uses `10.90.0.0/24` by default. If that clashes
with something in your account, set `aws_sensor_vpc_cidr` in the fleet stack
before creating the first AWS sensor. It must be inside `10.0.0.0/8`.
**Changing it later replaces the network and every AWS sensor.**

## How it works

### The network: `terraform/modules/sensor-aws-network`

One per AWS region that has a sensor (`module.aws_sensor_network["<region>"]`),
shared by that region's sensors:

| Resource | Notes |
|---|---|
| `aws_vpc.sensors` | Name `deckhead-sensors`. Not the management node's VPC. |
| `aws_internet_gateway.sensors` | The only way in or out. |
| `aws_subnet.public` | One subnet covering the whole range. Its availability zone is the first one, by name, that offers every instance type the region's sensors use. The zone is fixed once the subnet exists. |
| `aws_route_table.public` and its association | One route: everything to the internet gateway. |

There is no peering, no transit gateway and no VPC endpoint, and the module's
test fails if one is added. Sensors of one region share the network because
an account gets five VPCs per region by default; each sensor still has its
own security group.

Left out on purpose: VPC flow logs (Suricata on every sensor already records
each flow) and IPv6.

### The sensor: `terraform/modules/sensor-aws`

| Resource | Notes |
|---|---|
| `aws_security_group.this` | Named `deckhead-<id>`. Created with no inline rules, which removes the allow-all outbound rule AWS adds by default. Kept across rebuilds. |
| `aws_vpc_security_group_ingress_rule.honeypot`, `.icmp`, `.admin` | The eleven honeypot ports and ICMP from anywhere; the admin port from `admin_cidrs` only, when set. |
| `aws_vpc_security_group_egress_rule.this` | tcp/443, tcp and udp 53, udp 123. |
| `data.aws_ami.ubuntu[0]` | Canonical's newest Ubuntu 24.04 x86-64 image in the region, found by name and by owner id `099720109477`. The owner filter is what makes this safe: anyone can publish an image under any name. |
| `aws_instance.this[0]` | The sensor, without an Elastic IP. |
| `aws_network_interface.fixed[0]`, `aws_eip.this[0]`, `aws_instance.fixed[0]` | The sensor, with `reserved_ip = true`. The interface holds the Elastic IP and is kept across rebuilds. |
| `terraform_data.rebuild`, `terraform_data.user_data_hash` | Hold the rebuild token and a hash of the user data. |

Settings on every instance:

- **No instance profile, no IAM role, no key pair.** The sensor has no AWS
  identity of its own that an intruder could pick up.
- **Instance metadata service** on (cloud-init reads the user data from it;
  an instance launched with it off never runs its first-boot script), but
  IMDSv2 only, hop limit 1, no IPv6 endpoint, instance tags off.
- **Root volume** gp3, 30 GB, encrypted, deleted with the instance.
- **CPU credits** `standard` on burstable types, meaning a type whose name
  is `t` followed by a digit (`t2`, `t3`, `t3a`).
- Detailed monitoring off.
- Tags `Name = <id>` and `deckhead-sensor = <id>`, plus the provider default
  tags `Project = deckhead`, `ManagedBy = terraform`, `Stack = fleet`.
- A running instance is never resized and never moved to a newer image
  (`ignore_changes` on `instance_type` and `ami`). The next rebuild picks up
  a new image.

**Regions without a second provider.** Every resource in the two modules
names its own `region`, a feature of version 6 of the AWS provider. So one
`aws` provider configuration serves any number of regions, and removing a
region's last sensor destroys its network where it is.

**Rebuild.** Without an Elastic IP the instance is `create_before_destroy`:
the new one is up before the old one goes. With one, the old instance is
destroyed first, because the network interface that holds the address can be
attached to only one instance. Moving an Elastic IP onto an already-running
new instance was rejected: it would take away the address the instance
booted with in the middle of its first-boot downloads.

To replace one sensor by hand:

```
scripts/tf.sh fleet apply -replace='module.sensor_aws["aws-us-east-1-01"].aws_instance.this[0]'
```

or, for a sensor with an Elastic IP, `.aws_instance.fixed[0]`.

### First boot

AWS user data is the common sensor user data plus one extra file,
`/usr/local/sbin/deckhead-aws-first-boot`
(`terraform/modules/sensor-cloudinit/templates/deckhead-aws-first-boot.sh`).
cloud-init runs it instead of `deckhead-fetch`, and it ends by calling
`deckhead-fetch`. It does two things only EC2 needs:

1. **Public address.** An EC2 instance sees only its private address; the
   internet gateway translates. The sensor's setup script takes "the address
   attackers reach" from the network interface and puts it in canary URLs and
   the decoy's certificate. So the wrapper asks the metadata service for the
   public address and adds it to the interface as a /32 for as long as setup
   runs, then removes it. If the metadata service gives no public address,
   first boot stops.
2. **Systems Manager agent.** Ubuntu's EC2 image ships it. With no instance
   profile it has nothing to register with, unless the account has Default
   Host Management Configuration turned on, in which case it would give the
   account a shell on the sensor. The wrapper disables and masks it. Leave
   that account setting off.

This lives in cloud-init and not in the sensor bundle on purpose: a bundle
change would have replaced every running sensor on every provider.

### CI permissions

`terraform/bootstrap/ci_policies.tf`, policy `deckhead-gha-apply-sensors`.
It allows creating, deleting and modifying network interfaces and
`ModifyInstanceCreditSpecification` on resources tagged `Project = deckhead`,
and repeats the tag-on-create and launch statements for each sensor region.
It contains no IAM action: creating a sensor needs no `iam:PassRole`, because
a sensor has no role. The read-only plan role already had `ec2:Describe*`.

### The daily audit

`scripts/fleet-audit.sh` uses `aws ec2 describe-instances` and
`describe-addresses`, filtered on `Project = deckhead` and the
`deckhead-sensor` tag. It looks in the region of every configured AWS sensor,
in `AWS_REGION`, and in any region named in `DECKHEAD_AWS_REGIONS`. In the
workflow it takes a short-lived session of the read-only plan role through
OIDC. By hand:

```
AWS_PROFILE=<a read-only profile> \
  DECKHEAD_SENSORS="$(gh variable list --json name,value -q '.[] | select(.name=="DECKHEAD_SENSORS") | .value')" \
  make fleet-audit
```

When you remove the last AWS sensor from a region that is not the core
region, add that region to the `DECKHEAD_AWS_REGIONS` repository variable for
a while, or the audit will not look there for leftovers.

## Limits

- x86-64 instance types only.
- The CI role works only in bootstrap's `region` plus `sensor_regions`.
- One VPC per region with a sensor, against a default quota of five VPCs per
  region.
- The subnet's availability zone is chosen once. A later sensor with an
  instance type that zone does not offer fails at launch; EC2 says what is
  missing.
- To move a sensor to another region: remove it, apply, add it with a new id.
- No rule for the metadata address in the security group (security groups do
  not filter it); the host firewall limits it to root.
- IPv4 only.
- The console's map knows 29 AWS regions. A sensor elsewhere works but shows
  no position.
- Canonical's image is looked up, not pinned. To hold sensors on one exact
  image, set `ami_id` on the module call in your copy.

## Not yet proven

Nothing here has run against a real AWS account. Most likely to need a fix
on the first real apply:

- **The CI apply role's permissions**: creating a tagged network interface,
  launching an instance on a pre-made interface, associating an Elastic IP
  with an unattached interface, and the per-resource `region` argument
  together with the region-scoped statements. A denied call can be decoded
  with `aws sts decode-authorization-message`; add the missing action to
  `ci_policies.tf` and apply bootstrap by hand.
- **The first-boot wrapper** on a real Ubuntu 24.04 EC2 image: that the /32
  makes the setup script pick the public address, has no side effect on
  routing or Docker's port publishing while present, and is left alone by
  `systemd-networkd` for the few minutes it exists.
- That an Elastic IP associated with an unattached interface is the
  instance's public address from first boot.
- The image name pattern
  `ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*`. If it
  matches nothing the plan fails with a clear error.
- The name of the Systems Manager agent's systemd unit. If it differs the
  mask does nothing (see [../security.md](../security.md)).
- That the origin tripwire sees an AWS sensor's sign-in from its public
  address, as it does for other providers.
- That provider default tags reach network interfaces, Elastic IPs and
  security group rules, which the tag-scoped permissions depend on.
- The audit against the real `aws` CLI.

If you deploy to AWS, please report what you had to change.

## When it fails

| Symptom | Cause | What to do |
|---|---|---|
| Apply denied (`UnauthorizedOperation`) creating a sensor | The region is not in `sensor_regions`, bootstrap was not re-applied, or a permission is missing. | Step 1. Decode the message to see which action. |
| Plan fails: "must be an x86-64 instance type" | An Arm type was given. | Choose an x86-64 type. |
| Plan fails: "must be an AWS region name" | An availability zone or a typo. | Use the region name. |
| Plan fails finding the image | The name pattern matches nothing in that region. | Set `ami_id`, or correct `ami_name_pattern`, on the module call. |
| Instance launches but the sensor never reports | First boot stopped. | Read the instance's console output in the EC2 console ("Get system log"). `deckhead-aws-first-boot` and `deckhead-fetch` print why they stopped. |
| `fleet-audit` reports `LEFTOVER` | An apply failed between creating the new instance and destroying the old. | `scripts/tf.sh fleet apply -target=module.sensor_aws` |
| `fleet-audit` reports `UNKNOWN` | An instance tagged for Deckhead that no configured sensor owns. | Terminate it in the EC2 console. |
| `fleet-audit` exits 2 with an AWS sensor configured | It had no AWS session: a manual run from a branch other than `main`, or the plan role's trust. | Run it from `main`. |

Code: `terraform/modules/sensor-aws/`, `terraform/modules/sensor-aws-network/`,
`terraform/modules/sensor-cloudinit/templates/deckhead-aws-first-boot.sh`.
Tests: `terraform/stacks/fleet/tests/aws.tftest.hcl`, `aws_network.tftest.hcl`,
`aws_fleet.tftest.hcl`, `parity.tftest.hcl`, `cloudinit.tftest.hcl`;
`terraform/bootstrap/tests/security.tftest.hcl`;
`scripts/tests/test_fleet_audit.py`. Comparison with the other providers:
[README.md](README.md).
