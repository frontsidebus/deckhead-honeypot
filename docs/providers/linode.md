# Linode sensors

## In plain language

Linode (now part of Akamai Cloud) rents small virtual servers, each called a
*Linode*. A Deckhead sensor on Linode is one such instance with a Linode
Cloud Firewall around it. Deckhead creates, replaces and destroys the
instances for you; nobody logs in to them.

What you need: a Linode account used for nothing else, and two API tokens
(Linode calls them personal access tokens), one read-only and one read-write.

What it costs: one instance per sensor. The default plan is `g6-standard-1`,
Linode's smallest shared plan with 2 GB of memory. As a rough estimate that
has been on the order of 10 to 15 USD a month; **check Linode's current
pricing**. A reserved IP address is billed separately.

**Read this first: the Linode module has not been applied to a real Linode
account by this project.** It passes its tests on mock providers, which prove
what the configuration asks for and not how Linode's API responds. Deploy one
Linode sensor first, watch it come up and survive one rebuild, and only then
add more. The section [Not yet proven](#not-yet-proven) lists what to watch.

Risks and limits specific to Linode:

- **A sensor with a fixed address goes dark at each rebuild.** With
  `reserved_ip = true` the sensor is unreachable for a few minutes every week
  while it is replaced. Without it, the replacement is up before the old
  instance goes.
- Reserving an IP address has to be enabled on the Linode account; it is not
  available to every account.
- A Linode sensor id can be at most 23 characters (other providers: 32).

## Set up

### 1. Create the tokens

In Cloud Manager: your profile, API Tokens, Create a Personal Access Token.
Give each an expiry date.

| Token | Where it goes | Access |
|---|---|---|
| Read-only | GitHub repository secret `LINODE_TOKEN_READ`. Used by plans and by the daily audit. | Read Only on Linodes, Firewalls and IPs. |
| Read-write | GitHub `production` environment secret `LINODE_TOKEN`; exported as `LINODE_TOKEN` for a deploy by hand | Read/Write on Linodes, Firewalls and IPs. The provider also polls the account's event feed while it waits for an instance, so add Read Only on Events. |

Everything else stays at No Access. These follow from what the module
manages (`linode_instance`, `linode_firewall`, `linode_reserved_ip`). They
have not been checked against a real account: if a call is refused, the error
names what is missing; add that and nothing wider.

### 2. Add a sensor

In `terraform/stacks/fleet/terraform.tfvars` and in `DECKHEAD_SENSORS`:

```hcl
sensors = {
  "li-us-east-01" = { provider = "linode", region = "us-east" }
}
```

- The id starts with `li-`, ends in two digits and is **at most 23
  characters**. The firewall is labelled `deckhead-<sensor id>` and Linode
  caps that label at 32.
- `region` is a Linode region id such as `us-east`, `eu-central`, `ap-south`.
- `size` is optional and is a Linode plan id. Left out, it is
  `g6-standard-1`.
- `reserved_ip = true` keeps the address across rebuilds, at the price of a
  few dark minutes per rebuild.

### 3. Deploy

By hand:

```
export LINODE_TOKEN=...     # the read-write token
make plan-fleet
make apply-fleet
make sensors
```

Or merge to `main` and approve the run on the `production` environment.

## How it works

`terraform/modules/sensor-linode` creates, per sensor:

| Resource | Notes |
|---|---|
| `linode_firewall.this` | Labelled `deckhead-<id>`, tagged `deckhead`. Inbound and outbound policy are both DROP. Inbound: the eleven honeypot ports and ICMP. Outbound: tcp/443, tcp and udp 53, udp 123, and tcp/80 to `169.254.169.254` only. It is kept across rebuilds. |
| `random_password.root` | Linode's API insists on a root password when deploying an image. This one is 48 random characters, is never output, and nobody needs it: first boot locks the root account and password logins are off. It does sit in Terraform state. |
| `random_id.generation` | Six hex characters that change with everything that replaces the instance: the rebuild token, the user data, the region, the image. |
| `linode_instance.this[0]` | The sensor, without a reserved IP. Label `<sensor id>-<generation>`, for example `li-us-east-01-3fa9c1`. |
| `linode_instance.fixed[0]`, `linode_reserved_ip.this[0]` | The sensor, with `reserved_ip = true`. Label is the bare sensor id. |
| `terraform_data.rebuild`, `terraform_data.user_data_hash` | Hold the rebuild token and a hash of the user data, so that a change to either replaces the instance. |

Each instance is created with `firewall_id`, so it never has an address
without rules. Image `linode/ubuntu24.04`, tags `deckhead` and
`deckhead-sensor-<id>`, local disk encryption on, backups off, no private IP.
User data is delivered through Linode's Metadata service.

**Why the label has a suffix.** Linode labels are unique per account. A
rebuild creates the new instance while the old one still exists, so the two
cannot share a label. The audit therefore reads the sensor from the
`deckhead-sensor-<id>` tag, not from the label.

**Why a reserved IP changes the rebuild.** On Linode a reserved address is
the instance's primary address and is given at creation. A new instance
cannot have it until the old one has let go. Terraform cannot switch
`create_before_destroy` on a variable, so the module has two instance
resources: `this` (new first) and `fixed` (old destroyed first). The module's
`replacement_order` output says which applies to a sensor.

**Size.** `g6-standard-1` unless `size` is set. Linode offers its shared
plans in every region, so nothing is looked up. A running instance is never
resized (`ignore_changes = [type]`).

To replace one sensor by hand, replace its generation; the instance follows:

```
scripts/tf.sh fleet apply -replace='module.sensor_linode["li-us-east-01"].random_id.generation'
```

Replacing `linode_instance.this[0]` directly asks for a label that is still
in use, and fails. For a sensor with a reserved IP:

```
scripts/tf.sh fleet apply -replace='module.sensor_linode["li-us-east-01"].linode_instance.fixed[0]'
```

## Upgrading an existing Linode sensor to this version

Earlier versions had one instance resource without a count.

- A sensor **without** a reserved IP is not replaced. Its state address moves
  to `linode_instance.this[0]` through a `moved` block, and its label and
  tags are updated in place.
- A sensor **with** `reserved_ip = true` is replaced once, because it moves
  to the new `linode_instance.fixed` resource, which Terraform plans as a
  destroy and a create. The create can race the destroy for the address and
  the label, so the first apply may fail; the deploy workflow's follow-up
  step (or a second `make apply-fleet`) finishes it.

Read the plan before approving it.

## Limits

- Sensor id at most 23 characters.
- `reserved_ip` needs IP reservation enabled on the account, and makes each
  rebuild destroy-first.
- Local disk encryption is not available in every Linode region. The module
  asks for it by default (`disk_encryption = true`); the fleet stack does not
  expose the switch, so a region without it needs a one-line change to the
  module call in your copy.
- The daily audit reads one page of 500 instances tagged `deckhead`.
- The firewall describes IPv4 only.

## Not yet proven

None of this has run against a real Linode account. Most likely to need a fix:

- That one Cloud Firewall can be attached, through `firewall_id`, to the old
  and the new instance at once during a rebuild.
- That a change of label or tags is an in-place update at the provider.
- Accounts whose default is Linode's newer interface model may refuse an
  instance-level `firewall_id`. That would fail closed: the create is
  refused, and no instance exists without a firewall.
- The API shapes the audit relies on: the tag filter on
  `GET /v4/linode/instances`, and `GET /v4/networking/reserved/ips`. If the
  second is wrong the audit prints "reserved Linode addresses could not be
  listed" and carries on. The instance list is filtered by tag a second time
  in the script, in case the API ignores the filter.
- First boot on Linode's Ubuntu 24.04 image: the Docker install and the
  handling of the SSH service.

If you deploy to Linode, please report what you had to change.

## When it fails

| Symptom | Cause | What to do |
|---|---|---|
| Plan fails: "A Linode sensor id can be at most 23 characters" | The id is too long for the firewall label. | Shorten the id. |
| Apply fails on a label already in use | An instance was replaced directly. | Replace `random_id.generation` instead (above). |
| Apply fails reserving an address | IP reservation is not enabled for the account. | Ask Linode support, or set `reserved_ip = false`. |
| Apply fails on disk encryption | The region does not support it. | Use another region, or see Limits. |
| `fleet-audit` reports `LEFTOVER` | An apply failed between creating the new instance and destroying the old. | `scripts/tf.sh fleet apply -target=module.sensor_linode` |
| `fleet-audit` reports `UNKNOWN` | An instance tagged `deckhead` that no configured sensor owns. | Destroy it in Cloud Manager. |
| Preflight says `LINODE_TOKEN_READ` or `LINODE_TOKEN` is missing | The fleet has a Linode sensor and the secret is not set. | Set it as described above. |

Code: `terraform/modules/sensor-linode/`. Tests:
`terraform/stacks/fleet/tests/linode.tftest.hcl`, `firewalls.tftest.hcl`,
`rebuild.tftest.hcl`, `parity.tftest.hcl`. Comparison with the other
providers: [README.md](README.md).
