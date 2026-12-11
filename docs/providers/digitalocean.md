# DigitalOcean sensors

## In plain language

DigitalOcean rents small virtual servers that it calls *droplets*. A Deckhead
sensor on DigitalOcean is one droplet with a DigitalOcean firewall around it.
Deckhead creates, replaces and destroys the droplets for you; nobody logs in
to them.

What you need: a DigitalOcean account (ideally a team or project used for
nothing else) and two API tokens, one that can only read and one that can
also create and destroy droplets.

What it costs: one droplet per sensor, billed by DigitalOcean for as long as
it exists. When you do not name a size, Deckhead asks DigitalOcean which sizes
the region offers at that moment and takes the cheapest one with at least
2 GB of memory. As a rough estimate that has been on the order of 10 to 20 USD
a month per sensor; **check DigitalOcean's current pricing**. A reserved IP is
free while assigned to a droplet under DigitalOcean's pricing at the time of
writing and billed while unassigned; check that too.

Risks specific to DigitalOcean:

- If no SSH key id is configured, DigitalOcean emails a one-time root
  password for each new droplet to the account owner. The password is useless
  (the root account is locked and the SSH service is masked at first boot),
  but the email is noise every week. `digitalocean_ssh_key_ids` stops it.
- Regions run out of individual sizes. Leaving `size` out avoids a failed
  deploy when yesterday's size is sold out today.
- The droplet's disk is not encrypted by this module; the droplet resource
  offers no such setting. A sensor stores nothing of value, and its logs are
  shipped within about a minute.

This is the provider the project's own fleet runs on.

## Set up

### 1. Create the tokens

In the DigitalOcean control panel: API, Tokens, Generate New Token. Give
each an expiry date.

| Token | Where it goes | Scopes |
|---|---|---|
| Read-only | GitHub repository secret `DIGITALOCEAN_TOKEN_READ` | Read access to: droplets, firewalls, tags, reserved IPs, sizes, regions, SSH keys, actions. The simplest choice is DigitalOcean's "Read Only" token. |
| Read-write | GitHub `production` environment secret `DIGITALOCEAN_TOKEN`; exported as `DIGITALOCEAN_TOKEN` for a deploy by hand | Create, read, update and delete on droplets, firewalls, tags and reserved IPs; read on sizes, regions, SSH keys and actions. |

These lists follow from what the module manages (`digitalocean_droplet`,
`digitalocean_firewall`, `digitalocean_tag`, `digitalocean_reserved_ip`,
`digitalocean_reserved_ip_assignment`, and the `digitalocean_sizes` data
source). DigitalOcean names its custom scopes itself; if an apply is refused,
the error names the scope to add. A full-access token also works but is more
than the job needs.

The read-write token must be a secret of the `production` environment, not of
the repository, so that only an approved apply job can see it.

### 2. Optional: stop the root-password emails

Upload any SSH public key to the DigitalOcean account (Settings, Security)
and put its numeric id or fingerprint in the fleet stack:

```hcl
digitalocean_ssh_key_ids = ["12345678"]
```

The key grants no access. The SSH service on a sensor is masked unless admin
SSH is configured. Note that CI does not pass this variable; a fleet deployed
only by CI uses the default (empty) unless you add
`TF_VAR_digitalocean_ssh_key_ids` to `deploy.yml` in your copy.

### 3. Add a sensor

In `terraform/stacks/fleet/terraform.tfvars` and in `DECKHEAD_SENSORS`:

```hcl
sensors = {
  "do-nyc3-01" = { provider = "digitalocean", region = "nyc3" }
}
```

- The id starts with `do-`, ends in two digits and is at most 32 characters.
- `region` is a DigitalOcean region slug: three letters and a digit, such as
  `nyc3`, `fra1`, `sgp1`.
- `size` is optional. Set it (for example `size = "s-1vcpu-2gb"`) only to
  insist on one size.
- `reserved_ip = true` keeps the address across rebuilds.

### 4. Deploy

By hand:

```
export DIGITALOCEAN_TOKEN=...   # the read-write token
make plan-fleet
make apply-fleet
make sensors                    # id, provider, address, size
```

Or merge to `main` and approve the run on the `production` environment.

A sensor takes about five minutes to boot, build the decoy and start
shipping. From outside: `curl -s http://<sensor address>/robots.txt`, then
look for the request in the console a couple of minutes later.

## How it works

`terraform/modules/sensor-digitalocean` creates, per sensor:

| Resource | Notes |
|---|---|
| `digitalocean_tag.sensor` | `deckhead-sensor-<id>`. The firewall selects the droplet by this tag. |
| `digitalocean_firewall.this` | Named `deckhead-<id>`. DigitalOcean firewalls drop whatever no rule allows, in both directions. Inbound: the eleven honeypot ports and ICMP. Outbound: tcp/443, tcp and udp 53, udp 123, and tcp/80 to `169.254.169.254` only (cloud-init reads its user data there). |
| `digitalocean_droplet.this` | Named after the sensor id, image `ubuntu-24-04-x64`, tags `deckhead` and `deckhead-sensor-<id>`. Backups, monitoring and the droplet agent are off: the agents are installed over plain HTTP, which the egress rules block, and they would mark the host as a DigitalOcean machine. IPv6 is off. |
| `digitalocean_reserved_ip.this`, `digitalocean_reserved_ip_assignment.this` | Only with `reserved_ip = true`. |
| `terraform_data.rebuild` | Holds the rebuild token. |

The droplet depends on the firewall, so the rules are in place before the
droplet has an address, and also while two droplets exist during a rebuild.

**Size.** With `size` unset, the `digitalocean_sizes` data source is asked at
plan time, and the cheapest available size in the region with at least
2048 MB that costs at most 30 USD a month (by DigitalOcean's listed price)
is taken. If nothing fits, the plan warns and falls back to `s-1vcpu-2gb`;
running sensors are unaffected. A running droplet is never resized
(`ignore_changes = [size]`).

**Rebuild.** The droplet is `create_before_destroy`. A new rebuild token or
new user data creates the new droplet first and destroys the old one at the
end of the same apply, so the sensor id is never dark. A reserved IP is
re-pointed at the new droplet.

**Reserved IP.** It is a separate object pointed at the droplet. Attackers
reach the reserved address; the droplet's own outbound connections (log
shipping) still come from the droplet's own address, which is the one the
origin tripwire is given.

To replace one sensor by hand:

```
scripts/tf.sh fleet apply -replace='module.sensor_digitalocean["do-nyc3-01"].digitalocean_droplet.this'
```

## Limits

- A DigitalOcean account has a droplet limit; a rebuild briefly needs two
  droplets per sensor.
- The daily audit reads one page of 200 droplets tagged `deckhead`.
- DigitalOcean reserved IPs carry no tag, so the audit's note about
  unassigned reserved IPs counts every one in the account, Deckhead's or not.
- `region` must match `^[a-z]{3}[0-9]$`.
- The firewall describes IPv4 only.

## When it fails

| Symptom | Cause | What to do |
|---|---|---|
| Plan warns "no droplet size with 2048 MB ... is available" | The region has no fitting size right now. | Wait, set `size`, or use another region. Running sensors are unaffected. |
| Apply fails with a size or capacity error | The chosen size sold out between plan and apply. | Apply again. |
| `fleet-audit` reports `LEFTOVER` | An apply failed between creating the new droplet and destroying the old. | `scripts/tf.sh fleet apply -target=module.sensor_digitalocean` |
| `fleet-audit` reports `UNKNOWN` | A droplet tagged `deckhead` that no configured sensor owns. | Destroy it in the DigitalOcean control panel. |
| Preflight says `DIGITALOCEAN_TOKEN_READ` or `DIGITALOCEAN_TOKEN` is missing | The fleet has a DigitalOcean sensor and the secret is not set. | Set it as described above. |
| Sensor never reports | First boot stopped. | [../components/sensors.md](../components/sensors.md), "How it fails". |

Code: `terraform/modules/sensor-digitalocean/`. Tests:
`terraform/stacks/fleet/tests/firewalls.tftest.hcl`, `sizes.tftest.hcl`,
`rebuild.tftest.hcl`, `parity.tftest.hcl`. Comparison with the other
providers: [README.md](README.md).
