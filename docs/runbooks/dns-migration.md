# Move the zone to Cloudflare

**In plain terms.** This is optional. Deckhead needs two DNS records, and you
can create them by hand at any DNS provider
([../getting-started.md](../getting-started.md), stage 4). This runbook is for
operators who want the whole DNS zone (the list of names under your domain)
managed as code on Cloudflare, so that Deckhead's records are created and
updated automatically. The risk is the usual one for a nameserver change: a
record that was missed stops resolving, which can affect mail and every other
service under the domain. The steps below compare old and new answers before
anything is switched, and the change can be reversed at the registrar. Terms
are in the [glossary](../glossary.md).

Moves the DNS zone from the registrar's nameservers to Cloudflare (free plan)
and into Terraform. About an hour of work plus waiting for the nameserver
change to take effect. Nothing here touches Deckhead's hosts.

The zone stack is applied by hand from an operator machine. It is not part of
CI and the CI roles cannot read its state.

## What you need

- A Cloudflare account, and its account id (dashboard, right-hand column).
- An API token for this work with **Zone: Edit** and **DNS: Edit** on the
  account. Delete it when the migration is finished.
- The registrar's own list of every record in the zone. This is the source
  of truth; DNS cannot list a zone.
- `terraform`, `dig`, `jq`, and the state backend from the bootstrap stack.

## 1. Capture today's records

```
scripts/dns-snapshot.sh <zone> www mail id api > /tmp/records.tfvars
```

Name every label in use (the four above are only examples). Then go through the registrar's record list line by
line and add anything the snapshot missed: mail records, verification TXT
records, CAA. Leave out the registrar's own parking or URL-forwarding
entries, and leave out Deckhead's console and grafana names, which the core
stack owns.

## 2. Create the zone and its records

```
cd terraform/stacks/zone                        # backend.hcl was written by scripts/bootstrap.sh
cp terraform.tfvars.example terraform.tfvars    # account id, zone, records from step 1
export CLOUDFLARE_API_TOKEN=...
../../../scripts/tf.sh zone init
../../../scripts/tf.sh zone apply
```

The zone is now on Cloudflare in `pending` state. Nothing has changed for
anyone resolving the zone: the registrar still points at the old nameservers.

If Cloudflare added records of its own when the zone was created (it can scan
for common names), either import them or delete them in the dashboard, so
that Terraform is the only source.

## 3. Compare before cutting over

```
make dns-compare
```

This asks the current nameservers and Cloudflare's the same question for
every managed record. `same` is what you want. `new` means a name that only
exists on Cloudflare, which is fine. Any `DIFF` must be fixed in
`terraform.tfvars` and re-applied before you go on.

## 4. Change the nameservers

```
scripts/tf.sh zone output name_servers
```

Set those two nameservers at the registrar (custom DNS). Do it at a quiet
moment. Resolvers move over as their cached NS records expire, usually within
a few hours and at most two days. Both sides answer identically during that
time, which is what step 3 established.

If the registrar had DNSSEC turned on for the zone, turn it off there first
and wait a day before changing nameservers, or validating resolvers will
reject Cloudflare's answers.

## 5. Confirm

```
scripts/tf.sh zone apply -refresh-only     # status becomes "active"
dig +short NS <zone>
```

Then check each service under the zone by name: sign in through the identity
provider, load each site, send and receive a test email. Certificates renew over http-01 as before and
need no change.

## 6. Let Deckhead manage its own records

Create a second, narrower token with **DNS: Edit** on this one zone, and a
third with **DNS: Read** for plans. Then:

- locally, set `cloudflare_zone_id` (from `scripts/tf.sh zone output zone_id`)
  in core's `terraform.tfvars` and run `make apply-core` with
  `CLOUDFLARE_API_TOKEN` exported;
- in GitHub, set the secrets listed in [first-deploy.md](first-deploy.md), step 7.

If you had already created the console and grafana records by hand, delete
them first, or import them:

```
scripts/tf.sh core import 'module.dns[0].cloudflare_dns_record.this["A/<name>"]' <zone_id>/<record_id>
```

Delete the broad token from step 2.

## If the nameservers were changed first

If the zone was added in the dashboard and is already live, do not run steps
1 to 4. Adopt what is there instead, which deletes and recreates nothing:

```
export CLOUDFLARE_API_TOKEN=...     # Zone: Read and DNS: Edit on the zone
scripts/dns-adopt.sh <zone>         # writes terraform.tfvars and imports.tf
scripts/tf.sh zone init
scripts/tf.sh zone plan             # imports and in-place updates only
scripts/tf.sh zone apply
rm terraform/stacks/zone/imports.tf
```

The plan must show no create and no destroy. In-place updates are expected:
a comment on every record, a fixed TTL where Cloudflare had "automatic", and
DNS-only on any record that was proxied. Then continue at step 6.

## Changing a record later

Edit `records` in the zone stack's `terraform.tfvars` and apply. Keep that
file somewhere safe: it is git-ignored because it holds the real names, and
the state bucket is its only other copy.

## Rolling back

Set the registrar's nameservers back to its own. The old records are still
there as long as you have not deleted them at the registrar, so leave them in
place for a couple of weeks after the cut-over.

## Rules that do not bend

- Records are DNS-only. The module has no way to proxy one, on purpose: a
  proxied sensor name would hide every visitor's address and TLS fingerprint.
- The DNS-edit token never goes on a host. It lives in the `production`
  environment's secrets and on the operator machine.
