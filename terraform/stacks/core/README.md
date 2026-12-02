# core stack

The AWS side of Deckhead: where events land, how they reach Quickwit, and the
mgmt node that serves the console and Grafana. Apply `terraform/bootstrap`
first. The fleet stack reads this stack's outputs through
`terraform_remote_state` (state key `core/terraform.tfstate`).

## What it creates

`modules/logging`

| Resource | Name | Notes |
|---|---|---|
| Raw bucket | `deckhead-raw-<account_id>` | Versioned, **Object Lock** with default GOVERNANCE retention (`raw_lock_days`), STANDARD_IA at 30 days, expiry at `raw_retention_days`, access-logged. |
| Index bucket | `deckhead-index-<account_id>` | Quickwit index and metastore. Unversioned by default. |
| Artifacts bucket | `deckhead-artifacts-<account_id>` | `sensor/` and `mgmt/` bundles. Versioned, access-logged. |
| Access log bucket | `deckhead-access-logs-<account_id>` | 90-day expiry. |
| SQS | `deckhead-raw-{cowrie,decoy,suricata}` and `-dlq` | Fed by S3 notifications on `raw/<log_type>/*.json.gz`. Only the raw bucket may send. 5 receives, then DLQ. |
| SNS + alarms | `deckhead-alerts` | Raw bucket size; per queue: DLQ depth, oldest-message age, and nothing arriving (`-silent`, fleet-wide per log type). |

All buckets: public access blocked, TLS only, default encryption.

`modules/mgmt`

| Resource | Notes |
|---|---|
| VPC, one public subnet, security group | Ingress 80/443 only. Egress 80, 443, DNS to the VPC resolver, NTP. Flow logs on by default. |
| EC2 `deckhead-mgmt` | Ubuntu 24.04, IMDSv2 only (hop limit 1), no key pair, SSM only, encrypted volumes, Elastic IP. |
| Data volume | 40 GiB, mounted at `/var/lib/deckhead`. Outlives the instance. |
| Instance role `deckhead-mgmt` | Reads raw events, the ingest queues, its bundle and `/deckhead/*` parameters; writes only the index bucket. |
| SSM `/deckhead/mgmt/env` | The contents of `/etc/deckhead/mgmt.env`, refreshed onto the node by every `deckhead-sync`. |

This stack itself

| Resource | Notes |
|---|---|
| `mgmt/bundle-<sha256>.zip` in the artifacts bucket | `mgmt/`, `apps/console/`, `lib/`, `detections/`, built reproducibly by `scripts/build_bundle.py` (needs `python3`). |
| SSM `/deckhead/mgmt/bundle` | `{"key","sha256"}` pointer the node deploys from. |
| SSM `/deckhead/bait-seed` | SecureString, random. **Also stored in Terraform state** and exported as the sensitive `bait_seed` output for the fleet stack. |

## Variables

| Name | Default | |
|---|---|---|
| `zone` | required | DNS zone for the public hostnames. Never commit the real one. |
| `id_host` | required | Hostname of the existing Pocket ID issuer. |
| `letsencrypt_email` | required | |
| `console_label` / `grafana_label` | `deckhead` / `deckhead-grafana` | Hosts are `<label>.<zone>`. |
| `console_group` / `grafana_group` | `deckhead-console` / `deckhead-grafana` | Pocket ID groups. |
| `sensor_ids` | `[]` | The fleet's sensor ids; keep in step with the fleet stack. |
| `raw_lock_days` | `30` | Object Lock retention. |
| `raw_retention_days` | `365` | |
| `raw_size_alarm_gb` | `50` | |
| `alarm_email` | `null` | Null or empty: no subscription. Otherwise it must be confirmed from the mailbox. |
| `silence_alarm_hours` | `null` | Hours with no new objects before a log type's alarm fires. Null is cowrie 3, decoy 12, suricata 3; `{}` turns the alarms off. |
| `instance_type` | `t3.medium` | x86_64 only. |
| `data_volume_gb` | `40` | |
| `web_ingress_cidrs` | `["0.0.0.0/0"]` | Let's Encrypt http-01 needs port 80 open. |
| `enable_flow_logs` | `true` | |
| `region` | `us-east-1` | |

## Apply

```sh
cp backend.hcl.example backend.hcl             # from `terraform -chdir=../../bootstrap output backend_config`
cp terraform.tfvars.example terraform.tfvars   # zone, id_host, letsencrypt_email
terraform init -backend-config=backend.hcl
terraform plan -out tfplan
terraform apply tfplan
```

Then:

1. Create the records in `terraform output dns_records` in your DNS zone.
2. Put the OAuth client ids and secrets in SSM (`scripts/put-secret.sh`).
3. Deploy: the node runs `deckhead-sync` on first boot and waits up to ten
   minutes for the bundle pointer. To run it again (this is also what CD does
   after an apply that changed the bundle):

```sh
aws ssm send-command \
  --document-name AWS-RunShellScript \
  --instance-ids "$(terraform output -raw mgmt_instance_id)" \
  --parameters 'commands=["systemctl start deckhead-sync.service"]'
```

A new bundle or a changed `sensor_ids` never replaces the instance; both reach
the node through SSM parameters on the next sync. A change to the instance's
`user_data` is deliberately ignored; to roll one out, replace the instance on
purpose (the data volume is kept):

```sh
terraform apply -replace='module.mgmt.aws_instance.mgmt'
```

## Verify

```sh
terraform test                                  # mock provider + fixture bundle; needs python3, no credentials
terraform plan                                  # expect no changes

RAW=$(terraform output -raw raw_bucket_name)
aws s3api get-object-lock-configuration --bucket "$RAW"
aws s3api get-bucket-notification-configuration --bucket "$RAW"
aws ssm get-parameter --name /deckhead/mgmt/bundle --query Parameter.Value --output text

ID=$(terraform output -raw mgmt_instance_id)
aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$ID" --query 'InstanceInformationList[0].PingStatus'
aws ssm start-session --target "$ID"            # then: journalctl -u deckhead-sync; cat /var/log/deckhead-bootstrap.log
```

End to end: put a gzipped NDJSON object at
`raw/decoy/<sensor_id>/date=YYYY-MM-DD/<name>.json.gz`, then check that the
`deckhead-raw-decoy` queue receives a message and that it does not end up in
the DLQ.

## Rollback

- Bad bundle: revert the commit, apply (the pointer moves back to the old
  sha256; the object is re-uploaded under its old key), run `deckhead-sync`.
  On the node the previous tree is also kept at `/opt/deckhead.prev`.
- Bad infrastructure change: revert and apply. Check the plan for anything
  that replaces the raw bucket, the data volume or the bait seed first.

## Destroy cautions

- **Object Lock.** The raw bucket was created with Object Lock and that can
  never be turned off. Every object version is undeletable for `raw_lock_days`
  after it was written unless the caller has `s3:BypassGovernanceRetention`
  and asks for the bypass explicitly; neither CI role, the mgmt node nor any
  sensor has it. `terraform destroy` will therefore fail on the raw bucket
  while it holds anything. That is the intended behaviour. To remove it you
  either wait out the retention and empty every version, or an account admin
  deletes the versions with `--bypass-governance-retention`.
- Lowering `raw_lock_days` only affects objects written afterwards.
- The bucket names are fixed by the account id, so a destroyed bucket cannot be
  re-created until S3 releases the name, and anything that forces a
  replacement of the raw bucket will fail rather than lose data.
- The data volume holds the Let's Encrypt account and certificates. Destroying
  it (or changing its availability zone) takes a final snapshot, but a fresh
  volume re-issues every certificate and can hit Let's Encrypt rate limits.
- Rotating or destroying the bait seed changes every bait token; tokens already
  served can no longer be attributed.
- The index bucket is disposable: Quickwit can re-index from the raw bucket.
