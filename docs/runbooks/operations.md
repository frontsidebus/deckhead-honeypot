# Operations

## Add, remove or move a sensor

Edit the `sensors` map (the `DECKHEAD_SENSORS` repository variable, or
`terraform.tfvars` locally) and deploy. Ids follow `<provider>-<region>-<nn>`.
Keep the two in step: whichever is applied last decides which sensors exist.
The deploy workflow refuses an unset, malformed or empty `DECKHEAD_SENSORS`;
to take the whole fleet down, apply an empty map from an operator machine.

- Core's `sensor_ids` is derived from the same map in CI. Locally, paste the
  fleet output `core_sensor_ids_tfvars` into core's tfvars and re-apply core.
- Removing a sensor revokes it immediately: the role's trust policy lists the
  current ids.
- A removed sensor's data stays in S3 and stays searchable.
- A DigitalOcean sensor needs no `size`. When its droplet is created it gets
  the cheapest size with about 2 GB that the region offers at that moment;
  regions run out of individual sizes. `make sensors` shows what each one got.
- The size is only used when a droplet is created. A running sensor is never
  resized, whatever the region offers later or `size` is changed to. To move
  one to another size, replace it (below). Linode sensors must set `size`.

## Rebuild a sensor

Sensors are replaced, not repaired. Any change to the sensor bundle replaces
all of them on the next apply. To replace one by hand:

```
scripts/tf.sh fleet apply -replace='module.sensor_digitalocean["do-nyc3-01"].digitalocean_droplet.this'
```

Use `terraform state list` in the fleet stack for exact addresses. Treat
anything odd on a sensor as a reason to rebuild it.

A rebuilt sensor comes back with a new address. The console learns a sensor's
own address from its Suricata flows (it is not configured anywhere) so that the
sensor's own DNS, log shipping and NTP are not counted as an attacker: the
Overview's fleet table shows `outbound 24h` per sensor, and `not learned yet`
there means the address is not known yet (normal for a new sensor, not a fault). A new address needs 25 different sources to
have reached it (background scanning normally provides that soon after a
sensor goes live) and is picked up at the next ten-minute refresh; until
then the sensor's new address can appear under Sources and on the Map. The address the console learned is in the cell's
tooltip and in `GET /api/v1/fleet` (`own_addresses`): it should match
`make sensors`. Ports other than 53, 443 and 123 in that column are
connections the sensor itself opened and are worth a look in Search.
Details: `apps/console/README.md`, "A sensor's own traffic".

## Certificate renewal

Sensor certificates last 90 days and Terraform renews them 30 days early, so
the fleet must be applied at least every 60 days. A monthly scheduled run of
the deploy workflow covers this; it still waits for approval. Renewal replaces
the sensors. There is no revocation list: a replaced sensor's old certificate
remains valid until it expires, and is limited to writing under that sensor's
prefix.

## Deploy a change

Merge to `main`, read the plan summary on the workflow run, approve the
`production` environment. The job applies core, applies fleet, then tells the
mgmt node to fetch the new bundle.

Changes to mgmt user_data are ignored on purpose. To roll one out:

```
scripts/tf.sh core apply -replace='module.mgmt.aws_instance.mgmt'
```

The data volume and the Elastic IP are kept.

## Look at the mgmt node

```
aws ssm start-session --target "$(scripts/tf.sh core output -raw mgmt_instance_id)"
sudo journalctl -u deckhead-sync.service -n 200
sudo docker compose -f /srv/deckhead/compose.yaml ps
```

On the node, `aws` needs `sudo`: only root and Quickwit may reach the
instance metadata service.

## Alarms

All publish to the `deckhead-alerts` SNS topic (`alarm_email` subscribes an
address; without it, look in the CloudWatch console).

| Alarm | Means |
|---|---|
| `deckhead-raw-bucket-size` | The raw bucket is growing faster than expected: junk flooding. |
| `deckhead-raw-<type>-queue-age` | Objects arrive but Quickwit is not ingesting them. |
| `deckhead-raw-<type>-dlq-depth` | Quickwit rejected objects of that type. |
| `deckhead-raw-<type>-silent` | No object of that type has arrived from any sensor for 3 hours (cowrie, suricata) or 12 hours (decoy). The source or Vector has stopped fleet-wide. `silence_alarm_hours` in core changes the windows. |

The silence alarm counts arrivals for the whole fleet, because the queues are
per log type. One sensor going quiet while the others keep shipping does not
fire it, and neither does a source that still writes but writes nothing
useful. For one sensor, the console's Overview tab marks each sensor and log
type `stale` after 30 minutes without events; nothing pages on that.

## No data from a sensor

Work down the path.

1. Console, Overview tab: which log types are missing for that sensor.
2. S3: `aws s3 ls s3://<raw>/raw/decoy/<sensor-id>/ --recursive | tail`.
   Objects arriving means the sensor is fine and the problem is ingestion.
3. Queues: a growing `deckhead-raw-<type>-dlq` means Quickwit is rejecting
   documents; read its logs on the mgmt node.
4. No objects: the sensor is not shipping. If admin SSH is off (the default)
   rebuild it. If it keeps happening, enable `admin_cidrs` and
   `admin_ssh_public_keys` for one sensor and read
   `journalctl -u deckhead-signer` and the vector container's logs.
5. One log type missing while the others arrive: a stalled container on the
   sensor. Its watchdog restarts a silent Suricata or a Vector that stopped
   reading within about half an hour (`sensor/README.md`, "Logs, rotation
   and the watchdog"). If the gap lasts longer than that, rebuild the sensor.

## Turn on the analysis of the Overview's signals

The console lists its findings without any model. To have each explained, give it an
OpenAI-compatible endpoint (LiteLLM on walter, with a virtual key made for Deckhead):

```
scripts/put-secret.sh analyst/url        # https://<api host>/v1
scripts/put-secret.sh analyst/model      # the model name, e.g. coder
scripts/put-secret.sh analyst/api-key    # the virtual key
make mgmt-sync
```

Reload the Overview: the Signals panel says `analysing…`, then shows a headline and a reading per
finding. If it says `analysis failed`, the line under it gives the reason (an HTTP status, a
timeout, a reply that was not JSON); the endpoint must be reachable from the mgmt node on 443.
To turn it off, delete the three parameters and run `make mgmt-sync`. Give the key a budget on
the LiteLLM side. The console asks only while the Overview is open: normally one request of a
few thousand tokens every 30 minutes, and never more than one every five.

## Rotate secrets

| Secret | How |
|---|---|
| OIDC client secret | `mgmt/pocketid/bootstrap.py --rotate ...`, then `make mgmt-sync` |
| oauth2-proxy cookie secret | delete the file under `/etc/oauth2-proxy/<app>/` on the node, then `make mgmt-sync` (signs everyone out) |
| Bait seed | `terraform apply -replace=random_password.bait_seed` in core, then apply fleet. Every token changes, so earlier events no longer resolve to placements. Do this only if the seed has leaked. |
| Provider tokens | replace the GitHub secrets |
| Sensor PKI | `-replace` the CA in the fleet stack; replaces all sensors |

## Refresh the geolocation databases

The console's Map uses two DB-IP Lite databases that `mgmt/deploy.sh` downloads
by pinned month and sha256. DB-IP publishes a new build each month and keeps
only the current and the previous one online, so bump the pin about monthly:

```
scripts/geo-db-pin.sh        # downloads this month's two files, rewrites the pin in mgmt/deploy.sh
git diff mgmt/deploy.sh      # GEO_DB_MONTH and two sha256 lines, nothing else
python3 -m pytest mgmt/tests -q -p no:cacheprovider
```

Commit and deploy (below). The node fetches the new files on that deploy and
restarts the console. A stale pin does not break anything: the installed
files stay, and the deploy log carries a warning that the download failed.
Details and the licence are in `mgmt/README.md`, "Geolocation databases".

## Refresh the vendored Suricata rules

```
git -C ../agentic-attack-detections pull
make sync-rules
python3 -m pytest sensor/tests -q -p no:cacheprovider
```

Review the diff before committing: these rules run on every sensor.

## Tear down

Fleet first, then core. The raw bucket has Object Lock, so `terraform destroy`
cannot empty it until the retention period (30 days by default) has passed for
every object. Destroy everything else and leave the bucket until it can be
emptied, or remove it from state and delete it later.
