# mgmt/ - the management node

Everything that runs on the Deckhead management and telemetry node: one EC2 instance
(Ubuntu 24.04, reached only through SSM) that indexes what the sensors wrote to S3 and serves
two web apps to a handful of operators. Sensors have no network path to it; S3 is the only
hand-off. The edge pattern is nginx `auth_request` + one oauth2-proxy
instance, one OIDC client and one Pocket ID group per app, certbot http-01 with one ECDSA
cert per name.

```
Internet --443--> nginx
  CONSOLE_HOST   console     127.0.0.1:3300  behind oauth2-proxy@console (127.0.0.1:4180, CONSOLE_GROUP)
  GRAFANA_HOST   Grafana     127.0.0.1:3000  behind oauth2-proxy@grafana (127.0.0.1:4181, GRAFANA_GROUP)
  unknown Host   444 (:80) / TLS handshake rejected (:443)

loopback only, never proxied:
  Quickwit 127.0.0.1:7280 (REST; gRPC 7281)   index + metastore in s3://INDEX_BUCKET, SQS file sources
  Prometheus 127.0.0.1:9090, node-exporter 127.0.0.1:9100
```

All containers use host networking bound to 127.0.0.1 (the IMDS hop limit is 1, so only a
host-network process can use the instance profile). Only Quickwit needs those credentials;
an nftables rule refuses the metadata address to every other uid.

## Layout

| Repo path | Installed as | Notes |
|---|---|---|
| `deploy.sh` | - | the whole thing, idempotent; run by `deckhead-sync` |
| `lib/render.sh` | - | `envsubst` with an explicit variable list (`scripts/render.sh` is a shim to it) |
| `compose.yaml.tmpl` | `/srv/deckhead/compose.yaml` | quickwit, console (built from `/opt/deckhead`), grafana, prometheus, node-exporter |
| - (downloaded) | `/var/lib/deckhead/geo/dbip-{country,asn}-lite.mmdb` | DB-IP Lite databases for the console's traffic map; pinned in `deploy.sh`, mounted read-only at `/opt/deckhead/geo` |
| `quickwit/quickwit.yaml.tmpl` | `/srv/deckhead/quickwit/quickwit.yaml` | single node, S3 metastore and index root |
| `quickwit/indexes/deckhead-*.yaml` | `/srv/deckhead/quickwit/indexes/` (copy for review) | applied over the REST API by `quickwit/apply.sh` |
| `quickwit/sources/sqs-*.yaml.tmpl` | `/srv/deckhead/quickwit/sources/` (copy for review) | SQS file source per index; created when absent, never updated automatically |
| `quickwit/apply.sh` | - | create/update indexes and sources; state in `/var/lib/deckhead/quickwit-applied/` |
| `prometheus/prometheus.yml.tmpl`, `prometheus/rules/` | `/srv/deckhead/prometheus/` | scrapes itself, node-exporter, Quickwit, Grafana; alert rules |
| `grafana/provisioning/` | `/srv/deckhead/grafana/provisioning/` | Prometheus (default) and three Quickwit data sources, "Deckhead overview" dashboard |
| `grafana/build_overview.py` | - | generates the dashboard JSON (`--check` in tests) |
| `nginx/nginx.conf`, `nginx/conf.d/deckhead-http.conf` | `/etc/nginx/` | Ubuntu layout; `server_tokens off`, TLS 1.2+, timeouts, websocket map |
| `nginx/snippets/{proxy,tls}-common.conf` | `/etc/nginx/snippets/` | proxy headers; ciphers, HSTS and the other security headers |
| `nginx/sites-available/00-default` | `/etc/nginx/sites-available/00-default` | catch-all, needs no cert |
| `nginx/sites-available/{10-console,20-grafana}.tmpl` | `/etc/nginx/sites-available/` | linked into `sites-enabled/` once the cert exists |
| `nginx/bootstrap/*-acme.tmpl` | `/etc/nginx/sites-available/*-acme` | ACME-only port-80 stub a site is linked to until its cert exists |
| `letsencrypt/renewal-hooks/deploy/reload-nginx.sh` | `/var/lib/deckhead/letsencrypt/renewal-hooks/deploy/` | `/etc/letsencrypt` is a symlink to `/var/lib/deckhead/letsencrypt` |
| `scripts/certs.sh` | - | certbot issuance, one ECDSA cert per name |
| `oauth2-proxy/oauth2-proxy.cfg.tmpl` | `/etc/oauth2-proxy/{console,grafana}/oauth2-proxy.cfg` (root:oauth2-proxy 0640) | one template, rendered per instance; no secrets in it |
| `oauth2-proxy/oauth2-proxy@.service` | `/etc/systemd/system/oauth2-proxy@.service` | hardened template unit; secrets via `LoadCredential=` |
| `systemd/imds-guard.nft`, `systemd/deckhead-imds-guard.service` | `/etc/deckhead/imds-guard.nft`, `/etc/systemd/system/` | metadata service for root and Quickwit (uid 10002) only |
| `pocketid/bootstrap.py` | - (operator workstation) | groups, OIDC clients, client id + secret into SSM |
| `tests/` | - | offline pytest; `tests/quickwit_validate.py` is the live index check (docker) |

`*.tmpl` files are rendered with `envsubst` and an **explicit** variable list, so nginx's
`$host`, Prometheus' `{{ $labels.x }}` and compose's `$$` survive.

### mgmt.env keys used

Written by user_data and refreshed by `deckhead-sync` (ARCHITECTURE.md 7), plain `KEY=value`:
`AWS_REGION RAW_BUCKET INDEX_BUCKET ARTIFACTS_BUCKET SQS_URL_COWRIE SQS_URL_DECOY
SQS_URL_SURICATA CONSOLE_HOST GRAFANA_HOST ID_HOST LETSENCRYPT_EMAIL CONSOLE_GROUP
GRAFANA_GROUP SENSOR_IDS`. All required except `SENSOR_IDS` (empty until the fleet exists).
Every value is format-checked before it is rendered into a config file.

Optional, with defaults: `RETENTION_DAYS` (180), `NO_INGEST_MINUTES` (60),
`GRAFANA_DEFAULT_ROLE` (`Viewer`; or `Editor`), `QUICKWIT_MEM_LIMIT` (`2g`),
`QUICKWIT_SPLIT_STORE_MAX` (`10G`), `QUICKWIT_SPLIT_CACHE_MAX` (`5G`).

## Health data for the console

The console container has no AWS credentials: the IMDS guard keeps the
instance role from every container except Quickwit. Two things it shows can
only be read with that role, so the host reads them. `deckhead-health.timer`
runs `scripts/health.py` every two minutes, as root, and it writes
`/var/lib/deckhead/health/health.json`, which the console mounts read-only:

- the state of every Deckhead CloudWatch alarm, asked for by name (the role
  may describe alarms named `deckhead-*` and no others);
- each sensor's latest fingerprint report, `raw/health/<sensor id>/latest.json`
  in the raw bucket (`sensor/README.md`, "The fingerprint report").

A read that fails is recorded as failed for that part and the file is still
written, so the console can tell "fine" from "nobody has looked". Reasons go
to `journalctl -u deckhead-health`. The console marks the data stale after 10
minutes.

## Secrets

No secret is in the repo, in the bundle, in user_data or in a world-readable rendered file.
Values are never printed and never passed as process arguments.

| Name | Path | Mode | Source |
|---|---|---|---|
| OIDC client id (per app) | `/etc/oauth2-proxy/<app>/client-id` | root 0600 | SSM `/deckhead/oauth2/<app>/client-id` (written by `pocketid/bootstrap.py`); not a secret, rendered into the cfg |
| OIDC client secret (per app) | `/etc/oauth2-proxy/<app>/client-secret` | root 0600 | SSM `/deckhead/oauth2/<app>/client-secret` (bootstrap, or `scripts/put-secret.sh`) |
| oauth2-proxy cookie secret (per app) | `/etc/oauth2-proxy/<app>/cookie-secret` | root 0600 | generated on the host: 32 random bytes, URL-safe base64; never overwritten |
| bait seed | `/etc/deckhead/secrets/bait-seed`, `/etc/deckhead/secrets/console.env` | root 0600 | SSM `/deckhead/bait-seed` (Terraform's random value); the env file hands it to the console container |
| Grafana admin password | `/etc/deckhead/secrets/grafana-admin-password` | 472:472 0400, in a root 0700 directory | generated on the host; never overwritten. Break-glass only (see Troubleshooting) |
| TLS keys | `/var/lib/deckhead/letsencrypt/live/<name>/privkey.pem` | certbot | issued by `scripts/certs.sh` |

Each deploy re-reads the SSM parameters with the instance role and rewrites a file only when
the value changed (then restarts what reads it), so rotation is: write the parameter, run
`scripts/mgmt-sync.sh`. A parameter that cannot be read leaves the existing file alone.
oauth2-proxy never reads the secret files directly: systemd's `LoadCredential=` hands the
unprivileged `oauth2-proxy` user a private copy under `%d`.

## Pocket ID clients and groups

| Site | Client id | Group | Gate |
|---|---|---|---|
| `CONSOLE_HOST` | `deckhead-console` | `CONSOLE_GROUP` (`deckhead-console`) | `oauth2-proxy@console`, 127.0.0.1:4180 |
| `GRAFANA_HOST` | `deckhead-grafana` | `GRAFANA_GROUP` (`deckhead-grafana`) | `oauth2-proxy@grafana`, 127.0.0.1:4181 |

Both clients are confidential with PKCE (`code_challenge_method=S256`), callback
`https://<site>/oauth2/callback`, and restricted to their one group; oauth2-proxy checks the
group again (`allowed_groups`). Each app has its own host-only cookie (`__Host-deckhead_<app>`),
so a session for one site never opens the other.

`pocketid/bootstrap.py` creates all of it. It runs on an operator machine with operator AWS
credentials (the instance role can read `/deckhead/*` but not write it) and needs a Pocket ID
API key, obtained with the temporary `STATIC_API_KEY` procedure on the Pocket ID host:

```bash
# on the Pocket ID host. The paths are examples: use the env file and compose file of your
# own Pocket ID installation.
K=$(openssl rand -hex 32)
echo "STATIC_API_KEY=$K" | sudo tee -a /srv/pocket-id/pocket-id.env >/dev/null
sudo docker compose -f /srv/pocket-id/compose.yaml up -d pocket-id

# on the workstation: paste the key (no echo); it is read from the environment, never argv
read -rs POCKETID_API_KEY && export POCKETID_API_KEY
python3 mgmt/pocketid/bootstrap.py --id-host id.example.test \
    --console-host console.example.test --grafana-host grafana.example.test --print-only   # read the plan
python3 mgmt/pocketid/bootstrap.py --id-host id.example.test \
    --console-host console.example.test --grafana-host grafana.example.test
unset POCKETID_API_KEY

# on the Pocket ID host: ALWAYS remove the key again
sudo sed -i '/^STATIC_API_KEY=/d' /srv/pocket-id/pocket-id.env
sudo docker compose -f /srv/pocket-id/compose.yaml up -d pocket-id; unset K
```

It is idempotent: existing groups, clients and client-secret parameters are kept (`--rotate`
issues new secrets). Then add people to the groups in Pocket ID. Grafana signs a user up on
first visit with the role `GRAFANA_DEFAULT_ROLE`; the Grafana login is the OIDC subject and the
email is shown as the display name only.

## Pinned versions

| What | Version | Pin |
|---|---|---|
| oauth2-proxy | v7.15.6 (`oauth2-proxy-v7.15.6.linux-amd64.tar.gz`) | tarball sha256 `91b3e86d…72fb1f0`, binary sha256 `cbaad42f…2072fb2` (both in `deploy.sh`; from the release's `-sha256sum.txt` files) |
| Quickwit | `quickwit/quickwit:0.9.3` | `sha256:7c3f5061…c420bd` |
| Grafana | `grafana/grafana:13.3.1` | `sha256:0615ec4f…5c13cf` |
| Quickwit datasource plugin | `quickwit-quickwit-datasource` 0.6.3 | zip sha256 `0d5b7ef8…7bdd18f` (in `deploy.sh`) |
| DB-IP Lite, IP to Country and IP to ASN (MMDB) | month 2026-11 | `.mmdb.gz` sha256 `75fe4300…e4cf9758` (country) and `36a8c451…fc0f928` (ASN), in `deploy.sh`; see "Geolocation databases" |
| Prometheus | `prom/prometheus:v3.16.0` | `sha256:e0498764…dd0f06` |
| node-exporter | `prom/node-exporter:v1.13.1` | `sha256:7296504d…e16dfe` |
| distro packages | Ubuntu 24.04 apt, not pinned | nginx, certbot, docker.io, docker-compose-v2 (user_data); gettext-base and nftables (installed by `deploy.sh` if missing) |

The full digests are in `compose.yaml.tmpl`. The Grafana plugin is not installed with
`GF_PLUGINS_PREINSTALL_SYNC`: `deploy.sh` downloads the pinned zip, verifies its sha256 and
unpacks it into a root-owned directory that Grafana mounts read-only, so Grafana fetches
nothing at run time. The plugin is not signed by Grafana, hence
`GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS` for that one id.

## Geolocation databases

The console's traffic map places source addresses with two free databases from DB-IP: "IP to
Country Lite" and "IP to ASN Lite", in MMDB format. They are not in the repo or the bundle.
`deploy.sh` downloads `https://download.db-ip.com/free/dbip-{country,asn}-lite-<month>.mmdb.gz`
over HTTPS (the node's egress allows tcp/443), checks each file against the sha256 pinned next
to `GEO_DB_MONTH`, unpacks it and renames it into `/var/lib/deckhead/geo/`, which the console
mounts read-only. A file whose pin is already installed is not fetched again. The console reads
the files once at start, so it is restarted when one changed.

This download is the one optional step of the deploy. If a file cannot be fetched, does not
match its pin or cannot be unpacked, the deploy prints a warning and carries on with exit code
0: a database that is already installed stays in place, and without one the console runs and
its map says that it has no data.

**DB-IP keeps only the current and the previous month online** (checked 2026-11-23: 2026-11
and 2026-10 answer, 2026-08 and older are 404). A pinned month therefore stops being
downloadable after about two months. Nothing breaks on a node that has the files: they are on
the data volume and survive instance replacement. A new data volume would get no database until
the pin is bumped. Bump it monthly, or at least before relying on a fresh volume:

```bash
scripts/geo-db-pin.sh             # current UTC month: downloads both files, rewrites the three pin lines
scripts/geo-db-pin.sh 2026-12     # or a named month
git diff mgmt/deploy.sh && python3 -m pytest mgmt/tests -q -p no:cacheprovider
```

then commit and deploy as usual. `--check` verifies the pin against a fresh download without
changing anything; `--dir DIR` uses files that are already on disk. To install a month that is
no longer online from a copy you kept, put the two `.mmdb.gz` files in a directory on the node
and run `sudo DECKHEAD_DOWNLOAD_DIR=<dir> bash /opt/deckhead/mgmt/deploy.sh`; the pin is checked
all the same. The sha256 is of the `.mmdb.gz`; the sha1 of the unpacked 2026-11 files matches the
SHA1SUM on DB-IP's download pages.

Licence: DB-IP Lite is CC BY 4.0 and requires a link back to db-ip.com on pages that show its
results. The console's map carries "IP Geolocation by DB-IP" with that link; the data itself is
never redistributed from this repo.

## Deploy

Normal path: Terraform uploads a new bundle and updates `/deckhead/mgmt/bundle`; then

```bash
scripts/mgmt-sync.sh            # finds the instance (Name=deckhead-mgmt, Project=deckhead), starts
                                # deckhead-sync.service through SSM, prints the journal tail
```

`deckhead-sync` swaps `/opt/deckhead` and runs `/opt/deckhead/mgmt/deploy.sh --env
/etc/deckhead/mgmt.env`, which runs, in order:

1. render the templates into a private build dir;
2. directories on the data volume, SSM parameters into root-only files, host-generated secrets;
3. the IMDS guard (nftables);
4. oauth2-proxy: system user, verified binary, one config per app, the template unit (an
   instance is started only once its client id and secret exist);
5. nginx base config, then per site: no cert yet -> `sites-enabled/SITE` points at the
   ACME-only stub, nginx is reloaded, `scripts/certs.sh` issues the cert
   (`certbot certonly --webroot ... --key-type ecdsa --keep-until-expiring`), the link is
   swapped to the full site. A failed issuance (DNS not there yet) leaves that site on its
   stub and the deploy goes on; the next run tries again;
6. the compose stack: files to `/srv/deckhead`, the verified Grafana plugin, the verified
   DB-IP Lite databases (optional: a failure is a warning), `docker compose build console`,
   `up -d`; services whose bind-mounted config changed are restarted, and the console is
   recreated for every new bundle (its label carries the bundle sha256);
7. Quickwit: wait for readiness, then `quickwit/apply.sh` creates missing indexes and SQS
   sources and updates indexes whose config changed;
8. a verify pass (units, loopback probes, certs, unexpected listeners).

Exit code 0: converged. 3: converged, with problems listed at the end (for example the Pocket
ID bootstrap has not been run yet, or a cert could not be issued); the unit then shows as
failed. 1: stopped.

First deploy of a new environment: apply Terraform (the node comes up and deploys itself; the
sites answer 500 because the auth gate has no client yet), point DNS at the Elastic IP, run
`pocketid/bootstrap.py`, then `scripts/mgmt-sync.sh`.

By hand, in an SSM session:

```bash
sudo bash /opt/deckhead/mgmt/deploy.sh --dry-run     # diffs, changes nothing
sudo bash /opt/deckhead/mgmt/deploy.sh
sudo bash /opt/deckhead/mgmt/deploy.sh --no-start    # files only: no restarts, certs, builds or index changes
sudo bash /opt/deckhead/mgmt/deploy.sh --staging-certs   # rehearse against the Let's Encrypt staging CA
```

## Verify

```
sudo nginx -t && systemctl is-active nginx oauth2-proxy@console oauth2-proxy@grafana deckhead-imds-guard
sudo docker compose -f /srv/deckhead/compose.yaml ps          # five services, all healthy
ss -ltn                                                       # only :80 and :443 beyond 127.0.0.1
ls -l /etc/nginx/sites-enabled/                               # 00-default, 10-console, 20-grafana (not *-acme)
curl -s 127.0.0.1:7280/health/readyz                          # true
curl -s 127.0.0.1:7280/api/v1/indexes | jq -r '.[].index_config.index_id'    # deckhead-cowrie, -decoy, -suricata
curl -s 127.0.0.1:7280/api/v1/indexes/deckhead-decoy | jq -r '.sources[].source_id'   # ... sqs-decoy
curl -s 127.0.0.1:7280/api/v1/deckhead-decoy/search -d '{"query":"*","max_hits":1}' -H 'content-type: application/json' | jq .num_hits
curl -s 127.0.0.1:9090/api/v1/alerts | jq '.data.alerts[] | {a: .labels.alertname, s: .state}'
sudo certbot certificates; sudo certbot renew --dry-run       # every cert Key Type: ECDSA, paths under /var/lib/deckhead
sudo nft list table inet deckhead_imds                        # the reject rules, with counters
sudo -u nobody curl -s -m 3 http://169.254.169.254/latest/meta-data/ ; echo $?   # refused (7)
# from outside:
curl -s https://CONSOLE_HOST/api/anything                     # {"error":"unauthorized"}
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' https://CONSOLE_HOST/   # 302 -> ID_HOST/authorize?client_id=deckhead-console...
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' https://GRAFANA_HOST/   # 302 -> ID_HOST/authorize?client_id=deckhead-grafana...
curl -s -o /dev/null -w '%{http_code}\n' -k https://<elastic ip>/                 # 000 (handshake rejected)
```

Offline tests and the live index check, from the repo:

```
python3 -m pytest mgmt/tests scripts/tests -q -p no:cacheprovider    # needs pytest, pyyaml
python3 mgmt/tests/quickwit_validate.py                              # needs docker; starts and removes a Quickwit
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Site answers 500 on every page | its oauth2-proxy instance is not running: no client id/secret in SSM yet, or the unit failed | `systemctl status oauth2-proxy@<app>`; run `pocketid/bootstrap.py`, then `scripts/mgmt-sync.sh`. Fail-closed by design |
| Login loops back to the sign-in, or 403 after Pocket ID | the user is not in the app's group, or the client id in SSM is not the one Pocket ID has | add the user to the group; `curl -s https://ID_HOST/api/oidc/clients/deckhead-<app>/meta` must be 200 |
| Site only answers on port 80 / TLS fails | still on the ACME stub: certbot could not validate | DNS A record -> Elastic IP, port 80 open; `sudo bash /opt/deckhead/mgmt/deploy.sh` |
| `nginx -t failed; restored /etc/nginx` | a bad render or a hand edit | the previous tree is back and still serving; fix the template, deploy again |
| deploy says `source ... create failed` | the instance role cannot reach the queue, or the queue URL is wrong | check `SQS_URL_*` and the role policy (`sqs:ReceiveMessage`, `DeleteMessage`, `GetQueueAttributes`, `ChangeMessageVisibility`; `s3:GetObject` on the raw bucket); deploy again |
| deploy says `source ... config differs ... NOT updated` | the rendered source config changed (new queue URL) | changing a source's params can drop its checkpoints; review, then run the printed `curl -XPUT` |
| `NoIngest` firing for one index | a hop is broken for that log type | DLQ depth for `deckhead-raw-<type>-dlq`; `docker logs deckhead-quickwit-1 2>&1 | grep -i sqs`; objects under `raw/<type>/` |
| `RejectedDocuments` firing | an event no longer fits an explicit mapping (a string where a number is mapped) | find it in the Quickwit log (`doc_mapper_error`); fix the emitter or the mapping in `quickwit/indexes/` |
| Quickwit panels empty, Prometheus panels fine | the Quickwit datasource plugin did not load (after a Grafana bump) | `docker logs deckhead-grafana-1 2>&1 | grep -i quickwit`; pin a plugin release that supports the Grafana version |
| `aws ...` fails with "Unable to locate credentials" in an SSM session | the IMDS guard: only root and Quickwit may use the instance role | `sudo aws ...` |
| Need Grafana admin | login form is off; admins are not created through the proxy | on the node: `sudo curl -s -u "admin:$(sudo cat /etc/deckhead/secrets/grafana-admin-password)" http://127.0.0.1:3000/api/...` (basic auth works on loopback only; nginx strips `Authorization`) |
| The console's Map says the country database is not installed | the pinned DB-IP month is no longer online, or the download failed | `journalctl -u deckhead-sync \| grep -i db-ip`; `scripts/geo-db-pin.sh`, commit, deploy ("Geolocation databases") |
| Quickwit restarts with OOM | `QUICKWIT_MEM_LIMIT` too small for the search load | raise it (and the instance size) in the env parameter, sync |

## Rollback

- Whole bundle: `deckhead-sync` keeps the previous tree at `/opt/deckhead.prev`. Point
  `/deckhead/mgmt/bundle` back at the previous bundle (revert the commit, apply) and run
  `scripts/mgmt-sync.sh`; or, in an emergency, `sudo bash /opt/deckhead.prev/mgmt/deploy.sh`
  (the next sync re-applies the published bundle).
- nginx: each live deploy first snapshots `/etc/nginx` to
  `/var/backups/deckhead/nginx-<ts>.tar.gz` (ten are kept); `tar -C / -xzf <that>`, then
  `nginx -t && systemctl reload nginx`.
- A site: `rm /etc/nginx/sites-enabled/<site> && systemctl reload nginx` takes it off the
  internet; `systemctl disable --now oauth2-proxy@<app>` turns it into 500s (no data leaks).
- Index config: `quickwit/apply.sh` only ever creates or `PUT`s. To go back, restore the
  previous YAML and deploy; splits written meanwhile keep the mapping they were written with.
  Nothing here deletes an index or a source.
- Quickwit / Grafana / Prometheus image: change the tag and digest in `compose.yaml.tmpl`
  back and deploy. Index data and the metastore are in S3 and are not touched by a rollback.

## Deliberately not captured

- The EC2 instance, its role and security group, the data volume, `mgmt.env`, `deckhead-sync`
  and the host packages: `terraform/modules/mgmt`.
- The SQS queues, bucket notifications and the buckets: `terraform/modules/logging`.
- Pocket ID itself, and who is in which group.
- Alert delivery: there is no Alertmanager. Alerts show in Prometheus (`/alerts`) and in
  Grafana (Alerting > Alert rules).
- Host firewall: the security group is the gate (80 and 443 in); nothing but nginx listens
  beyond loopback, and deploy's verify step warns if that ever changes.
- Grafana's database (`/var/lib/deckhead/grafana`) is not backed up: dashboards and data
  sources are provisioned from this directory.
