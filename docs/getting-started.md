# Deploy now: from nothing to a working Deckhead

This guide takes a new maintainer from an empty AWS account to a console that
shows real events from a first sensor. It is meant to be followed top to
bottom without opening another file. Terms in *italics* the first time they
appear are explained in the [glossary](glossary.md).

## Summary for managers

**What you are setting up.** Deckhead is a *honeypot* fleet: a few cheap cloud
servers ("*sensors*") that pretend to be vulnerable systems, record everything
that attackers do to them, and send the recordings to storage in your AWS
account. A small server in that AWS account (the "*mgmt node*", short for
management node) makes the recordings searchable and serves a web *console*
that only people you approve can sign in to. The console ranks visitors by how
much they behave like an AI agent instead of a person or a simple script.
[overview.md](overview.md) explains the purpose, the risks and the decisions
in more depth.

**What you need to provide.**

| Item | Why | Who usually arranges it |
|---|---|---|
| An AWS account used for nothing else | Holds the recordings, the mgmt node and the deployment roles | Cloud administrator |
| A domain name (a DNS zone) you control | The console needs a web address and a TLS certificate | Whoever manages your DNS |
| An account with at least one sensor provider: DigitalOcean, Linode or AWS | Runs the sensors | Cloud administrator |
| A GitHub repository of your own, holding a copy of this code | Automatic, reviewed deployments | DevOps engineer |
| A sign-in service (an *OIDC* identity provider) that can put people in groups | Decides who may open the console. Deckhead does not include one | Identity administrator |
| One or two engineers for about half a day | To follow this guide | DevOps and security engineering |

**What it costs.** These are rough estimates, not quotes, made from list
prices as the authors remember them. Check each provider's current pricing
before you commit.

| Part | Assumption | Rough monthly cost (USD) |
|---|---|---|
| Management side on AWS | One `t3.medium` server running all month, 40 GB data disk plus a root disk, one public address, storage and queues for a small fleet | 40 to 70 |
| Each DigitalOcean sensor | The cheapest size with about 2 GB of memory. With no size set, Deckhead takes the cheapest such size the region offers, up to a ceiling of 30 USD a month by DigitalOcean's price list | 10 to 20 |
| Each Linode sensor | `g6-standard-1` (2 GB) | 10 to 15 |
| Each AWS sensor | `t3.small`, 30 GB disk, one public address | 20 to 25 |
| Storage growth | Recordings are kept 365 days by default; a busy fleet stores more | Starts near zero, grows with traffic |

A fleet of three sensors is therefore likely to cost somewhere between 70 and
150 USD a month. An alarm warns when stored recordings pass 50 GB.

**How long it takes.** Two to four hours of hands-on work for someone who knows
AWS and Terraform, plus waiting time for DNS changes (minutes to a day or two,
depending on your DNS provider).

**The risks you accept, in one paragraph.** You are deliberately inviting
attackers onto servers you pay for. The design limits what they can do there:
sensors can open outbound connections only for encrypted web traffic (HTTPS,
which they need to send their recordings), name lookups and time; they hold
no credential that can read or delete anything; and they are destroyed and
rebuilt every week. What remains is that an attacker who fully took over a
sensor could make web requests from it until the next rebuild. You remain
responsible for checking that your cloud providers and your own organisation
allow honeypots, and for handling the recorded data lawfully. That data
includes visitors' IP addresses, and the passwords and user names tried
against the SSH and Telnet honeypot, which are stored and shown as typed;
some will be real passwords of third parties. See
[overview.md](overview.md), "Risks".

**What has and has not been proven.** The management side and DigitalOcean
sensors have been deployed for real by the maintainers, in the AWS region
`us-east-1`. Linode sensors, AWS sensors and deployments in any other AWS
region pass automated tests against simulated ("mock") providers only and have
not been applied to a real account. Expect to fix small things the first time
you use them. This project has not had an independent security audit.

**Decisions to make before the engineers start.**

1. Which AWS account, which AWS region (default `us-east-1`), which domain.
2. Which sensor provider or providers, and how many sensors to begin with.
3. Who may sign in to the console, and who approves deployments.
4. Whether to deploy from GitHub Actions (recommended, reviewed and logged) or
   only from an engineer's workstation. This depends on your GitHub plan: the
   repository you deploy from should be private, and GitHub offers the
   approval step for a private repository only on GitHub Enterprise. Stage 1
   sets out the choices.
5. Who receives alarm emails.
6. How long recordings are kept (default 365 days, with the first 30 days
   protected from deletion).

### Progress checklist

Use this to track the work. Each row is one stage below.

| # | Stage | Typical owner | Done when |
|---|---|---|---|
| 0 | Decisions, accounts and tools | Manager, cloud administrator | Every item under "Before you start" is ticked |
| 1 | Your own copy of the repository | DevOps | The code is in a GitHub repository you control |
| 2 | Bootstrap the AWS account | Cloud administrator | `scripts/bootstrap.sh status` shows the state in the bucket and three `backend.hcl` files |
| 3 | Core stack | DevOps | `make dns` prints two records |
| 4 | DNS | DNS administrator | Both names resolve to the address from stage 3 |
| 5 | Sign-in (identity provider) | Identity administrator | Four parameters exist under `/deckhead/oauth2/` (stage 5 gives the command that lists them) |
| 6 | Bring up the mgmt node | DevOps | You can sign in and see an empty console |
| 7 | First sensor | DevOps | `make sensors` lists it with an address |
| 8 | Tell the console about the sensors | DevOps | The Overview lists your sensor |
| 9 | Verify | Security engineer | Your own test request appears in the console |
| 10 | Hand over to GitHub Actions | DevOps, repository administrator | `main` is protected, `production` requires a reviewer, `make ci-preflight` says nothing is missing and a plan run is green |
| 11 | Routine operation agreed | Manager, security engineer | Someone owns approvals, alarms and the weekly check |

---

## How this guide is organised

There are two ways to run a deployment, and this guide gives both wherever
both exist.

- **From a workstation.** An engineer runs `make` targets with their own cloud
  credentials. Stages 2 to 9 use this path. It is the path the first real
  deployment took.
- **From GitHub Actions.** A merge to the `main` branch plans the change, waits
  for a named person to approve it, then applies it. Stage 10 switches this
  on. After that, day-to-day changes should go through it.

Three things can only be done from a workstation, whichever path you prefer:
stage 2 (it creates the roles GitHub Actions itself uses), stage 5 (it writes
sign-in secrets that the deployment roles are not allowed to write), and
creating DNS records by hand if your zone is not on Cloudflare.

The core stack (stages 3 to 6) also has to be applied from a workstation the
first time: the workflow plans both stacks together and cannot plan the fleet
before the core stack exists. "Creating the first sensors from GitHub
Actions" near the end describes doing stage 7 from Actions instead. That
order has not been run for a first deployment, so prefer the workstation path
the first time.

Every stage says who typically does it and what can go wrong.

Placeholders used below: `example.com` for your DNS zone, `203.0.113.10` for a
public address, `123456789012` for your AWS account id, `your-org/deckhead`
for your GitHub repository. Never commit the real values: see stage 1.

---

## 0. Before you start

**Who:** manager and cloud administrator for the accounts, the engineer for
the tools.

### Accounts and access

- [ ] **AWS account** used only for Deckhead, and administrator credentials
      for it on the workstation (for example through `aws sso login` or a
      named profile). An AWS sensor, if you use one, runs in this same account.
- [ ] **A CloudTrail trail** in that account that records management events
      in your region. CloudTrail is AWS's log of every API call made in an
      account. Deckhead does not create a trail. Without one, the two alarms
      that detect a stolen sensor credential never fire. "Check the
      CloudTrail trail" below has the commands.
- [ ] **A DNS zone** where you can create two address records, by default
      `deckhead.example.com` (the console) and `deckhead-grafana.example.com`
      (Grafana, the dashboards).
- [ ] **A sensor provider account**: a DigitalOcean team or a Linode account
      that holds nothing else, or the AWS account above.
- [ ] **A GitHub account or organisation** where you can create a private
      repository, its secrets and a protected *environment*. To deploy from
      GitHub Actions you also need required reviewers on that environment.
      GitHub's documentation says that on the Free, Pro and Team plans
      required reviewers are available for public repositories only, and
      that a private repository needs GitHub Enterprise. Check GitHub's
      current documentation for your plan; stage 1 says what to do without
      Enterprise.
- [ ] **An OIDC identity provider** reachable at `https://id.example.com` (any
      host name you choose) and administrator access to it. Stage 5 says what
      it must support. Deckhead does not install one.
- [ ] **An email address** for Let's Encrypt (the free certificate authority
      that issues the console's TLS certificate) and, optionally, one for
      alarms.
- [ ] **Permission.** Read your sensor provider's acceptable-use policy on
      honeypots and security research, and tell your organisation's security
      and legal contacts.

### Tools on the workstation

| Tool | Version | Used for |
|---|---|---|
| `git`, `bash`, `make`, `curl` | any recent | everything |
| `terraform` | 1.9 or newer (GitHub Actions uses 1.16.3) | creating the cloud resources |
| `aws` | AWS CLI version 2 | bootstrap, secrets, talking to the mgmt node |
| `gh` | GitHub CLI, signed in (`gh auth login`) | bootstrap and repository settings |
| `jq` | any | reading outputs |
| `python3` | 3.x | Terraform runs it to build the software bundles; the sign-in script |
| `dig` | optional | checking DNS |
| `docker` | optional | only for running the full test suite |

Linux or macOS. The scripts are Bash and are not tested on Windows outside
WSL.

### Check the CloudTrail trail

With administrator credentials for the Deckhead account:

```
aws cloudtrail describe-trails \
  --query 'trailList[].[Name,IsMultiRegionTrail,HomeRegion]' --output table
aws cloudtrail get-trail-status --name <trail name> --query IsLogging
```

You need at least one trail that is multi-region, or whose home region is the
region you will deploy to, and `IsLogging` must print `true`. Management
events are recorded by default; a trail that was set to record data events
only does not count. If the first command prints nothing, create a trail
(CloudTrail console > Trails > Create trail, with management events and all
regions; it needs an S3 bucket for its log files, which the console offers
to create) and run the two commands again. A trail's storage is billed by
AWS; check current CloudTrail pricing.

### If you are not using `us-east-1`

Everything on the AWS management side lives in one region. The default is
`us-east-1`, and that is the only region a real deployment has used. To use
another one you must say so in four places, each called out where it comes
up: `--region` in stage 2, `region` in the core stack's settings (stage 3),
`region` and `core_state_region` in the fleet stack's settings (stage 7), and
`export AWS_REGION=<region>` in your shell before `make mgmt-sync`,
`scripts/put-secret.sh` and `mgmt/pocketid/bootstrap.py`, which otherwise
assume `us-east-1`.

---

## 1. Get your own copy of the repository

**Who:** DevOps engineer. **Time:** 10 minutes.

GitHub Actions deploys from *your* repository, and the AWS roles created in
stage 2 trust that exact repository and no other. So the repository has to
exist before stage 2.

**Deploy from a private repository.** The deploy workflow writes Terraform's
plan and apply output into the log of each run. That output contains every
sensor's public address, the mgmt node's address, bucket names and your AWS
account id. In a public repository anyone can read those logs, so anyone
could recognise your honeypots and avoid them, and identify your account.
(Your zone, identity host and email addresses are stored as GitHub secrets,
which GitHub masks in logs. The other values are not masked.)

```
git clone <URL of the Deckhead repository> deckhead
cd deckhead
git remote rename origin upstream
gh repo create your-org/deckhead --private --source=. --remote=origin --push
gh repo set-default your-org/deckhead
gh repo view --json nameWithOwner --jq .nameWithOwner    # must print your-org/deckhead
```

The last two lines matter. The checkout now has two GitHub remotes, and the
scripts in later stages ask `gh` which repository the checkout belongs to.
Without a recorded default, `gh` may answer with the `upstream` repository
instead of yours. If the last command prints anything other than your own
repository, stop and fix it before stage 2.

**Check your GitHub plan now.** The approval step that stage 10 relies on is
a GitHub feature called required reviewers. As noted in stage 0, GitHub
documents it for private repositories on GitHub Enterprise only. That leaves
three arrangements:

| Arrangement | Is a deployment approved before it is applied? | Who can read the deploy logs? | Verdict |
|---|---|---|---|
| Private repository on GitHub Enterprise | Yes, by a required reviewer | Repository members | Recommended |
| Private repository on another plan, deploying from a workstation only | Yes, by the engineer who types `yes` at Terraform's prompt | Nobody: there are no runs | Works. Stop after stage 9 and leave stage 10 out. Someone must then apply the fleet by hand every week (see "Do I need GitHub Actions?" in [faq.md](faq.md)) |
| Public repository | Yes, by a required reviewer | Anyone on the internet | Not recommended: it publishes the sensor addresses, the mgmt node's address and the account id. GitHub also documents that it disables scheduled workflows in a public repository after 60 days without activity, which would silently stop the weekly sensor rebuild (stage 11) |

Do not switch on GitHub Actions deployment (stage 10) in a private repository
that cannot have required reviewers. Every merge to `main` and every Monday
run would then be applied with no approval at all.

A public copy of the code, for others to read, is a separate thing: publish
it without the `AWS_PLAN_ROLE_ARN` variable, so that its deploy and audit
workflows skip every job, and never deploy from it.

Then, in the repository's settings:

- Make sure **Actions** are enabled (forks start with them disabled).
- Under **Actions > General**, require approval for workflow runs from outside
  contributors.
- If the repository is public, turn on **private vulnerability reporting**
  (Settings > Code security). `SECURITY.md` relies on it.

**The rule that matters from now on:** your real domain, addresses, account
id and email addresses never go into a committed file. They live in
`terraform.tfvars` and `backend.hcl` files, which git ignores, and in GitHub
secrets. To have the tooling enforce this for your own values, copy
`scripts/sanitize-patterns.example` to `.sanitize-patterns` (also ignored by
git), put your zone and account id in it, and run `make sanitized`.
[CONTRIBUTING.md](../CONTRIBUTING.md) has the details.

**What can go wrong**

- You deploy from a repository other than the one stage 2 saw. The AWS roles
  refuse it. Re-run stage 2 with `--repo your-org/deckhead` after deleting
  `terraform/bootstrap/terraform.tfvars`, or edit `github_sub_claim_prefix` in
  that file and run `scripts/bootstrap.sh apply`.

---

## 2. Bootstrap the AWS account

**Who:** cloud administrator, with AWS administrator credentials.
**Time:** 10 minutes. **Run from:** workstation only.

This one-time step creates what everything else depends on:

- an encrypted, versioned S3 bucket that holds Terraform *state* (Terraform's
  record of what it has created; it contains secrets, so it has its own
  encryption key);
- two roles for GitHub Actions: a read-only *plan role*, and an *apply role*
  that can only be used after approval. GitHub Actions gets short-lived
  sessions of these roles through OIDC, so no long-lived AWS key is ever
  stored in GitHub.

```
aws sts get-caller-identity                    # check: is this the Deckhead account?
scripts/bootstrap.sh up --repo your-org/deckhead   # add: --region eu-central-1   for another region
```

The script checks your tools and prints two lines to read before you answer
anything: `AWS account <id> as <who>` and `GitHub repository <owner/name>`.
The repository must be your own, the one from stage 1, because the two roles
will trust that repository and no other. Passing `--repo` makes sure of it.
The script then writes `terraform/bootstrap/terraform.tfvars`, shows the
Terraform plan and asks you to type `yes` before it changes anything. It then
moves its own state into the new bucket and writes a `backend.hcl` file for
each of the other stacks. It is safe to run again after a failure.

Afterwards:

```
scripts/bootstrap.sh status --repo your-org/deckhead
git status --short terraform/bootstrap/
```

If `git status` lists `terraform/bootstrap/backend.tf` as new, commit it
(`git add terraform/bootstrap/backend.tf`, then
`git commit -m "bootstrap: keep state in the bucket"`). It tells the next
checkout that the state is in the bucket and contains no site value. The
public copy of Deckhead does not ship this file (`.gitattributes` marks it
`export-ignore`), so on a copy made from it the file is always new here. A
direct clone of a repository that has already been deployed does carry it; on
such a clone `up` stops before changing anything, with the message described
under "What can go wrong" below. If
`git status` prints nothing, your copy already had the file and there is
nothing to commit. `status` should report
`terraform.tfvars written`, `state is in the bucket` and a `backend.hcl` for
`core`, `fleet` and `zone`.

**Only if you plan AWS sensors outside the region you just chose**, allow
those regions for the apply role now. Add a line to
`terraform/bootstrap/terraform.tfvars`:

```
sensor_regions = ["eu-central-1"]
```

and run `scripts/bootstrap.sh apply`. You can also do this later, but it must
be done before GitHub Actions deploys a sensor there.

Do **not** run `scripts/bootstrap.sh github` yet. It switches the deployment
workflow on, and that belongs in stage 10.

**What can go wrong**

- `no usable AWS credentials`: sign in, or pass `--profile <name>`.
- `cannot tell which GitHub repository this is`: pass
  `--repo your-org/deckhead`.
- The `GitHub repository` line names a repository that is not yours: answer
  no, and run the command again with `--repo your-org/deckhead`. If
  `terraform/bootstrap/terraform.tfvars` was already written, delete it
  first, because it holds the other repository's identity.
- `terraform/bootstrap/backend.tf exists but backend.hcl does not, so the
  state bucket is not known`, ending with `nothing was changed`. There are
  two cases, and the script cannot tell them apart:
  - First bootstrap of a new account: the `backend.tf` came with the clone
    and belongs to another deployment. Delete
    `terraform/bootstrap/backend.tf` and run `scripts/bootstrap.sh up`
    again; the migrate step writes it back.
  - Second checkout of a repository that is already bootstrapped: copy
    `terraform/bootstrap/backend.hcl.example` to `backend.hcl` and fill it
    in.
- A warning that the prefix "has no numeric ids": the roles will then trust
  the repository by name only. Bootstrap still works; the trust is slightly
  weaker, because a deleted and re-registered name would match.
- The account already has a GitHub OIDC provider: the script notices and
  reuses it.

---

## 3. Core stack: storage, queues and the mgmt node

**Who:** DevOps engineer, with AWS administrator credentials.
**Time:** 15 minutes. **Run from:** workstation (see the end of the guide for
the GitHub Actions alternative).

The core *stack* (a group of resources that Terraform manages together)
creates the storage buckets, the queues that announce new recordings, the
mgmt node with a fixed public address, and the alarms.

```
cp terraform/stacks/core/terraform.tfvars.example terraform/stacks/core/terraform.tfvars
```

Edit `terraform/stacks/core/terraform.tfvars`. Three values are required:

```
zone              = "example.com"            # your DNS zone
id_host           = "id.example.com"         # host name of your identity provider
letsencrypt_email = "<your address>"         # contact for certificate expiry notices
```

Worth setting now:

```
alarm_email = "<your address>"   # AWS sends a confirmation email; click its link
# region    = "eu-central-1"     # only if you bootstrapped another region
```

Leave `sensor_ids` empty for now. Then:

```
make apply-core      # shows the plan, type yes to apply
make dns             # prints the two DNS records the mgmt node needs
```

`make dns` prints two lines like `A  deckhead.example.com  203.0.113.10`.

**What to expect**

- The mgmt node starts and tries to set itself up. That first attempt fails,
  because DNS and the sign-in secrets do not exist yet. This is expected and
  is fixed in stage 6.
- Alarms named `deckhead-raw-<type>-silent` go into the ALARM state a few
  hours later and stay there until a sensor sends data. That is expected
  before stage 7.

**What can go wrong**

- `no backend settings`: stage 2 did not finish. Run
  `scripts/bootstrap.sh backends`.
- An error naming `python3`: Terraform builds the software bundle with it;
  install Python 3.

---

## 4. DNS

**Who:** DNS administrator. **Time:** 5 minutes of work, then waiting.

The two names from `make dns` must point at the mgmt node's address before
the node can obtain its TLS certificates. The address is fixed (an AWS
*Elastic IP*), so this is done once.

**Option A, any DNS provider (by hand).** Create the two `A` records exactly
as `make dns` printed them. If your provider offers a proxy or CDN switch per
record, leave it off.

**Option B, zone on Cloudflare (automatic).** Add the zone id to
`terraform/stacks/core/terraform.tfvars`:

```
cloudflare_zone_id = "0123456789abcdef0123456789abcdef"
```

Create a Cloudflare API token with **DNS: Edit** on that one zone, then:

```
read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN
make cf-token-check       # read-only: does the token work for this zone?
make apply-core           # creates the two records
```

[runbooks/dns-migration.md](runbooks/dns-migration.md) covers moving a whole
zone to Cloudflare, which is optional and separate from this guide.

Wait until both names resolve:

```
dig +short deckhead.example.com
dig +short deckhead-grafana.example.com
```

Each must print the address from `make dns`.

**What can go wrong**

- The names do not resolve yet when you reach stage 6: certificates cannot be
  issued and the site answers only on port 80. Wait, then repeat stage 6.
- Port 80 on the mgmt node must stay open to the internet (it is by default):
  Let's Encrypt checks the name over it.

---

## 5. Sign-in: the identity provider

**Who:** identity administrator, with AWS administrator credentials.
**Time:** 15 to 30 minutes. **Run from:** workstation only.

Nobody reaches the console without signing in. Deckhead does not hold user
accounts itself: it sends the browser to your *identity provider* (the service
where your people already sign in) and admits only members of a named group.
There is one group for the console (`deckhead-console`) and one for Grafana
(`deckhead-grafana`).

### What the identity provider must support

Taken from `mgmt/oauth2-proxy/oauth2-proxy.cfg.tmpl`:

- OpenID Connect, with its *issuer* address exactly `https://<id_host>` (no
  path after the host name);
- confidential clients using the authorisation-code flow with PKCE (`S256`);
- the scopes `openid email profile groups`, and a `groups` claim that lists
  the names of the groups the user is in;
- for each of the two sites, one client whose redirect address is
  `https://<site host>/oauth2/callback`.

### Option A: Pocket ID (the tested option)

[Pocket ID](https://pocket-id.org) is a small self-hosted OIDC provider. It is
the only provider Deckhead has been run with (version 2.16.0). You host it
yourself, somewhere other than the Deckhead servers, at the name you gave as
`id_host`.

The script `mgmt/pocketid/bootstrap.py` creates the two groups and the two
clients and stores each client's id and secret in AWS (SSM Parameter Store,
encrypted) where the mgmt node reads them. It needs a Pocket ID API key. If
you have none, Pocket ID accepts a temporary one from the `STATIC_API_KEY`
setting in its environment: set it to a long random value, restart Pocket ID,
run the script, then remove the setting and restart again.

```
read -rs POCKETID_API_KEY && export POCKETID_API_KEY     # paste the key; nothing is shown

# First a dry run: makes no change, lists what it would do.
python3 mgmt/pocketid/bootstrap.py --print-only \
  --id-host id.example.com \
  --console-host deckhead.example.com \
  --grafana-host deckhead-grafana.example.com

# Then for real: the same command without --print-only.
python3 mgmt/pocketid/bootstrap.py \
  --id-host id.example.com \
  --console-host deckhead.example.com \
  --grafana-host deckhead-grafana.example.com

unset POCKETID_API_KEY
```

Add `--region <region>` if you are not in `us-east-1`. Then, in Pocket ID, add
yourself to the groups `deckhead-console` and `deckhead-grafana`, and remove
the temporary API key.

Check the result (this lists names only, never a value; add
`--region <region>` if you are not in `us-east-1`):

```
aws ssm get-parameters-by-path --path /deckhead/oauth2 --recursive \
  --query 'Parameters[].Name' --output text
```

It must list four names: `/deckhead/oauth2/console/client-id`,
`/deckhead/oauth2/console/client-secret`, `/deckhead/oauth2/grafana/client-id`
and `/deckhead/oauth2/grafana/client-secret`.

### Option B: another OIDC provider (untested)

Any provider that meets the list above should work, but none other than
Pocket ID has been tried. Create the two groups and the two clients in your
provider by hand, then store the four values:

```
scripts/put-secret.sh oauth2/console/client-id
scripts/put-secret.sh oauth2/console/client-secret
scripts/put-secret.sh oauth2/grafana/client-id
scripts/put-secret.sh oauth2/grafana/client-secret
```

Each command asks for the value twice without showing it. Add
`--region <region>` if you are not in `us-east-1`. A client id may contain
only letters, digits, `.`, `_` and `-`. If your groups have other names, set
`console_group` and `grafana_group` in the core stack's settings and run
`make apply-core`; if you do, read the warning in stage 10 about settings
GitHub Actions does not pass. Then run the check command at the end of
option A: it must list the same four names.

**What can go wrong**

- The provider's issuer has a path (for example `/realms/<name>`). Deckhead
  builds the issuer as `https://<id_host>` and cannot use it without a change
  to the template.
- After signing in you get "403" or are sent round in a loop: you are not in
  the group, the provider does not send a `groups` claim, or the stored client
  id is not the one the provider has.
- The provider refuses the `groups` scope. The scope list is fixed in the
  template.

---

## 6. Bring up the mgmt node and sign in

**Who:** DevOps engineer. **Time:** 10 to 20 minutes, mostly waiting.

```
make mgmt-sync
```

This tells the mgmt node, through AWS Systems Manager (no SSH is involved),
to fetch the current software bundle and set itself up: certificates, the
sign-in gate, the search engine (*Quickwit*), Grafana and the console. It
prints the node's log and ends with `status Success`.

Open `https://deckhead.example.com`. You should be sent to your identity
provider and, after signing in, land on an empty console.

**What can go wrong**

- `expected exactly one running instance ... found 0`: the node is in another
  region. `export AWS_REGION=<region>` and run it again.
- The run ends with problems listed about certificates: DNS has not reached
  Let's Encrypt yet. Wait and run `make mgmt-sync` again.
- Every page answers "500": the sign-in gate has no client yet. Stage 5 was
  not completed, or was done in another region.
- To look at the node itself:
  `aws ssm start-session --target "$(scripts/tf.sh core output -raw mgmt_instance_id)"`
  (needs the AWS Session Manager plugin), then
  `sudo journalctl -u deckhead-sync.service -n 200`.

---

## 7. Add the first sensor

**Who:** DevOps engineer. **Time:** 15 minutes plus about 5 minutes for the
sensor to start.

Sensors are described in one map called `sensors`, in the fleet stack's
settings. Each entry has an id, a provider and a region. The id has the form
`<provider>-<region>-<nn>`: lowercase letters, digits and hyphens, ending in
two digits, at most 32 characters. The id is permanent: it names the sensor's
certificate, its folder in storage and every event it records.

```
cp terraform/stacks/fleet/terraform.tfvars.example terraform/stacks/fleet/terraform.tfvars
```

Edit `terraform/stacks/fleet/terraform.tfvars`:

```
core_state_bucket = "deckhead-tfstate-123456789012"   # the `bucket` line of terraform/stacks/fleet/backend.hcl
# region            = "eu-central-1"   # only if you bootstrapped another region
# core_state_region = "eu-central-1"   # the same

sensors = {
  # one or more entries from the provider sections below
}

admin_cidrs           = []     # leave both empty: no administrative access to sensors
admin_ssh_public_keys = []
```

Remove the example sensors you do not want. Then follow the section for each
provider you use.

### DigitalOcean

Proven on a real account.

1. In the DigitalOcean control panel, create a project or team used only for
   sensors.
2. Create two API tokens (API > Tokens): one that can read and write, for
   applying, and one read-only, for plans and the daily audit in stage 10.
   Give each an expiry date.
   [providers/digitalocean.md](providers/digitalocean.md) lists the narrowest
   scopes.
3. Add the sensor. The region is a DigitalOcean region slug.

   ```
   "do-nyc3-01" = {
     provider = "digitalocean"
     region   = "nyc3"
   }
   ```

   With no `size`, the sensor gets the cheapest size with about 2 GB of
   memory that the region offers at that moment.
4. Export the read-write token for this shell only:

   ```
   read -rs DIGITALOCEAN_TOKEN && export DIGITALOCEAN_TOKEN
   ```

Optional: DigitalOcean emails a root password for every new server unless an
SSH key is registered on it. `digitalocean_ssh_key_ids` avoids the email; the
key grants no access, because the real SSH service is switched off. Read the
warning in stage 10 before using it.

### Linode

Tested against a simulated provider only. Not yet applied to a real account.

1. Use a Linode account that holds nothing else.
2. Create two personal access tokens, each with an expiry date. The
   read-write one needs Read/Write on **Linodes**, **Firewalls** and **IPs**,
   plus Read Only on **Events** (the Terraform provider reads the account's
   event feed while it waits for an instance). The read-only one needs Read
   Only on Linodes, Firewalls and IPs. Everything else stays at No Access.
   These scopes have not been checked against a real account;
   [providers/linode.md](providers/linode.md) has the details.
3. Add the sensor. A Linode sensor id can be at most 23 characters.

   ```
   "li-us-east-01" = {
     provider = "linode"
     region   = "us-east"
   }
   ```

   With no `size`, the sensor is a `g6-standard-1`. The disk is encrypted by
   default.
4. Export the read-write token:

   ```
   read -rs LINODE_TOKEN && export LINODE_TOKEN
   ```

### AWS

Tested against a simulated provider only. Not yet applied to a real account.

An AWS sensor is an EC2 instance in the same AWS account as the management
side, in a network (VPC) of its own that has no route to the mgmt node. It
has no AWS role attached and no SSH key: like every other sensor, it holds
only a certificate that lets it write its recordings.

1. No token is needed. Your AWS credentials create it from a workstation, and
   the apply role creates it from GitHub Actions.
2. Add the sensor. The id starts with `aws-`, and the region is an AWS region
   name, not an availability zone.

   ```
   "aws-us-east-1-01" = {
     provider = "aws"
     region   = "us-east-1"
   }
   ```

   With no `size`, the sensor is a `t3.small`. Only x86-64 instance types
   work; Arm types such as `t4g.small` are refused.
3. If the sensor's region is not the region you bootstrapped, that region
   must be in `sensor_regions` (stage 2) before GitHub Actions can deploy it.
4. Only if the range `10.90.0.0/24` is already in use in your account, set
   `aws_sensor_vpc_cidr` to another range inside `10.0.0.0/8`. Choose once:
   changing it later replaces every AWS sensor.

### A fixed address (optional, all providers)

`reserved_ip = true` on a sensor keeps its public address across rebuilds.
Without it, a sensor gets a new address every week, and its replacement is
running before the old one is removed. With it, on Linode and AWS the sensor
is offline for a few minutes at each rebuild, and the reserved address is
billed. On Linode the account must have IP reservation enabled.

### Apply

```
make apply-fleet      # shows the plan, type yes to apply
make sensors          # id, provider, public address, size
```

A sensor needs about five minutes after this to install its software, build
the decoy and start sending.

**What can go wrong**

- A validation error on `sensors`: the message says which rule was broken
  (the id prefix must be `do-`, `li-` or `aws-` to match the provider; the id
  ends in two digits; a Linode id is at most 23 characters; an AWS region
  must be a region name).
- A provider error about authentication: the token variable is not exported
  in this shell, or the token is read-only.
- The apply fails part-way. Run `make apply-fleet` again; it continues where
  it stopped. Then check for leftovers:
  `DECKHEAD_SENSORS='<the JSON from stage 10>' make fleet-audit`.
- On Linode or AWS, an error on first use is plausible because these
  providers have not been applied for real. Please report it upstream.

---

## 8. Tell the console which sensors exist

**Who:** DevOps engineer. **Time:** 10 minutes.

The console needs the list of sensor ids to trace bait back to the sensor
that served it. From a workstation the list is copied by hand:

```
scripts/tf.sh fleet output -raw core_sensor_ids_tfvars
```

This prints one line such as `sensor_ids = ["do-nyc3-01"]`. Paste it into
`terraform/stacks/core/terraform.tfvars`, then:

```
make apply-core
make mgmt-sync
```

(GitHub Actions derives this list itself; the copy step is only needed for
workstation deployments. Repeat it whenever you add or remove a sensor from a
workstation.)

---

## 9. Verify: what "healthy" looks like

**Who:** security engineer or DevOps engineer. **Time:** 15 minutes.

Send the sensor one harmless request from any machine, using its address from
`make sensors`:

```
curl -s http://203.0.113.10/robots.txt
```

It answers with a decoy `robots.txt`. Two minutes or so later, open the
console.

A healthy installation looks like this:

| Check | Healthy |
|---|---|
| Console, **Overview** tab, fleet health | Each sensor is listed with recent events for the three log types `cowrie` (SSH and Telnet), `decoy` (web and API decoys) and `suricata` (network capture). None is marked `stale` (no events for 30 minutes). |
| Console, **Search** tab | Searching the decoy index for `url.path:"/robots.txt"` finds your request, with your address as `src_ip`. |
| Console, **Sources** tab | Within hours, addresses you do not know appear: background internet scanning finds a new server quickly. |
| Overview, sensor integrity | Each sensor's fingerprint is `unchanged`. The `outbound 24h` column may say `not learned yet` for a new sensor; that is normal. |
| `make mgmt-sync` | Ends with `status Success`. |
| AWS CloudWatch alarms named `deckhead-*` | All `OK`. The `-silent` alarms from stage 3 clear once data arrives. |
| Sign-in | A browser that is not signed in is redirected to the identity provider; a signed-in user outside the group is refused. |
| Sensor from outside | Ports 22, 23, 80, 443, 8080, 3000, 2375, 8000, 8787, 8888 and 11434 answer. These are all decoys. Nothing else does. |

If the request never shows up, follow "No data from a sensor" in
[runbooks/operations.md](runbooks/operations.md). The short version: look in
the raw bucket for objects under `raw/decoy/<sensor id>/`. If they are there,
the sensor is fine and the mgmt node is not reading them; if not, the sensor
is not sending, and the remedy is to rebuild it.

---

## 10. Hand over to GitHub Actions

**Who:** DevOps engineer with administrator rights on the repository; a
manager names the approvers. **Time:** 30 minutes.

From here on, a merge to `main` produces a plan, waits for approval and then
applies. The apply runs without a further question once approved, so every
item below must be right before you switch it on.

### 10.1 Create the protected environment

In the repository: Settings > Environments > New environment, named exactly
`production`.

- **Required reviewers:** the people allowed to approve a deployment. If the
  settings page does not offer this, your plan does not include it for this
  repository: stop here and go back to the table in stage 1.
- **Prevent self-review:** tick it, so that the person who started a
  deployment cannot be the one who approves it. (With a single maintainer
  this cannot be used; say so in your own records.)
- **Deployment branches and tags:** Selected branches, and add `main` only.

This environment is the gate. The apply role in AWS can only be used by a job
that runs in it.

Then protect the branch the gate depends on. In Settings > Branches (or
Settings > Rules > Rulesets), add a rule for `main` that requires a pull
request with at least one approving review before merging and blocks force
pushes. Without it, anyone with write access can push straight to `main`:
that starts a plan with the plan role and the repository's secrets, and what
the approver is then asked to approve is whatever was pushed.

### 10.2 Set the variables and secrets

A GitHub *variable* is a readable setting; a *secret* cannot be read back
once set. "Environment secret" means a secret stored on the `production`
environment, visible only to approved jobs.

| Kind | Name | Value | Needed |
|---|---|---|---|
| variable | `DECKHEAD_SENSORS` | The `sensors` map as JSON (below) | always |
| secret | `DECKHEAD_ZONE` | your zone, as in `zone` | always |
| secret | `DECKHEAD_ID_HOST` | as in `id_host` | always |
| secret | `DECKHEAD_LETSENCRYPT_EMAIL` | as in `letsencrypt_email` | always |
| secret | `DECKHEAD_ALARM_EMAIL` | as in `alarm_email` | optional; unset means nobody is emailed |
| secret | `DIGITALOCEAN_TOKEN_READ` | the read-only token | with a DigitalOcean sensor |
| environment secret | `DIGITALOCEAN_TOKEN` | the read-write token | with a DigitalOcean sensor |
| secret | `LINODE_TOKEN_READ` | the read-only token | with a Linode sensor |
| environment secret | `LINODE_TOKEN` | the read-write token | with a Linode sensor |
| secret | `CLOUDFLARE_ZONE_ID` | as in `cloudflare_zone_id` | only if you used DNS option B |
| secret | `CLOUDFLARE_API_TOKEN_READ` | a **DNS: Read** token for the zone | only with `CLOUDFLARE_ZONE_ID` |
| environment secret | `CLOUDFLARE_API_TOKEN` | a **DNS: Edit** token for the zone | only with `CLOUDFLARE_ZONE_ID` |
| secret | `DECKHEAD_FORBIDDEN_REGEX` | the lines of your `.sanitize-patterns` joined with `\|` | optional; turns on the full check for site values in CI |
| variable | `DECKHEAD_AWS_REGIONS` | extra AWS regions for the daily audit, comma-separated | optional |
| variable | `AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, `TF_STATE_BUCKET`, `DECKHEAD_AWS_REGION` | set for you in 10.3 | always |
| secret | `TF_STATE_KMS_KEY_ARN` | set for you in 10.3 | always |

AWS sensors need no secret: they are created with the roles above.

`DECKHEAD_SENSORS` is the same map as in the fleet stack's
`terraform.tfvars`, written as JSON:

```
{
  "do-nyc3-01":       { "provider": "digitalocean", "region": "nyc3" },
  "li-us-east-01":    { "provider": "linode",       "region": "us-east" },
  "aws-us-east-1-01": { "provider": "aws",          "region": "us-east-1" }
}
```

Save it as a file outside the repository, for example `~/deckhead-sensors.json`,
and set everything with `gh`:

```
gh variable set DECKHEAD_SENSORS < ~/deckhead-sensors.json

gh secret set DECKHEAD_ZONE                  # each prompts for the value
gh secret set DECKHEAD_ID_HOST
gh secret set DECKHEAD_LETSENCRYPT_EMAIL
gh secret set DECKHEAD_ALARM_EMAIL           # optional

gh secret set DIGITALOCEAN_TOKEN_READ        # only for the providers you use
gh secret set DIGITALOCEAN_TOKEN --env production
gh secret set LINODE_TOKEN_READ
gh secret set LINODE_TOKEN --env production
```

Four things to get right:

- **`DECKHEAD_SENSORS` is the fleet, as far as GitHub Actions knows.** Actions
  does not read your `terraform.tfvars`. A sensor missing from the variable is
  destroyed by the next deployment; one that is only in the variable is
  created. Make the variable match what you applied in stage 7, and from now
  on change sensors in the variable only.
- **GitHub Actions passes only these settings.** The workflow hands Terraform
  the zone, the identity host, the two email addresses, the Cloudflare zone
  id, the sensors and the region. Every other setting takes its default. If
  your `terraform.tfvars` files set anything else (for example
  `console_group`, `instance_type`, `admin_cidrs`, `rebuild_every_days`,
  `digitalocean_ssh_key_ids` or `aws_sensor_vpc_cidr`), the first deployment
  from Actions will plan to change it back. Either keep to the defaults or add
  the setting to `.github/workflows/deploy.yml` in your copy as a
  `TF_VAR_<name>` entry, and read the first plan carefully.
- **Tokens for Actions must not be restricted to your own IP address.**
  GitHub's servers call from changing addresses. Limit the tokens by scope
  instead (one zone, one project).
- **Read-write tokens go on the environment, read-only ones on the
  repository.** Then a job can only see a write token after approval.

### 10.3 Check, switch on, check again

```
make ci-preflight
```

This asks GitHub which names exist and prints what is missing. It never
prints a value. At this point it should report as missing only
`AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, `TF_STATE_BUCKET` and
`TF_STATE_KMS_KEY_ARN`. Fix anything else it lists.

Before you switch anything on, check the gate:

```
scripts/bootstrap.sh status --repo your-org/deckhead
```

**Stop unless it prints `GitHub: 'production' environment requires a
reviewer`.** If it prints a warning that the environment has no required
reviewer, or that the environment does not exist, go back to 10.1. The next
command only warns about this; it does not refuse.

```
scripts/bootstrap.sh github --repo your-org/deckhead   # sets 4 variables and 1 secret; asks first
make ci-preflight                                      # now: "Nothing required is missing."
scripts/bootstrap.sh status --repo your-org/deckhead   # deploy workflow switched on; production requires a reviewer
```

`make ci-preflight` takes no repository argument: it asks `gh`, which is why
stage 1 recorded your repository as the default. To name the repository
explicitly, run `scripts/ci-preflight.sh github --repo your-org/deckhead`
instead.

Setting `AWS_PLAN_ROLE_ARN` is the on switch for the `deploy` and
`fleet-audit` workflows. Without it they skip every job, which is why a fresh
copy of the repository shows green runs that did nothing.

### 10.4 Prove it with a plan that changes nothing

```
gh workflow run deploy.yml --ref main
gh run watch
```

Open the run in the browser and read the **plan summary**. Straight after a
workstation deployment of the same code it should show no sensor being
created or destroyed. If it does, stop: do not approve, and compare
`DECKHEAD_SENSORS` and the settings note above with your `terraform.tfvars`.
If the plan is what you expect, approve the `production` deployment, or
reject it; nothing is applied without approval.

After the hand-over, stop applying the fleet from a workstation, or keep
`terraform.tfvars` and `DECKHEAD_SENSORS` identical. Whichever is applied
last decides which sensors exist.

**What can go wrong**

- `Preflight failed`: the run's first step lists the missing names. Nothing
  was planned or applied.
- Access denied in the plan or apply job: the roles' permissions were written
  from documentation and have been exercised for the management side and
  DigitalOcean sensors only. For AWS sensors especially, a missing permission
  is plausible. Fix it in `terraform/bootstrap/ci_policies.tf` and run
  `scripts/bootstrap.sh apply`.
- An AWS sensor outside the core region is denied: add its region to
  `sensor_regions` (stage 2). Preflight prints a note about this but cannot
  check it.
- A plan run on a pull request from a fork is skipped. That is deliberate:
  forks get no secrets and no role.

---

## 11. Routine operation

**Who:** the team that owns the fleet. A manager should name one person for
each line.

| When | What happens | Who acts |
|---|---|---|
| On every merge to `main` that touches the infrastructure or the software | The `deploy` workflow plans; a reviewer reads the plan summary and approves; core, then the fleet, then the mgmt node are updated | Approver |
| Every Monday, 14:17 UTC | The same workflow runs on a schedule. It replaces every sensor that is a week old with a fresh one, and renews sensor certificates when due. It waits for the same approval | Approver, weekly |
| Every day, 06:23 UTC | The `fleet-audit` workflow checks that you are not paying for a sensor server that is not in use. A failed run is the alert | Whoever GitHub emails about the failure |
| At any time | Alarms go to the `deckhead-alerts` topic and, if `alarm_email` is set, to that address | Security engineer |
| About monthly | Refresh the map's geolocation data (`scripts/geo-db-pin.sh`) and merge dependency updates | DevOps |

Three things that are easy to miss:

- **The weekly run must be approved.** Sensor certificates last 90 days and
  are renewed by any deploy that runs in their last 30 days. Never let more
  than 30 days pass without an approved deploy; after that a sensor's
  certificate can expire, and the sensor stops delivering recordings. A
  request for approval does not wait for ever either: GitHub's documentation
  says a job that is not approved within 30 days fails.
- **Scheduled workflows can be switched off by GitHub** in a repository with
  no activity for 60 days (GitHub documents this for public repositories).
  Check the Actions tab if the Monday run stops appearing.
- **Sensors are replaced, never repaired.** Nobody logs in to one. If a
  sensor looks wrong, rebuild it.

Day-to-day tasks, each with exact commands, are in
[runbooks/operations.md](runbooks/operations.md): adding, removing and
rebuilding sensors, what each alarm means, what to do when a tripwire fires,
rotating secrets. [runbooks/investigate-a-source.md](runbooks/investigate-a-source.md)
explains how to read what the console shows. [faq.md](faq.md) collects common
problems.

To add a sensor once GitHub Actions is in charge: edit the
`DECKHEAD_SENSORS` variable (and add the provider's two tokens if it is the
first sensor on that provider), then run the `deploy` workflow and approve it.

---

## 12. Tear everything down

**Who:** cloud administrator and DevOps engineer. **Time:** an hour, plus up
to 30 days before the last bucket can be removed.

This removes everything Deckhead created, including two things Terraform
leaves behind that are billed until someone deletes them: a snapshot of the
mgmt node's data disk (step 4) and the raw bucket while its recordings are
still protected (also step 4). The steps are in the order the dependencies
require. This full sequence has not been rehearsed end to end;
check each step's result before the next.

1. **Switch off GitHub Actions first**, or the Monday run recreates what you
   remove:

   ```
   gh variable delete AWS_PLAN_ROLE_ARN
   ```

2. **Destroy the fleet** (sensors, their firewalls, their identity), with the
   provider tokens exported as in stage 7:

   ```
   scripts/tf.sh fleet init
   scripts/tf.sh fleet destroy
   ```

   Confirm that nothing is left running and billed, with read tokens (or
   `AWS_PROFILE`) for each provider you used:

   ```
   DECKHEAD_SENSORS='{}' make fleet-audit
   ```

   The audit looks at DigitalOcean when `DIGITALOCEAN_TOKEN` is set, at Linode
   when `LINODE_TOKEN` is set, and at AWS when `AWS_PROFILE` (or
   `AWS_ACCESS_KEY_ID`) is set. For AWS it looks in `AWS_REGION` and in the
   regions listed in `DECKHEAD_AWS_REGIONS`, so name every region you had a
   sensor in, for example `DECKHEAD_AWS_REGIONS=us-east-1,eu-central-1`. A
   provider it says it `skipped` was not checked. Anything it calls `UNKNOWN`
   is a server Terraform does not know about; delete it in the provider's
   control panel.

3. **Delete the parameters Terraform did not create:**

   ```
   aws ssm delete-parameters --names \
     /deckhead/oauth2/console/client-id /deckhead/oauth2/console/client-secret \
     /deckhead/oauth2/grafana/client-id /deckhead/oauth2/grafana/client-secret
   ```

   and the three `/deckhead/analyst/*` parameters if you set them.

4. **Destroy the core stack:**

   ```
   scripts/tf.sh core init
   scripts/tf.sh core destroy
   ```

   Expect this to stop at the storage buckets: Terraform does not delete a
   bucket that still holds objects. Empty the index, artifacts and
   access-logs buckets (the S3 console's **Empty** action removes every
   version), then run the destroy again.

   The raw bucket is different. Every recording in it is protected by
   *Object Lock* for `raw_lock_days` (30 by default). Either wait until the
   newest recording is older than that, then empty the bucket and run the
   destroy again; or have an account administrator delete the protected
   versions with an explicit governance bypass, which the lock mode allows
   for administrators only. Until then the bucket remains and costs only its
   storage.

   Destroying the core stack also leaves a **final snapshot of the mgmt
   node's data disk**. The disk is set to take one when it is deleted, as a
   last line of defence. The snapshot is in no Terraform state and is billed
   until you delete it. After the destroy, list the account's snapshots and
   delete it:

   ```
   aws ec2 describe-snapshots --owner-ids self \
     --query 'Snapshots[].[SnapshotId,StartTime,VolumeSize,Description]' --output table
   aws ec2 delete-snapshot --snapshot-id <id>
   ```

   In an account used only for Deckhead, the snapshot of the 40 GB volume
   (the default size) taken at the time of the destroy is the one. Add
   `--region <region>` if you are not in `us-east-1`.

5. **DNS.** Records created through Cloudflare by the core stack are removed
   in step 4. Delete hand-made records yourself.

6. **Identity provider.** Delete the two clients (`deckhead-console`,
   `deckhead-grafana`) and the two groups.

7. **Bootstrap**, last, because the other stacks' state lives in its bucket.
   The state bucket is protected against deletion on purpose. The procedure
   is in `terraform/bootstrap/README.md`, "Rollback and destroy": move the
   state back to a local file, empty every version from the bucket, remove
   the `prevent_destroy` line, then `terraform destroy`. The state encryption
   key is then scheduled for deletion and disappears after 30 days.

8. **GitHub and tokens.** Delete the repository's remaining variables and
   secrets and the `production` environment, and revoke the DigitalOcean,
   Linode and Cloudflare tokens at each provider.

Certificates issued by Let's Encrypt need no action; they expire.

---

## Creating the first sensors from GitHub Actions

**Who:** DevOps engineer. This order has not been used for a first
deployment. Use it if you want sensors never to be created from a
workstation.

The whole of a first deployment cannot be done from GitHub Actions. The
workflow plans the core stack and the fleet stack in one job, and the fleet
stack reads the core stack's recorded outputs. Until the core stack has been
applied once there is nothing to read, the fleet plan fails with
`Unable to find remote state`, and the apply job never starts. So the core
stack is always created from a workstation first.

1. Do stages 0 to 6 as written, from a workstation. The mgmt node is then up
   and you can sign in to an empty console.
2. Do stage 10.1 and 10.2, with `DECKHEAD_SENSORS` naming the first sensor or
   sensors. The workflow refuses an empty map, so at least one sensor is
   created by the first run.
3. Do stage 10.3: check the gate, run `scripts/bootstrap.sh github`, then
   `make ci-preflight`.
4. Start the workflow: `gh workflow run deploy.yml --ref main`. Read the plan
   summary. It should show the sensors being created and no surprising
   change to the core stack (see the note in 10.2 about settings Actions does
   not pass). Approve. The job applies core, then the fleet, then updates the
   mgmt node.
5. Continue at stage 9. Stage 8 is not needed: Actions passes the sensor ids
   to the core stack itself. To list the sensors from the workstation, run
   `scripts/tf.sh fleet init` once and then `make sensors`.

---

## Where to go next

- [overview.md](overview.md): purpose, risks and responsibilities, for
  managers.
- [configuration.md](configuration.md): every setting, secret and default.
- [providers/README.md](providers/README.md): what differs between
  DigitalOcean, Linode and AWS sensors.
- [security.md](security.md): the threat model and the hardening checklist.
- [components/README.md](components/README.md): each part of the system.
- [agent-skills.md](agent-skills.md): doing this guide's steps with a coding
  agent.
- [runbooks/first-deploy.md](runbooks/first-deploy.md): the same deployment
  as a terse checklist for people who have done it before.
