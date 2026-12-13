# Glossary

Terms used in the Deckhead guides, in plain language. Words specific to
Deckhead come first, then general ones, each list in alphabetical order.

## Deckhead terms

| Term | Meaning |
|---|---|
| Apply role | The AWS role GitHub Actions uses to make changes. It can only be used by a job running in the protected `production` environment, that is, after a reviewer has approved. Named `deckhead-gha-apply`. |
| Bait | Something planted in a decoy to identify who reads it: a note addressed to AI assistants, a fake credential, or a web address that appears nowhere else. Bait only identifies. It never asks a reader to do anything on its own machine or to a third party. |
| Bait seed | One secret value from which every bait token is derived. It lets the console work out which sensor and which placement a token came from. |
| Bootstrap | The one-time setup of the AWS account (`terraform/bootstrap`, run through `scripts/bootstrap.sh`): the bucket for Terraform state and the two roles for GitHub Actions. |
| Bundle | A zip file of the software for a sensor or for the mgmt node, stored in S3 and identified by its checksum. A new sensor bundle replaces every sensor. |
| Canary URL | A web address on a sensor that is mentioned only in bait. A request to it shows that the bait was read and acted on. |
| Console | Deckhead's web application for searching events and ranking sources. Runs on the mgmt node behind sign-in. |
| Core stack | The Terraform stack for the AWS management side: storage, queues, alarms and the mgmt node (`terraform/stacks/core`). |
| Decoy | A fake service on a sensor: a web application, an AI model API, an MCP server, a Docker API and catch-all ports. It emulates and never executes what a visitor sends. The code is in `apps/decoy`. |
| `DECKHEAD_SENSORS` | The GitHub repository variable that lists the sensors, as JSON. For GitHub Actions it *is* the fleet: a sensor missing from it is destroyed at the next deployment. |
| Fingerprint report | A summary each sensor sends every five minutes of things that should never change on it (listening ports, accounts, configuration). The console shows a sensor as `changed` when it differs from the report sent just after the sensor was built. |
| Fleet | All the sensors together. Also the Terraform stack that creates them and their identity (`terraform/stacks/fleet`). |
| Fleet audit | A daily read-only check (`scripts/fleet-audit.sh`) that every server tagged as a Deckhead sensor is the single server of a configured sensor. It finds servers that are billed but not in use. |
| Mgmt node | The management node: one EC2 server in AWS that indexes the logs and serves the console and Grafana. Reached for administration only through AWS Systems Manager. |
| Placement | One specific spot where bait is planted, for example the note in `robots.txt`. Each placement on each sensor has its own token. |
| Plan role | The read-only AWS role GitHub Actions uses to work out what a change would do, and for the daily audit. Named `deckhead-gha-plan`. |
| Preflight | A check (`scripts/ci-preflight.sh`, `make ci-preflight`) that lists, by name only, which GitHub variables and secrets the deployment still needs. |
| Raw bucket | The S3 bucket sensors write their logs to. It is the system of record. |
| Rebuild | Replacing a sensor with a freshly created one. Scheduled weekly by default. |
| Reserved IP | A public address that stays with a sensor across rebuilds (`reserved_ip = true`). On AWS this is an Elastic IP. |
| Sensor | An attacker-facing server running the decoys and recorders. Holds nothing worth stealing and is replaced, not repaired. |
| Sensor id | A sensor's permanent name, in the form `<provider>-<region>-<nn>`, such as `do-nyc3-01`, `li-us-east-01` or `aws-us-east-1-01`. |
| Site values | The facts that identify your installation: your domain, addresses, account id, email addresses. They are never committed to the repository. |
| Source | An address that connected to a sensor. The console ranks sources. |
| Tripwire | Two different things, depending on context. In the console's **Tripwires** tab: bait, followed from being served to being used. In the alarms `deckhead-sensor-credentials-*`: a watch on the sensor credential being used in a way no sensor ever uses it. |
| Zone stack | An optional Terraform stack that manages a whole DNS zone on Cloudflare (`terraform/stacks/zone`). Applied by hand only. |

## General terms

| Term | Meaning |
|---|---|
| ACME, http-01 | The protocol Let's Encrypt uses to issue certificates, and the method that proves control of a name by answering a request on port 80. |
| CI/CD | Continuous integration and continuous deployment: automated testing and deployment of changes, here by GitHub Actions. |
| cloud-init | The standard way to hand a new cloud server a script to run at first start. See user data. |
| CloudTrail | The AWS service that records calls made to AWS itself. Deckhead's credential alarms read it, and need a trail to exist. |
| CloudWatch alarm | An AWS alert that changes state when a measurement crosses a limit. |
| Cowrie | An open-source SSH and Telnet honeypot. It presents a fake shell and records what is typed. |
| Egress | Network traffic leaving a server. Deckhead denies it by default on sensors. |
| Elastic IP | A fixed public address in AWS. |
| Environment (GitHub) | A named deployment target in a repository with its own secrets and protection rules such as required reviewers. Deckhead uses one, `production`. |
| Grafana | An open-source dashboard tool. Deckhead uses it for health and volume charts. |
| HASSH, JA3, JA4 | Fingerprints of how a client's SSH or TLS software introduces itself. The same tooling tends to produce the same fingerprint from any address. |
| Honeypot | A system that exists only to be attacked, so that attacks can be observed. |
| IAM | AWS Identity and Access Management: the roles and permissions of an AWS account. |
| IAM Roles Anywhere | An AWS feature that lets a machine outside AWS obtain short-lived AWS credentials by presenting a certificate. Every sensor uses it, including sensors that run in AWS. |
| Identity provider | The service where your people sign in. Deckhead asks it who the user is and which groups they are in. |
| IMDS | The instance metadata service: an address inside every cloud server that describes the server and, in AWS, can hand out credentials. IMDSv2 is the hardened version, which Deckhead requires. |
| Let's Encrypt | A free certificate authority. The mgmt node obtains its TLS certificates from it. |
| MCP | Model Context Protocol: a way for AI agents to discover and call tools. Deckhead runs a decoy MCP server. |
| Mock provider | A stand-in for a cloud provider used in Terraform tests. It checks the logic without creating anything, and cannot show how the real provider behaves. |
| nftables | The Linux firewall. Sensors use it as a second layer under the cloud provider's firewall. |
| oauth2-proxy | An open-source program that puts a sign-in requirement in front of a web application. |
| Object Lock | An S3 feature that prevents an object from being deleted or overwritten for a set period. |
| OIDC | OpenID Connect: a standard for signing in through an identity provider. Deckhead uses it twice: for people signing in to the console, and for GitHub Actions obtaining short-lived AWS credentials without a stored key. |
| Plan and apply | Terraform's two steps: a plan lists the changes it would make; an apply makes them. |
| Pocket ID | A small self-hosted OIDC identity provider. The only one Deckhead has been run with. |
| Quickwit | An open-source search engine for logs that keeps its index in S3. |
| S3 | Amazon's object storage. A "bucket" is one container of stored files. |
| Secret and variable (GitHub) | Settings on a repository. A variable can be read back; a secret cannot, and is hidden in logs. |
| SQS | Amazon's message queue. S3 puts a message on a queue for every new log file, and Quickwit reads the queue. |
| SSM | AWS Systems Manager. Deckhead uses two parts: Parameter Store, which holds settings and encrypted secrets, and Session Manager and Run Command, which reach the mgmt node without SSH. |
| Stack | A group of cloud resources that Terraform manages together, with its own state. |
| State | Terraform's record of what it has created. It contains secrets, so Deckhead keeps it in an encrypted bucket. |
| Suricata | An open-source network monitor. On a sensor it records connections, fingerprints and rule matches without interfering. |
| Terraform | A tool that creates cloud resources from text files that describe them. |
| `terraform.tfvars` | The file in each stack that holds your settings. Ignored by git, because it holds site values. |
| User data | The script and files handed to a new cloud server at creation. Changing a sensor's user data replaces the sensor. |
| Vector | An open-source log shipper. On a sensor it reads the three logs and writes them to S3. |
| VPC | A private network inside an AWS account. |
