# Security

Deckhead is software that is meant to be attacked: its sensors invite
attackers in and record what they do. This page says how to report a weakness
in Deckhead itself, what counts as one, and what an operator has to do to run
it safely.

## Reporting a vulnerability

Report it privately through GitHub: on the repository's **Security** tab
choose **Report a vulnerability** (GitHub's private vulnerability reporting).
Only the maintainers see the report.

- Do not open a public issue or pull request for a security problem.
- There is no security mailbox. GitHub is the only channel.
- Say which part is affected, what an attacker gains and how to reproduce it.
  Take your own domain, addresses and account ids out of anything you paste.

What to expect: an acknowledgement within a week, and a fix or a decision
within 90 days for anything confirmed. This is a small project maintained in
people's spare time, so these are intentions, not a contract. You will be
credited in the advisory unless you ask not to be.

If private vulnerability reporting is not turned on in a copy of this
repository, ask its maintainers through GitHub to turn it on and send no
details until they have.

## What is in scope

A report is in scope when it shows that Deckhead breaks one of the promises it
makes to its operator (`ARCHITECTURE.md`, section 8):

| Promise | Examples of a break |
|---|---|
| A visitor to a sensor cannot leave the decoy. | Running a command or reading a file on the sensor host from a decoy or from cowrie; escaping a container; reaching the instance metadata address or the credential helper from a container. |
| A decoy never acts for an attacker. | Making a decoy run attacker input, fetch an attacker's URL, relay mail or attack a third party; getting traffic out past the egress rules. |
| A compromised sensor can only add log files. | Reading (other than the sensor's own software bundle), listing, changing or deleting anything in AWS with a sensor's certificate or role; writing outside the sensor's own prefix; reaching the management node from a sensor. |
| Only signed-in, authorised people see the console. | Reaching the console, Grafana or Quickwit without signing in; getting from one application's sign-in to another's. |
| Log data cannot attack the analyst. | Stored attacker input that runs as script in the console, or that changes a query or a score it should not. |
| CI cannot be used by an outsider. | A pull request from a fork that obtains a secret or a cloud role; a way to get the apply role without approval on the `production` environment. |
| Nothing private is published. | A real credential, key, address or account id in the repository or in an export made by `scripts/export-public.sh`; a way past `scripts/check-sanitized.sh`. |

Also in scope: a dependency pinned here that has a known vulnerability which
can actually be reached in Deckhead.

## What is not a vulnerability

- **The decoys look vulnerable on purpose.** Open-looking endpoints, weak
  passwords accepted by cowrie, an unauthenticated "Docker API", exposed
  `.env` and `.git/config` files and API keys in pages are the product.
- **Bait credentials are fake.** They are derived per sensor and are accepted
  only by that fleet's decoys. Finding one in this repository's code or on a
  sensor is not a leak.
- **Telling that a host is a Deckhead sensor.** Fingerprinting the decoys is
  expected and is tracked as an ordinary improvement: open an issue.
- Findings from a scanner with no demonstrated effect, and anything that
  needs an operator's own AWS, DigitalOcean, Linode or GitHub administrator
  access to begin with.

Please test against your own deployment. Other people's sensors, and the
addresses that show up in anyone's data, are not yours to probe.

## Running honeypots safely

These are the operator's responsibilities. The defaults in this repository
are set for them; the notes say what must not be loosened.

1. **Use accounts that hold nothing else.** Put the AWS side in an account
   used only for Deckhead, and the sensors in DigitalOcean, Linode or AWS
   projects that contain no other system. Assume a sensor will be broken into
   one day and make sure there is nothing next to it. An AWS sensor runs in
   the same account as the management side, because it is created with the
   same credentials. What keeps the two apart there is that the sensor has a
   VPC of its own with no route to the management node's, and no instance
   role: it holds only the certificate every sensor holds, which can write
   logs and read its bundle and nothing else. Do not attach a role or an
   instance profile to a sensor, and do not peer the two VPCs.
2. **Check that you are allowed to.** Read each provider's acceptable-use
   policy on honeypots and security research before deploying, and tell your
   own organisation's security and legal contacts. Sensors record the
   addresses and input of everyone who connects, which is personal data in
   many jurisdictions: decide who may see it and how long it is kept.
3. **Never plant a real credential.** Bait is generated by
   `lib/deckhead_bait` and works only on decoys. Do not add a real key, a real
   hostname of yours or a real person's name to a decoy to make it "more
   convincing".
4. **Keep the egress rules.** Outbound traffic from a sensor is denied by
   default at the provider firewall and again on the host; mail and outbound
   SSH, Telnet, SMB and RDP are always blocked. This is what stops a sensor
   from being used against someone else. Do not open it to debug.
5. **Keep administration closed.** By default sensors accept no administrative
   connection at all (`admin_cidrs` is empty and the real SSH service is
   masked), and the management node is reached only through AWS Systems
   Manager, never SSH. If you set `admin_cidrs`, make it your own fixed
   addresses and take it out again afterwards.
6. **Replace, do not repair.** A sensor that behaves oddly is destroyed and
   rebuilt, never logged into and fixed. Leave the scheduled rebuild on.
7. **Treat everything captured as hostile.** Logs contain attacker-supplied
   commands, payloads and links. Read them in the console. Do not run what
   you find, and do not open captured links from a machine that matters.
8. **Watch the alarms.** The sensor role is watched from outside the sensors:
   any management call made with it, and any sign-in with a sensor
   certificate from an address that is not a sensor, raises an alarm. Set `alarm_email` so that somebody receives it.
9. **Protect the deploy path.** The `production` environment in GitHub must
   have required reviewers and allow only `main`. CI holds no long-lived cloud
   key for AWS: it uses short-lived OIDC roles, a read-only one for plans and a
   separate one for applies. Keep the DigitalOcean, Linode and Cloudflare
   write tokens as secrets of that environment only, and give the repository
   itself only the read-only ones.
10. **Keep site values out of git.** The real domain, addresses and account
    ids live in untracked files and in GitHub secrets. `make sanitized`
    checks every change, and `scripts/export-public.sh` refuses to publish a
    tree that fails it (`CONTRIBUTING.md`).

## Supported versions

Only the current `main` branch is maintained. There are no back-ported fixes.
