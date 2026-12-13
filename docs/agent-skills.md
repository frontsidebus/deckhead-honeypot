# Using an AI agent to run Deckhead

## Summary

Deckhead can be set up and operated by asking an AI coding agent to do it.
An AI coding agent (also called a harness) is a program such as Claude Code
that reads a repository, runs commands on your machine and reports back in
plain language. This repository ships written procedures, called **skills**,
that tell such an agent how to deploy Deckhead, change its sensors, check its
health, investigate an attacker, shut everything down, and check that nothing
private is about to be published.

**Why it is there.** The first deployment has about ten steps across four
services. The skills let a person who is not a Terraform specialist get
through them with the agent doing the typing and explaining each step, and
they give an experienced engineer a consistent checklist.

**What it costs.** The skills are text files and cost nothing. The agent
itself is billed by whoever provides it, by usage or subscription; check that
provider's current pricing. The agent does not change what Deckhead costs to
run, which is described in [overview.md](overview.md).

**What the risks are.** An agent with your cloud credentials can create,
change and destroy real infrastructure. The skills tell the agent to show its
plan and wait for a yes before anything that costs money, changes DNS or
destroys something; to never handle a secret; and to stop when a check fails.
Those are instructions to the agent, not technical barriers. The barriers
are the ones you keep: the agent's own permission prompts, the credentials
you give it, and the human approval on the GitHub `production` environment.

**What you must decide.**

- Whether an agent may act with your cloud credentials at all, or only
  explain while a person runs the commands. Both work.
- Who answers the agent's confirmation prompts. That person should be able
  to read a Terraform plan summary, or have someone who can.
- Whether the agent may see attack data. Events contain text written by
  attackers, some of it aimed at AI agents (see "Limits and cautions").

Nothing in Deckhead requires an agent. Every skill follows a written guide
that a person can follow by hand: start at
[getting-started.md](getting-started.md).

## The skills

Each skill is one Markdown file, `.claude/skills/<name>/SKILL.md`, readable
by a person as well as an agent.

| Skill | What it does | Changes real infrastructure? | Follows |
|---|---|---|---|
| `deckhead-bootstrap` | Asks for the values it needs, checks the tools, and takes a new installation from an empty AWS account to a working fleet and CI hand-over. | Yes: creates everything. | [getting-started.md](getting-started.md), [runbooks/first-deploy.md](runbooks/first-deploy.md) |
| `deckhead-add-sensor` | Adds, removes, resizes or moves a sensor on DigitalOcean, Linode or AWS, and warns which changes replace running sensors. | Yes: creates or destroys sensors. | [runbooks/operations.md](runbooks/operations.md), [providers/README.md](providers/README.md) |
| `deckhead-operate` | Health check, reading alarms and failed workflow runs, rebuilding a sensor, routine tasks. | The health check does not. Rebuilds and deploys do. | [runbooks/operations.md](runbooks/operations.md), [faq.md](faq.md) |
| `deckhead-investigate` | Helps judge one attacking source from evidence you paste in, and writes console searches for you. | No. | [runbooks/investigate-a-source.md](runbooks/investigate-a-source.md) |
| `deckhead-teardown` | Destroys the deployment in the safe order and lists what may still be billed. | Yes: destroys everything. | [runbooks/operations.md](runbooks/operations.md) |
| `deckhead-publish-check` | Runs the sanitisation check, the secret scan and the export check, and reports whether the tree is safe to make public. | No. | [../CONVENTIONS.md](../CONVENTIONS.md), [../CONTRIBUTING.md](../CONTRIBUTING.md) |

Terms used here (sensor, mgmt node, bootstrap, plan, apply) are defined in
[glossary.md](glossary.md).

[../AGENTS.md](../AGENTS.md) is the short brief every agent reads first. It
holds the project layout, the test commands, the sanitisation rule and the
safety rules that apply whether or not a skill is in use.

## Using them with Claude Code

1. Install Claude Code and start it in the root of your checkout. Skills in
   `.claude/skills/` are found by themselves; there is nothing to install.
2. Before a skill that touches a cloud, sign in and export what it needs in
   the same terminal, before starting the agent, so that the agent's commands
   inherit them and you never paste a secret into the conversation:

   ```
   aws sso login                     # or however you sign in to the AWS account
   gh auth login
   read -rs DIGITALOCEAN_TOKEN && export DIGITALOCEAN_TOKEN    # only for DigitalOcean sensors
   read -rs LINODE_TOKEN && export LINODE_TOKEN                # only for Linode sensors
   ```

   AWS sensors need no token: they use the AWS sign-in. Token scopes are in
   [providers/README.md](providers/README.md).
3. Ask in plain language, or name the skill with a leading slash:

   | You type | Skill used |
   |---|---|
   | "Set up Deckhead from scratch in this AWS account" or `/deckhead-bootstrap` | `deckhead-bootstrap` |
   | "Add an AWS sensor in eu-central-1" | `deckhead-add-sensor` |
   | "Is Deckhead healthy? The fleet-audit run failed" | `deckhead-operate` |
   | "Here is yesterday's report. What was this source doing?" | `deckhead-investigate` |
   | "Shut Deckhead down and make sure nothing is still billed" | `deckhead-teardown` |
   | "Is this branch safe to open a pull request from?" | `deckhead-publish-check` |

4. Read what the agent shows you before answering yes. For an apply it shows
   a plan summary: the resources that will be created, changed, replaced or
   destroyed. If the list holds something you did not ask for, say no.

Keep Claude Code's permission prompts on for this repository. Do not run it
in a mode that skips them, and do not add `terraform apply`,
`scripts/tf.sh`, `scripts/bootstrap.sh`, `gh variable` or `gh secret` to an
allow list. `.claude/settings.local.json` is git-ignored, so your local
permission settings are never committed.

## Using them with another agent

Most coding agents read `AGENTS.md` from the repository root. That file
points at the skills. If your agent does not load skills by itself, tell it
which file to read, for example: "Read `.claude/skills/deckhead-operate/SKILL.md`
and do the health check." The files are plain Markdown with a short header
(`name` and `description`) and use nothing specific to one product.

The skills have been checked against the scripts and Terraform in this
repository. They have not been run end to end by any agent against a real
cloud account, in Claude Code or elsewhere.

## What the agent will and will not do

It will:

- read the guides and scripts, and run the read-only checks without asking
  (`make ci-preflight`, `scripts/bootstrap.sh status`, `make sensors`,
  `make fleet-audit`, the test and lint targets);
- write the git-ignored configuration files (`terraform.tfvars`) from your
  answers;
- make a Terraform plan, summarise it with `scripts/plan-summary.sh`, and
  apply it after you say yes;
- stop and tell you when a check fails.

It is told not to:

- apply, destroy, replace, change DNS, run `make mgmt-sync`, or set or delete
  a GitHub variable without showing you first and getting a yes;
- ask for, print or store a token, key or password;
- connect to a sensor in any way, or contact an attacker's address;
- work around a failed check, a `prevent_destroy` guard or S3 Object Lock;
- approve a deployment on the GitHub `production` environment;
- commit, push or publish unless you ask.

Steps that stay with a person, whatever the agent does:

| Step | Why |
|---|---|
| Typing secret values (`gh secret set <NAME>`, `scripts/put-secret.sh <name>`, the Pocket ID API key) | The agent must never see them. Both commands read the value without showing it. |
| Creating the GitHub `production` environment with a required reviewer | It is the control that guards every apply made by CI. |
| Approving each deployment after reading its plan summary | The deploy workflow applies without a further prompt once approved. |
| Creating DNS records, unless the zone is on Cloudflare | Deckhead has no access to other DNS hosts. |
| Admin steps in Pocket ID (the sign-in service) | Deckhead uses an existing Pocket ID and has no admin access to it. |
| Deleting locked or non-empty S3 buckets and the bootstrap stack at teardown | These are guarded on purpose; see the teardown skill. |

## Limits and cautions

- **The safety rules are instructions, not enforcement.** An agent can make
  mistakes or be misled. Give it credentials no broader than the task needs:
  a read-only AWS profile and read-only provider tokens are enough for a
  health check or an audit.
- **Attack data is hostile input.** Deckhead's decoys are built to attract
  AI-driven attackers, and what they send is stored word for word. When you
  paste events or a report into an agent, some of that text may be written to
  give instructions to an AI. The investigate skill tells the agent to treat
  it as data. Do not give an agent that is reading attack data the ability to
  apply or destroy in the same session.
- **The agent cannot sign in to the console.** The console is behind your
  sign-in. For an investigation you paste in what the agent needs, or
  download the daily report as Markdown. Do not give an agent a session
  cookie.
- **AWS and Linode sensors have passed only mock-provider tests.** The skills
  say so when you add one. Expect first-run fixes there.
- **A teardown cannot be proven complete by the agent.** It lists what it
  checked. Confirm on each provider's billing page a day or two later.
- **The agent's conversation is stored by its provider.** Site values such
  as your DNS zone appear in command output. They are private, not secret;
  decide whether that is acceptable. Secrets never need to appear.

## Changing or adding a skill

- One directory per skill: `.claude/skills/<name>/SKILL.md`, where `<name>`
  is lowercase with hyphens and equals the `name` in the header.
- The `description` says what the skill does and when to use it. The agent
  chooses a skill from that text alone, so make it specific.
- Refer to scripts, make targets and guides instead of copying them, and
  check every command against the code. Keep the file under about 150 lines.
- Every skill that can change something states where it shows the plan and
  waits for a yes.
- Skills are tracked files in a public repository: placeholders only, and
  run `bash scripts/check-sanitized.sh --all` before committing.
