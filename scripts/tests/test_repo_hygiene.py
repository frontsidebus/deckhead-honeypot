"""The rules that keep CI safe in a public repository, checked against the files themselves:
pinned actions, minimal permissions, no trigger that hands secrets to a fork, deploy workflows
that skip themselves where nothing is deployed, and lists that have to stay in step."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((REPO / ".github/workflows").glob("*.yml"))
IDS = [w.name for w in WORKFLOWS]
# Set by scripts/bootstrap.sh in a repository that deploys, and nowhere else.
DEPLOY_GUARD = "vars.AWS_PLAN_ROLE_ARN != ''"
# Workflows that touch a cloud account. Every other workflow must work without any secret.
DEPLOYING = {"deploy.yml", "fleet-audit.yml"}
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*$")
IMAGE = re.compile(r"\b[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}\b")


def load(path: Path) -> dict:
    doc = yaml.safe_load(path.read_text())
    doc["on"] = doc.pop(True, doc.get("on"))      # YAML 1.1 reads the key `on` as a boolean
    return doc


def steps(doc: dict):
    for name, job in doc["jobs"].items():
        for step in job.get("steps", []):
            yield name, step


def test_there_are_workflows_to_check() -> None:
    assert {"ci.yml", "deploy.yml", "fleet-audit.yml"} <= set(IDS)


@pytest.mark.parametrize("path", WORKFLOWS, ids=IDS)
def test_every_action_is_pinned_by_commit_sha_with_its_version(path: Path) -> None:
    uses = [l.split("uses:", 1)[1].strip() for l in path.read_text().splitlines() if re.match(r"\s*(- )?uses:", l)]
    assert uses, "expected at least a checkout"
    assert [u for u in uses if not PINNED.match(u)] == []


@pytest.mark.parametrize("path", WORKFLOWS, ids=IDS)
def test_the_default_token_is_read_only_and_jobs_add_only_what_they_need(path: Path) -> None:
    doc = load(path)
    assert doc["permissions"] == {"contents": "read"}
    allowed = {("contents", "read"), ("pull-requests", "read")}
    if path.name in DEPLOYING:
        allowed.add(("id-token", "write"))        # OIDC: the only way these jobs get a cloud role
    if path.name == "fleet-audit.yml":
        allowed.add(("actions", "read"))          # asks whether a deploy run is in progress
    for name, job in doc["jobs"].items():
        assert set(job.get("permissions", {}).items()) <= allowed, name


@pytest.mark.parametrize("path", WORKFLOWS, ids=IDS)
def test_no_trigger_runs_a_fork_s_code_with_secrets(path: Path) -> None:
    triggers = load(path)["on"]
    names = set(triggers) if isinstance(triggers, dict) else set([triggers] if isinstance(triggers, str) else triggers)
    assert not names & {"pull_request_target", "workflow_run", "issue_comment", "issues"}
    assert names <= {"push", "pull_request", "schedule", "workflow_dispatch"}


@pytest.mark.parametrize("path", WORKFLOWS, ids=IDS)
def test_checkouts_do_not_leave_the_token_behind_and_runs_are_serialised(path: Path) -> None:
    doc = load(path)
    assert doc["concurrency"]["group"]
    checkouts = [s for _, s in steps(doc) if s.get("uses", "").startswith("actions/checkout@")]
    assert checkouts and all(s.get("with", {}).get("persist-credentials") is False for s in checkouts)


def test_no_workflow_decides_whom_to_trust_by_the_actor() -> None:
    # The actor is whoever caused the latest event, not whoever wrote the change. Comments may name it.
    for path in WORKFLOWS:
        parsed = yaml.safe_dump(load(path))
        assert "github.actor" not in parsed and "github.triggering_actor" not in parsed, path.name


def test_each_workflow_has_a_concurrency_group_of_its_own() -> None:
    # GitHub keeps one pending run per group and cancels the older one: a second workflow in the
    # deploy group can cancel a deploy that is waiting its turn.
    groups = [load(p)["concurrency"]["group"].split("-${{")[0] for p in WORKFLOWS]
    assert len(set(groups)) == len(groups), groups
    assert load(REPO / ".github/workflows/deploy.yml")["concurrency"] == {"group": "deploy", "cancel-in-progress": False}


@pytest.mark.parametrize("path", [w for w in WORKFLOWS if w.name in DEPLOYING], ids=sorted(DEPLOYING))
def test_deploying_workflows_skip_every_job_where_nothing_is_deployed(path: Path) -> None:
    # A fresh clone, a fork and the public copy have no repository variables, so each job's
    # condition is false there and the run ends green without asking for a secret.
    for name, job in load(path)["jobs"].items():
        condition = " ".join(str(job.get("if", "")).split())
        assert re.match(r"vars\.(AWS_PLAN_ROLE_ARN|DECKHEAD_SENSORS) != '' ?(&&|$)", condition), name


def test_deploy_keeps_cloud_roles_away_from_forks_and_behind_the_environment() -> None:
    jobs = load(REPO / ".github/workflows/deploy.yml")["jobs"]
    plan = " ".join(jobs["plan"]["if"].split())
    assert plan.startswith(DEPLOY_GUARD + " &&")
    assert "github.event.pull_request.head.repo.full_name == github.repository" in plan
    # By author, never by github.actor: the actor changes when a maintainer pushes to Dependabot's branch.
    assert "github.event.pull_request.user.login != 'dependabot[bot]'" in plan and "github.actor" not in plan
    apply = jobs["apply"]
    assert apply["environment"] == "production" and apply["needs"] == "plan"
    assert " ".join(apply["if"].split()) == (
        DEPLOY_GUARD + " && github.ref == 'refs/heads/main' && github.event_name != 'pull_request'")
    # The read-only role plans and only the gated job gets the role that can change things.
    text = (REPO / ".github/workflows/deploy.yml").read_text()
    assert text.count("role-to-assume: ${{ vars.AWS_APPLY_ROLE_ARN }}") == 1
    for name, step in steps(load(REPO / ".github/workflows/deploy.yml")):
        role = step.get("with", {}).get("role-to-assume", "")
        assert not role or role == "${{ vars.AWS_%s_ROLE_ARN }}" % name.upper()
    assert "-auto-approve" not in yaml.safe_dump(jobs["plan"])


def test_only_the_gated_apply_job_ever_gets_the_role_that_can_change_things() -> None:
    # id-token: write lets a job ask for a role. Everywhere but the apply job, which waits for a reviewer,
    # the role asked for is the read-only plan role; no workflow stores an AWS key instead.
    asked = []
    for path in WORKFLOWS:
        text = path.read_text()
        assert "aws-access-key-id" not in text and not re.search(r"secrets\.AWS_", text), path.name
        doc = load(path)
        for name, step in steps(doc):
            role = step.get("with", {}).get("role-to-assume")
            if role:
                asked.append((path.name, name, role))
                assert doc["jobs"][name]["permissions"].get("id-token") == "write", (path.name, name)
        for name, job in doc["jobs"].items():
            if job.get("permissions", {}).get("id-token") == "write":
                assert [a for a in asked if a[:2] == (path.name, name)], "id-token: write with no role to assume"
    assert sorted(asked) == [("deploy.yml", "apply", "${{ vars.AWS_APPLY_ROLE_ARN }}"),
                             ("deploy.yml", "plan", "${{ vars.AWS_PLAN_ROLE_ARN }}"),
                             ("fleet-audit.yml", "audit", "${{ vars.AWS_PLAN_ROLE_ARN }}")]
    assert "environment" not in load(REPO / ".github/workflows/fleet-audit.yml")["jobs"]["audit"]


def test_the_deploying_workflows_agree_on_the_core_region_and_default_to_us_east_1() -> None:
    # One optional repository variable moves everything; unset, nothing changes for a fleet in us-east-1.
    region = "${{ vars.DECKHEAD_AWS_REGION || 'us-east-1' }}"
    deploy = load(REPO / ".github/workflows/deploy.yml")["env"]
    assert deploy["AWS_REGION"] == deploy["TF_VAR_region"] == deploy["TF_VAR_core_state_region"] == region
    assert load(REPO / ".github/workflows/fleet-audit.yml")["env"]["AWS_REGION"] == region
    for path in WORKFLOWS:
        assert not re.search(r"aws-region: (?!\$\{\{ env\.AWS_REGION \}\})", path.read_text()), path.name


def preflight_names(mode: str) -> set[str]:
    """Every name scripts/ci-preflight.sh looks at in one of its workflow modes, read from the script."""
    names = set()
    for line in (REPO / "scripts/ci-preflight.sh").read_text().splitlines():
        m = re.search(r"\b(?:need|optional|has) (?:variable|secret|env-secret) ([A-Z][A-Z0-9_]+)", line)
        if not m or (f"$mode == {mode} ]] ||" in line):
            continue
        names.add(m.group(1))
    return names | {"DECKHEAD_SENSORS", "DECKHEAD_AWS_REGION"}


@pytest.mark.parametrize("job", ["plan", "apply"])
def test_each_deploy_job_hands_preflight_exactly_the_names_it_checks(job: str) -> None:
    # A name preflight checks but the step does not pass would fail every run; one passed and not
    # checked is a secret in a step's environment for nothing.
    step = next(s for n, s in steps(load(REPO / ".github/workflows/deploy.yml")) if n == job and s.get("name") == "preflight")
    assert step["run"] == f"scripts/ci-preflight.sh {job}"
    # The state bucket and its key are in the workflow's own environment, for every step.
    shared = {"TF_STATE_BUCKET": "${{ vars.TF_STATE_BUCKET }}", "TF_STATE_KMS_KEY_ARN": "${{ secrets.TF_STATE_KMS_KEY_ARN }}"}
    assert shared.items() <= load(REPO / ".github/workflows/deploy.yml")["env"].items()
    assert set(step["env"]) == preflight_names(job) - set(shared)
    for name, value in step["env"].items():
        assert value in ("${{ vars.%s }}" % name, "${{ secrets.%s }}" % name), "passed under its GitHub name"
    assert steps_before(job, "preflight") == ["actions/checkout"], "nothing is installed or assumed before the check"


def steps_before(job: str, name: str) -> list[str]:
    out = []
    for n, s in steps(load(REPO / ".github/workflows/deploy.yml")):
        if n != job:
            continue
        if s.get("name") == name:
            return out
        out.append(s.get("uses", s.get("name", "")).split("@")[0])
    raise AssertionError(name)


@pytest.mark.parametrize("job,suffix", [("plan", "_READ"), ("apply", "")])
def test_every_fleet_step_gets_each_provider_token_and_plans_only_ever_the_read_only_one(job: str, suffix: str) -> None:
    # AWS sensors need no token: the job's role creates them. The other providers each have a pair.
    fleet = [s for n, s in steps(load(REPO / ".github/workflows/deploy.yml")) if n == job and "tf.sh fleet" in str(s.get("run", ""))]
    assert fleet
    for step in fleet:
        assert step["env"] == {"DIGITALOCEAN_TOKEN": "${{ secrets.DIGITALOCEAN_TOKEN%s }}" % suffix,
                               "LINODE_TOKEN": "${{ secrets.LINODE_TOKEN%s }}" % suffix}, step.get("name")


def test_deploy_cannot_turn_the_cleanup_step_into_a_full_apply() -> None:
    text = (REPO / ".github/workflows/deploy.yml").read_text()
    assert "targets=$(scripts/sensor-targets.sh)" in text and '"${targets[@]}"' in text
    assert not re.search(r"-target=module\.", text), "targets come from the script, not from a list kept here"


def test_ci_needs_no_secret_no_cloud_role_and_no_environment() -> None:
    text = (REPO / ".github/workflows/ci.yml").read_text()
    assert set(re.findall(r"secrets\.([A-Z0-9_]+)", text)) == {"DECKHEAD_FORBIDDEN_REGEX"}
    doc = load(REPO / ".github/workflows/ci.yml")
    assert "id-token" not in text and not [n for n, j in doc["jobs"].items() if "environment" in j]
    assert all("timeout-minutes" in j for j in doc["jobs"].values())


def test_untrusted_event_text_is_never_pasted_into_a_script() -> None:
    # Titles, branch names and bodies are attacker-controlled on a public repository.
    risky = re.compile(r"\$\{\{\s*github\.(event\.(pull_request\.(title|body|head\.ref)|issue|comment|review)|head_ref)")
    for path in WORKFLOWS:
        for name, step in steps(load(path)):
            assert not risky.search(str(step.get("run", ""))), (path.name, name)


def tftest_dirs() -> set[str]:
    found = set()
    for f in (REPO / "terraform").rglob("*.tftest.hcl"):
        if ".terraform" not in f.parts:
            d = f.parent
            found.add(str((d.parent if d.name == "tests" else d).relative_to(REPO)))
    return found


def test_every_terraform_test_suite_runs_in_make_and_in_ci() -> None:
    make = re.search(r"^TF_DIRS\s*:=\s*(.+)$", (REPO / "Makefile").read_text(), re.M).group(1).split()
    matrix = load(REPO / ".github/workflows/ci.yml")["jobs"]["terraform"]["strategy"]["matrix"]["dir"]
    assert sorted(make) == sorted(matrix)
    assert tftest_dirs() <= set(make), "add the new directory to TF_DIRS in the Makefile and to the ci.yml matrix"
    assert all((REPO / d).is_dir() for d in make)


def test_lint_images_are_pinned_by_tag_and_digest() -> None:
    for rel, marker, count in (("Makefile", "docker run", 2), ("scripts/secrets-scan.sh", "GITLEAKS_IMAGE=", 1)):
        images = [l for l in (REPO / rel).read_text().splitlines() if marker in l and not l.lstrip().startswith("#")]
        assert len(images) == count and all(IMAGE.search(l) for l in images), rel


def test_dependency_updates_cover_every_ecosystem_in_the_tree() -> None:
    updates = yaml.safe_load((REPO / ".github/dependabot.yml").read_text())["updates"]
    covered: dict[str, set[str]] = {}
    for u in updates:
        covered.setdefault(u["package-ecosystem"], set()).update(u.get("directories", [u.get("directory")]))
        assert u["schedule"]["interval"] in ("weekly", "monthly")
    assert set(covered) == {"github-actions", "pip", "terraform", "docker", "docker-compose"}
    assert covered["pip"] == {"/", "/apps/console", "/apps/decoy"}
    assert covered["terraform"] == {"/terraform/bootstrap", "/terraform/stacks/*", "/terraform/modules/*"}
    assert covered["docker"] == {"/" + str(p.parent.relative_to(REPO)) for p in REPO.glob("apps/*/Dockerfile")}


def test_the_files_an_open_source_project_needs_are_there() -> None:
    for name in ("LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", ".github/PULL_REQUEST_TEMPLATE.md",
                 ".github/ISSUE_TEMPLATE/bug_report.md", ".github/CODEOWNERS.example"):
        assert (REPO / name).is_file(), name
    assert (REPO / "LICENSE").read_text().startswith("MIT License\n\nCopyright (c) 2026 The Deckhead authors\n")
    # A real CODEOWNERS would publish real handles; the example carries placeholders only.
    assert not [p for p in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS") if (REPO / p).exists()]
    owners = set(re.findall(r"@\S+", (REPO / ".github/CODEOWNERS.example").read_text()))
    assert owners and all(o.startswith("@your-org/") for o in owners)
    security = (REPO / "SECURITY.md").read_text()
    assert "Report a vulnerability" in security and "@" not in security


def test_gitignore_names_what_must_never_be_committed_and_nothing_tracked_matches_it() -> None:
    ignore = (REPO / ".gitignore").read_text().splitlines()
    for name in ("*.tfvars", "*.tfstate", "backend.hcl", "*.pem", "*.key", ".env", ".sanitize-patterns"):
        assert name in ignore, name
    if not (REPO / ".git").exists():
        pytest.skip("not a git checkout")
    # Any name a variable file or a saved plan is likely to be given, not only Terraform's defaults:
    # both hold site values, and a plan holds the bait seed and the sensor private keys.
    must = ["terraform/stacks/fleet/terraform.tfvars", "terraform/stacks/fleet/prod.tfvars", "x.auto.tfvars",
            "terraform/stacks/core/secrets.tfvars.json", "terraform/stacks/fleet/plan.out", "tfplan", "a.tfplan",
            "fleet.plan", "a.tfplan.json", "terraform/bootstrap/backend.hcl"]
    keep = ["terraform/stacks/fleet/terraform.tfvars.example", "terraform/bootstrap/backend.hcl.example",
            "scripts/plan-summary.sh"]
    r = subprocess.run(["git", "check-ignore", "--no-index", *must, *keep], cwd=REPO, capture_output=True, text=True)
    assert r.stdout.split() == must
    r = subprocess.run(["git", "ls-files", "-ci", "--exclude-standard"], cwd=REPO, capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout == "", "scripts/export-public.sh would refuse this tree"


def test_sensor_targets_lists_the_fleet_s_sensor_modules_and_refuses_an_empty_list(tmp_path: Path) -> None:
    script = REPO / "scripts/sensor-targets.sh"
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    targets = r.stdout.split()
    # The tripwire comes last: its origin rule lists the sensors' addresses, which a replacement changes.
    assert targets == ["-target=module.sensor_aws", "-target=module.sensor_digitalocean", "-target=module.sensor_linode", "-target=module.tripwire"]
    assert all(re.fullmatch(r"-target=module\.sensor_[a-z0-9_]+", t) for t in targets[:-1]) and targets[:-1] == sorted(targets[:-1])

    (tmp_path / "main.tf").write_text(
        'module "identity" {\n}\nmodule "sensor_aws" {\n  source = "x"\n}\n# module "sensor_commented" {\n'
        'module "sensor_linode" {\n}\nresource "x" "sensor_fake" {\n}\n')
    (tmp_path / "more.tf").write_text('module "sensor_linode" {\n}\n')
    r = subprocess.run(["bash", str(script), str(tmp_path)], capture_output=True, text=True)
    assert r.stdout.split() == ["-target=module.sensor_aws", "-target=module.sensor_linode"]

    empty = tmp_path / "empty"
    empty.mkdir()
    # A tripwire with no sensor module is still nothing to finish.
    (empty / "main.tf").write_text('module "identity" {\n}\nmodule "tripwire" {\n}\n')
    for d in (empty, tmp_path / "missing"):
        r = subprocess.run(["bash", str(script), str(d)], capture_output=True, text=True)
        assert r.returncode == 1 and r.stdout == "" and "no module" in r.stderr
