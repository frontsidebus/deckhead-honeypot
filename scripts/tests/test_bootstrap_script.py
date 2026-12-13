"""scripts/bootstrap.sh against stub terraform, aws and gh. Nothing leaves the machine."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "bootstrap.sh"
PREFIX = "repo:owner@1/deckhead@2"

TERRAFORM = r"""#!/usr/bin/env bash
dir=""
[[ $1 == -chdir=* ]] && { dir=${1#-chdir=}; shift; }
echo "terraform $*" >> "$STUB_LOG"
case $1 in
  version) echo '{"terraform_version":"1.16.3"}' ;;
  init)
    if [[ " $* " == *" -migrate-state "* ]]; then
      [[ -n ${STUB_MIGRATE_FAIL:-} ]] && exit 1
      touch "$STUB_DIR/migrated"
    fi ;;
  plan) touch "$dir/tfplan"; exit "${STUB_PLAN_RC:-2}" ;;
  apply) echo '{}' > "$dir/terraform.tfstate"; touch "$STUB_DIR/applied" ;;
  state)
    [[ -f $STUB_DIR/applied ]] || exit 0
    n=3; [[ -f $STUB_DIR/migrated ]] && n=${STUB_REMOTE_COUNT:-3}
    for ((i = 0; i < n; i++)); do echo "aws_thing.r$i"; done ;;
  output)
    [[ -f $STUB_DIR/applied ]] || { echo '{}'; exit 0; }
    cat <<'JSON'
{"state_bucket_name":{"value":"deckhead-tfstate-123456789012"},
 "state_kms_key_arn":{"value":"arn:aws:kms:us-east-1:123456789012:key/abc"},
 "plan_role_arn":{"value":"arn:aws:iam::123456789012:role/deckhead-gha-plan"},
 "apply_role_arn":{"value":"arn:aws:iam::123456789012:role/deckhead-gha-apply"},
 "backend_config":{"value":{"region":"us-east-1"}}}
JSON
    ;;
esac
exit 0
"""

AWS = r"""#!/usr/bin/env bash
echo "aws $*" >> "$STUB_LOG"
case "$1 $2" in
  "sts get-caller-identity") echo '{"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/op"}' ;;
  "iam list-open-id-connect-providers") echo "${STUB_OIDC:-}" ;;
esac
"""

GH = r"""#!/usr/bin/env bash
echo "gh $*" >> "$STUB_LOG"
case "$1 $2" in
  "auth status") ;;
  "repo view") echo "owner/deckhead" ;;
  "api repos/owner/deckhead/actions/oidc/customization/sub") echo "${STUB_PREFIX}" ;;
  "secret set") cat > "$STUB_DIR/secret" ;;
esac
"""


@pytest.fixture
def box(tmp_path: Path) -> Path:
    boot = tmp_path / "root" / "terraform" / "bootstrap"
    boot.mkdir(parents=True)
    shutil.copy(REPO / "terraform/bootstrap/backend.tf.example", boot)
    for stack in ("core", "fleet", "zone"):
        (tmp_path / "root" / "terraform" / "stacks" / stack).mkdir(parents=True)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("terraform", TERRAFORM), ("aws", AWS), ("gh", GH)):
        path = bindir / name
        path.write_text(body)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return tmp_path


def run(box: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    full = {
        **os.environ,
        "PATH": f"{box / 'bin'}:{os.environ['PATH']}",
        "DECKHEAD_ROOT": str(box / "root"),
        "STUB_DIR": str(box),
        "STUB_LOG": str(box / "log"),
        "STUB_PREFIX": PREFIX,
        "NO_COLOR": "1",
        **env,
    }
    full.pop("AWS_PROFILE", None)
    return subprocess.run(
        ["bash", str(SCRIPT), *args], capture_output=True, text=True, env=full, check=False, stdin=subprocess.DEVNULL
    )


def log(box: Path) -> str:
    path = box / "log"
    return path.read_text() if path.exists() else ""


def boot(box: Path) -> Path:
    return box / "root" / "terraform" / "bootstrap"


def test_help_shows_banner_and_commands(box: Path) -> None:
    r = run(box, "help")
    assert r.returncode == 0
    assert "█████▄" in r.stdout and "migrate" in r.stdout
    assert "█" not in run(box, "help", "--no-banner").stdout
    assert log(box) == ""


def test_banner_rows_are_the_same_width(box: Path) -> None:
    rows = [line for line in run(box, "help").stdout.splitlines() if "█" in line]
    assert len(rows) == 5 and len({len(row) for row in rows}) == 1


def test_no_colour_codes_when_not_a_terminal(box: Path) -> None:
    assert "\x1b" not in run(box, "help", NO_COLOR="").stdout


@pytest.mark.parametrize("args", [["frobnicate"], ["--bogus"], ["plan", "extra"], ["plan", "--repo"]])
def test_bad_usage_exits_2_and_runs_nothing(box: Path, args: list[str]) -> None:
    assert run(box, *args).returncode == 2
    assert log(box) == ""


def test_plan_writes_tfvars_and_creates_provider_when_absent(box: Path) -> None:
    r = run(box, "plan")
    assert r.returncode == 0, r.stderr
    tfvars = (boot(box) / "terraform.tfvars").read_text()
    assert f'github_sub_claim_prefix = "{PREFIX}"' in tfvars
    assert "create_oidc_provider    = true" in tfvars
    assert "terraform apply" not in log(box)


def test_existing_oidc_provider_is_reused(box: Path) -> None:
    arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    assert run(box, "plan", STUB_OIDC=arn).returncode == 0
    assert "create_oidc_provider    = false" in (boot(box) / "terraform.tfvars").read_text()


def test_existing_tfvars_is_never_rewritten(box: Path) -> None:
    (boot(box) / "terraform.tfvars").write_text("mine\n")
    assert run(box, "plan", "--region", "eu-west-1").returncode == 0
    assert (boot(box) / "terraform.tfvars").read_text() == "mine\n"


@pytest.mark.parametrize("prefix", ["", "repo:owner/*", "repo:a/b:ref:refs/heads/main"])
def test_bad_subject_prefix_is_rejected(box: Path, prefix: str) -> None:
    r = run(box, "plan", STUB_PREFIX=prefix)
    assert r.returncode == 1
    assert not (boot(box) / "terraform.tfvars").exists()
    assert "terraform plan" not in log(box)


def test_apply_refuses_without_a_terminal_or_yes(box: Path) -> None:
    r = run(box, "apply")
    assert r.returncode == 1 and "--yes" in r.stderr
    assert "terraform apply" not in log(box)


def test_apply_names_the_account_and_skips_when_nothing_changes(box: Path) -> None:
    (box / "applied").touch()
    r = run(box, "apply", STUB_PLAN_RC="0")
    assert r.returncode == 0, r.stderr
    assert "123456789012" in r.stdout
    assert "terraform apply" not in log(box)
    assert not (boot(box) / "tfplan").exists()


def test_plan_failure_stops_before_apply(box: Path) -> None:
    assert run(box, "apply", "--yes", STUB_PLAN_RC="1").returncode == 1
    assert "terraform apply" not in log(box)


def test_up_applies_migrates_and_writes_backends(box: Path) -> None:
    r = run(box, "up", "--yes")
    assert r.returncode == 0, r.stderr
    calls = log(box)
    assert calls.index("terraform plan") < calls.index("terraform apply") < calls.index("-migrate-state")
    assert (boot(box) / "backend.tf").exists()
    assert not (boot(box) / "terraform.tfstate").exists()
    assert 'key          = "bootstrap/terraform.tfstate"' in (boot(box) / "backend.hcl").read_text()
    for stack in ("core", "fleet", "zone"):
        text = (box / "root/terraform/stacks" / stack / "backend.hcl").read_text()
        assert f'key          = "{stack}/terraform.tfstate"' in text
        assert 'bucket       = "deckhead-tfstate-123456789012"' in text
        assert 'kms_key_id   = "arn:aws:kms:us-east-1:123456789012:key/abc"' in text
    assert "gh variable set" not in calls and "gh secret set" not in calls


def test_up_twice_does_not_migrate_or_rewrite_again(box: Path) -> None:
    assert run(box, "up", "--yes").returncode == 0
    (box / "log").unlink()
    r = run(box, "up", "--yes", STUB_PLAN_RC="0")
    assert r.returncode == 0, r.stderr
    assert "-migrate-state" not in log(box) and "terraform apply" not in log(box)
    assert "-backend-config=backend.hcl" in log(box)


def test_migrate_keeps_local_state_when_counts_differ(box: Path) -> None:
    (box / "applied").touch()
    (boot(box) / "terraform.tfstate").write_text("{}")
    r = run(box, "migrate", "--yes", STUB_REMOTE_COUNT="2")
    assert r.returncode == 1
    assert (boot(box) / "terraform.tfstate").exists()


def test_failed_migration_removes_backend_tf(box: Path) -> None:
    (box / "applied").touch()
    (boot(box) / "terraform.tfstate").write_text("{}")
    assert run(box, "migrate", "--yes", STUB_MIGRATE_FAIL="1").returncode == 1
    assert not (boot(box) / "backend.tf").exists()
    assert (boot(box) / "terraform.tfstate").exists()


def test_migrate_before_apply_is_refused(box: Path) -> None:
    assert run(box, "migrate", "--yes").returncode == 1
    assert not (boot(box) / "backend.tf").exists()


def test_backends_keeps_existing_files_unless_forced(box: Path) -> None:
    (box / "applied").touch()
    mine = box / "root/terraform/stacks/core/backend.hcl"
    mine.write_text("mine\n")
    assert run(box, "backends").returncode == 0
    assert mine.read_text() == "mine\n"
    assert (box / "root/terraform/stacks/zone/backend.hcl").exists()
    assert run(box, "backends", "--force").returncode == 0
    assert "core/terraform.tfstate" in mine.read_text()


def test_backend_files_are_private(box: Path) -> None:
    (box / "applied").touch()
    assert run(box, "backends").returncode == 0
    mode = (box / "root/terraform/stacks/zone/backend.hcl").stat().st_mode
    assert stat.S_IMODE(mode) == 0o600


def test_github_needs_confirmation_then_sets_values(box: Path) -> None:
    (box / "applied").touch()
    assert run(box, "github").returncode == 1
    assert "gh variable set" not in log(box)
    r = run(box, "github", "--yes")
    assert r.returncode == 0, r.stderr
    calls = log(box)
    for name in ("AWS_PLAN_ROLE_ARN", "AWS_APPLY_ROLE_ARN", "TF_STATE_BUCKET"):
        assert f"gh variable set {name} -R owner/deckhead" in calls
    # The workflows take the core region from this variable; it is the region bootstrap was applied in.
    assert "gh variable set DECKHEAD_AWS_REGION -R owner/deckhead --body us-east-1" in calls
    assert "gh secret set TF_STATE_KMS_KEY_ARN -R owner/deckhead" in calls
    assert "key/abc" not in calls  # the secret goes over stdin, not argv
    assert (box / "secret").read_text().strip().endswith("key/abc")


def test_status_changes_nothing(box: Path) -> None:
    r = run(box, "status")
    assert r.returncode == 0, r.stderr
    assert "not applied yet" in r.stdout
    assert "terraform" not in log(box)


@pytest.mark.parametrize("command", ["up", "plan", "apply", "migrate", "backends", "github"])
def test_a_backend_tf_without_backend_hcl_stops_before_anything_is_written(box: Path, command: str) -> None:
    # A clone that carries another deployment's backend.tf, or a second checkout of a
    # bootstrapped repository: the script cannot tell which, so it names both and does nothing.
    shutil.copy(boot(box) / "backend.tf.example", boot(box) / "backend.tf")
    r = run(box, command, "--yes")
    assert r.returncode == 1
    assert "backend.hcl.example" in r.stderr and "Delete terraform/bootstrap/backend.tf" in r.stderr
    assert not (boot(box) / "terraform.tfvars").exists()
    assert "terraform init" not in log(box) and "terraform plan" not in log(box)
    assert "gh variable set" not in log(box)


def test_deleting_a_stray_backend_tf_lets_a_first_bootstrap_run(box: Path) -> None:
    shutil.copy(boot(box) / "backend.tf.example", boot(box) / "backend.tf")
    assert run(box, "up", "--yes").returncode == 1
    (boot(box) / "backend.tf").unlink()
    r = run(box, "up", "--yes")
    assert r.returncode == 0, r.stderr
    # migrate writes the same file back, so the checkout ends with no change to commit for it.
    assert (boot(box) / "backend.tf").read_text() == (boot(box) / "backend.tf.example").read_text()


def test_status_says_when_backend_tf_has_no_backend_hcl(box: Path) -> None:
    shutil.copy(boot(box) / "backend.tf.example", boot(box) / "backend.tf")
    r = run(box, "status")
    assert r.returncode == 0 and "backend.hcl does not" in r.stderr
    assert "state is in the bucket" not in r.stdout


def test_the_example_and_the_tracked_backend_file_are_the_same(box: Path) -> None:
    # The public copy leaves backend.tf out (.gitattributes) and migrate makes it from the
    # example. If the two drift, a maintainer's checkout and a new user's would differ.
    tracked = REPO / "terraform/bootstrap/backend.tf"
    if tracked.exists():
        assert tracked.read_text() == (REPO / "terraform/bootstrap/backend.tf.example").read_text()
