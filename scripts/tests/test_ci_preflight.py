"""scripts/ci-preflight.sh: in CI against its own environment, locally against a stub gh."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "ci-preflight.sh"
SECRET = "fixture-value-not-a-real-secret"
SENSORS = json.dumps({"do-nyc3-01": {"provider": "digitalocean", "region": "nyc3"}})
LINODE = json.dumps({"li-us-east-01": {"provider": "linode", "region": "us-east", "size": "g6-standard-1"}})

PLAN = {
    "AWS_PLAN_ROLE_ARN": "arn:aws:iam::123456789012:role/deckhead-gha-plan",
    "TF_STATE_BUCKET": "deckhead-tfstate-123456789012",
    "TF_STATE_KMS_KEY_ARN": SECRET,
    "DECKHEAD_SENSORS": SENSORS,
    "DECKHEAD_ZONE": SECRET,
    "DECKHEAD_ID_HOST": SECRET,
    "DECKHEAD_LETSENCRYPT_EMAIL": SECRET,
    "DIGITALOCEAN_TOKEN_READ": SECRET,
}
APPLY = {
    **{k: v for k, v in PLAN.items() if k not in ("AWS_PLAN_ROLE_ARN", "DIGITALOCEAN_TOKEN_READ")},
    "AWS_APPLY_ROLE_ARN": "arn:aws:iam::123456789012:role/deckhead-gha-apply",
    "DIGITALOCEAN_TOKEN": SECRET,
}

# `gh variable list` and `gh secret list` answer from files of names; gh's own --jq is
# imitated with jq. Every call is logged so the tests can show nothing was written.
GH = r"""#!/usr/bin/env bash
echo "gh $*" >> "$STUB_LOG"
jqexpr=. env=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  [[ ${args[i]} == --jq ]] && jqexpr=${args[i + 1]}
  [[ ${args[i]} == --env ]] && env=${args[i + 1]}
done
case "$1 $2" in
  "auth status") [[ -z ${STUB_NO_AUTH:-} ]] || exit 1 ;;
  "repo view") echo "owner/deckhead" ;;
  "variable list") jq "$jqexpr" "$STUB_DIR/variables.json" ;;
  "secret list")
    if [[ -n $env ]]; then
      [[ -f $STUB_DIR/env-$env.json ]] || exit 1
      jq -r "$jqexpr" "$STUB_DIR/env-$env.json"
    else
      jq -r "$jqexpr" "$STUB_DIR/secrets.json"
    fi ;;
  *) echo "unexpected gh call" >&2; exit 1 ;;
esac
"""


def ci(mode: str, values: dict[str, str]) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ["PATH"], **values}
    return subprocess.run(["bash", str(SCRIPT), mode], capture_output=True, text=True, env=env, check=False)


def github(
    tmp_path: Path,
    variables: dict[str, str],
    secrets: list[str],
    env_secrets: list[str] | None,
    *args: str,
    **extra: str,
) -> subprocess.CompletedProcess[str]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    gh = bindir / "gh"
    gh.write_text(GH)
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "variables.json").write_text(json.dumps([{"name": k, "value": v} for k, v in variables.items()]))
    (tmp_path / "secrets.json").write_text(json.dumps([{"name": n} for n in secrets]))
    if env_secrets is not None:
        (tmp_path / "env-production.json").write_text(json.dumps([{"name": n} for n in env_secrets]))
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "STUB_DIR": str(tmp_path),
        "STUB_LOG": str(tmp_path / "log"),
        "DECKHEAD_ROOT": str(tmp_path),
        **extra,
    }
    return subprocess.run(["bash", str(SCRIPT), "github", *args], capture_output=True, text=True, env=env, check=False)


VARIABLES = {
    "AWS_PLAN_ROLE_ARN": "x",
    "AWS_APPLY_ROLE_ARN": "x",
    "TF_STATE_BUCKET": "x",
    "DECKHEAD_SENSORS": SENSORS,
}
SECRETS = [
    "TF_STATE_KMS_KEY_ARN",
    "DECKHEAD_ZONE",
    "DECKHEAD_ID_HOST",
    "DECKHEAD_LETSENCRYPT_EMAIL",
    "DIGITALOCEAN_TOKEN_READ",
]


def test_plan_passes_with_the_required_values_and_prints_none_of_them() -> None:
    r = ci("plan", PLAN)
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout + r.stderr
    assert SECRET not in out and "nyc3" not in out and "123456789012" not in out
    assert "not set  secret              DECKHEAD_ALARM_EMAIL (optional" in out
    assert "LINODE" not in out and "CLOUDFLARE_API_TOKEN" not in out


@pytest.mark.parametrize("name", sorted(PLAN))
def test_plan_names_each_missing_value(name: str) -> None:
    r = ci("plan", {k: v for k, v in PLAN.items() if k != name})
    assert r.returncode == 1
    assert name in r.stderr and "first-deploy.md" in r.stderr
    assert SECRET not in r.stdout + r.stderr


def test_an_empty_value_is_a_missing_one() -> None:
    r = ci("plan", {**PLAN, "DECKHEAD_ZONE": ""})
    assert r.returncode == 1 and "DECKHEAD_ZONE" in r.stderr


def test_every_missing_name_is_listed_at_once() -> None:
    r = ci("plan", {"DECKHEAD_SENSORS": SENSORS})
    assert r.returncode == 1
    for name in PLAN:
        assert (name in r.stderr) == (name != "DECKHEAD_SENSORS")


@pytest.mark.parametrize("mode,values", [("plan", PLAN), ("apply", APPLY)])
@pytest.mark.parametrize(
    "sensors,why",
    [
        (None, "is not set"),
        ("", "is not set"),
        ("  \n", "is not set"),
        ('{"do-nyc3-01": {"provider": "digitalocean", "region": "nyc3"', "is not valid JSON"),
        ("do-nyc3-01", "is not valid JSON"),
        ("{}", "is an empty map"),
        ("[]", "is not a JSON object"),
        ("null", "is not a JSON object"),
        ('"do-nyc3-01"', "is not a JSON object"),
        ('{"do-nyc3-01": "nyc3"}', "is not a JSON object"),
    ],
)
def test_unusable_sensors_stop_the_job(mode: str, values: dict[str, str], sensors: str | None, why: str) -> None:
    env = {k: v for k, v in values.items() if k != "DECKHEAD_SENSORS"}
    if sensors is not None:
        env["DECKHEAD_SENSORS"] = sensors
    r = ci(mode, env)
    assert r.returncode == 1
    assert f"DECKHEAD_SENSORS {why}" in r.stdout
    assert "DECKHEAD_SENSORS" in r.stderr and "nyc3" not in r.stdout + r.stderr


def test_apply_checks_the_apply_side_names() -> None:
    assert ci("apply", APPLY).returncode == 0
    r = ci("apply", {k: v for k, v in APPLY.items() if k not in ("DIGITALOCEAN_TOKEN", "AWS_APPLY_ROLE_ARN")})
    assert r.returncode == 1
    assert "DIGITALOCEAN_TOKEN" in r.stderr and "AWS_APPLY_ROLE_ARN" in r.stderr
    assert "DIGITALOCEAN_TOKEN_READ" not in r.stdout + r.stderr and "AWS_PLAN_ROLE_ARN" not in r.stdout + r.stderr


def test_linode_token_is_only_needed_with_a_linode_sensor() -> None:
    assert ci("plan", PLAN).returncode == 0
    both = json.dumps({**json.loads(SENSORS), **json.loads(LINODE)})
    r = ci("plan", {**PLAN, "DECKHEAD_SENSORS": both})
    assert r.returncode == 1 and "LINODE_TOKEN_READ" in r.stderr
    assert ci("plan", {**PLAN, "DECKHEAD_SENSORS": both, "LINODE_TOKEN_READ": SECRET}).returncode == 0
    only = {k: v for k, v in PLAN.items() if k != "DIGITALOCEAN_TOKEN_READ"}
    assert ci("plan", {**only, "DECKHEAD_SENSORS": LINODE, "LINODE_TOKEN_READ": SECRET}).returncode == 0


def test_cloudflare_tokens_are_needed_once_the_zone_id_is_set() -> None:
    r = ci("plan", {**PLAN, "CLOUDFLARE_ZONE_ID": SECRET})
    assert r.returncode == 1 and "CLOUDFLARE_API_TOKEN_READ" in r.stderr
    assert ci("plan", {**PLAN, "CLOUDFLARE_ZONE_ID": SECRET, "CLOUDFLARE_API_TOKEN_READ": SECRET}).returncode == 0
    r = ci("apply", {**APPLY, "CLOUDFLARE_ZONE_ID": SECRET, "CLOUDFLARE_API_TOKEN_READ": SECRET})
    assert r.returncode == 1 and "CLOUDFLARE_API_TOKEN" in r.stderr


def test_failure_is_annotated_in_actions() -> None:
    r = ci("plan", {**PLAN, "DECKHEAD_ZONE": "", "GITHUB_ACTIONS": "true"})
    assert "::error title=deploy preflight::missing or unusable: DECKHEAD_ZONE" in r.stdout


@pytest.mark.parametrize("args", [[], ["nonsense"], ["plan", "--repo", "owner/deckhead"], ["github", "--repo"]])
def test_bad_invocation(args: list[str]) -> None:
    r = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, check=False)
    assert r.returncode == 2 and "usage" in r.stderr


def test_github_passes_when_everything_is_set(tmp_path: Path) -> None:
    r = github(tmp_path, VARIABLES, SECRETS, ["DIGITALOCEAN_TOKEN"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "owner/deckhead" in r.stdout and "nyc3" not in r.stdout
    assert "ok       secret (production) DIGITALOCEAN_TOKEN" in r.stdout
    calls = (tmp_path / "log").read_text()
    assert " set " not in calls and "delete" not in calls and "api" not in calls


def test_github_reports_the_half_done_hand_over(tmp_path: Path) -> None:
    # What `scripts/bootstrap.sh github` alone leaves behind.
    variables = {k: v for k, v in VARIABLES.items() if k != "DECKHEAD_SENSORS"}
    r = github(tmp_path, variables, ["TF_STATE_KMS_KEY_ARN"], None)
    assert r.returncode == 1
    for name in (
        "DECKHEAD_SENSORS",
        "DECKHEAD_ZONE",
        "DECKHEAD_ID_HOST",
        "DECKHEAD_LETSENCRYPT_EMAIL",
        "DIGITALOCEAN_TOKEN_READ",
        "DIGITALOCEAN_TOKEN",
    ):
        assert name in r.stderr
    assert "AWS_PLAN_ROLE_ARN" not in r.stderr and "DECKHEAD_ALARM_EMAIL" not in r.stderr
    assert "environment 'production' does not exist" in r.stdout


def test_github_wants_the_apply_token_where_the_apply_job_can_see_it(tmp_path: Path) -> None:
    r = github(tmp_path, VARIABLES, SECRETS, [])
    assert r.returncode == 1 and "DIGITALOCEAN_TOKEN" in r.stderr
    assert github(tmp_path, VARIABLES, [*SECRETS, "DIGITALOCEAN_TOKEN"], []).returncode == 0


def test_github_checks_the_sensors_value(tmp_path: Path) -> None:
    r = github(tmp_path, {**VARIABLES, "DECKHEAD_SENSORS": "{}"}, SECRETS, ["DIGITALOCEAN_TOKEN"])
    assert r.returncode == 1 and "DECKHEAD_SENSORS is an empty map" in r.stdout


def test_github_takes_the_repository_from_the_command_line(tmp_path: Path) -> None:
    r = github(tmp_path, VARIABLES, SECRETS, ["DIGITALOCEAN_TOKEN"], "--repo", "other/fork")
    assert r.returncode == 0 and "other/fork" in r.stdout
    assert "repo view" not in (tmp_path / "log").read_text()


def test_github_stops_when_gh_is_not_signed_in(tmp_path: Path) -> None:
    r = github(tmp_path, VARIABLES, SECRETS, [], STUB_NO_AUTH="1")
    assert r.returncode == 2 and "gh auth login" in r.stderr
