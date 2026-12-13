"""One DECKHEAD_SENSORS value, with a sensor on each provider, taken through every tool that reads it
in the order a deployment does: the preflight of the plan and apply jobs, the sensor ids handed to
the core stack, the cleanup targets, and the daily audit of what the apply left running.

Offline: the provider APIs are the fakes from test_fleet_audit.py. Terraform itself is not run here;
the same three sensors are applied on mock providers by terraform/stacks/fleet/tests/parity.tftest.hcl,
and this test fails if the two stop describing the same fleet."""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from test_fleet_audit import FAKE_AWS, FAKE_CURL, LINODE_TOKEN, TOKEN, droplet, ec2, linode

REPO = Path(__file__).resolve().parents[2]
SECRET = "fixture-value-not-a-real-secret"
FLEET = {
    "do-nyc3-01": {"provider": "digitalocean", "region": "nyc3"},
    "li-us-east-01": {"provider": "linode", "region": "us-east"},
    "aws-eu-central-1-01": {"provider": "aws", "region": "eu-central-1"},
}
SITE = {"TF_STATE_BUCKET": "deckhead-tfstate-123456789012", "TF_STATE_KMS_KEY_ARN": SECRET, "DECKHEAD_ZONE": SECRET,
        "DECKHEAD_ID_HOST": SECRET, "DECKHEAD_LETSENCRYPT_EMAIL": SECRET, "DECKHEAD_SENSORS": json.dumps(FLEET)}  # fmt: skip


def run(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, env={"PATH": os.environ["PATH"], **env}, timeout=60)


def test_the_fleet_here_is_the_one_terraform_applies_on_mocks() -> None:
    text = (REPO / "terraform/stacks/fleet/tests/parity.tftest.hcl").read_text()
    top = text[text.index("\nvariables {") : text.index("\nrun ")]
    found = re.findall(r'"([a-z0-9-]+)" = \{\s+provider = "(\w+)"\s+region\s+= "([a-z0-9-]+)"\s+\}', top)
    assert {sid: {"provider": p, "region": r} for sid, p, r in found} == FLEET


def test_one_sensors_value_passes_every_step_of_a_deployment(tmp_path: Path) -> None:
    # 1. Plan job: read-only tokens for the two providers that have them, nothing for AWS.
    plan = run(["bash", str(REPO / "scripts/ci-preflight.sh"), "plan"],
               {**SITE, "AWS_PLAN_ROLE_ARN": "x", "DIGITALOCEAN_TOKEN_READ": SECRET, "LINODE_TOKEN_READ": SECRET})  # fmt: skip
    assert plan.returncode == 0, plan.stdout + plan.stderr
    assert "an AWS sensor is outside the core region" in plan.stdout, "the one step left to the operator is pointed out"

    # 2. Apply job: the read-write tokens, which only the production environment holds.
    apply = run(["bash", str(REPO / "scripts/ci-preflight.sh"), "apply"],
                {**SITE, "AWS_APPLY_ROLE_ARN": "x", "DIGITALOCEAN_TOKEN": SECRET, "LINODE_TOKEN": SECRET})  # fmt: skip
    assert apply.returncode == 0, apply.stdout + apply.stderr
    for out in (plan.stdout + plan.stderr, apply.stdout + apply.stderr):
        assert SECRET not in out and "eu-central-1" not in out and "nyc3" not in out, "names only"

    # 3. The workflow's own step: the sensor ids the core stack is given.
    workflow = (REPO / ".github/workflows/deploy.yml").read_text()
    assert workflow.count("ids=$(jq -ce 'keys' <<<\"$TF_VAR_sensors\")") == 2 and "TF_VAR_sensors: ${{ vars.DECKHEAD_SENSORS }}" in workflow
    ids = subprocess.run(["jq", "-ce", "keys"], input=SITE["DECKHEAD_SENSORS"], capture_output=True, text=True, check=True)
    assert json.loads(ids.stdout) == sorted(FLEET)

    # 4. After a failed apply, the cleanup covers the module of every provider in the fleet.
    targets = run(["bash", str(REPO / "scripts/sensor-targets.sh")], {}).stdout.split()
    assert {"-target=module.sensor_" + s["provider"] for s in FLEET.values()} <= set(targets)

    # 5. The daily audit: one instance per sensor, each found the way its provider's module tags it.
    bindir, state = tmp_path / "bin", tmp_path / "state"
    bindir.mkdir()
    state.mkdir()
    for name, text in (("curl", FAKE_CURL), ("aws", FAKE_AWS)):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    (state / "droplets.json").write_text(json.dumps({"droplets": [droplet("do-nyc3-01", 11, "2026-12-04T04:07:58Z")], "links": {}}))
    (state / "reserved_ips.json").write_text(json.dumps({"reserved_ips": []}))
    (state / "linode_instances.json").write_text(json.dumps({"data": [linode("li-us-east-01", 31, "2026-12-04T04:08:10")], "page": 1, "pages": 1}))
    (state / "linode_reserved.json").write_text(json.dumps({"data": [], "page": 1, "pages": 1}))
    running = {"eu-central-1": {"instances": [ec2("aws-eu-central-1-01", "i-0e1", "2026-12-04T04:09:00+00:00")]}}
    (state / "aws.json").write_text(json.dumps(running))
    env = {"PATH": "%s:%s" % (bindir, os.environ["PATH"]), "FAKE_STATE": str(state), "HOME": str(tmp_path),
           "FAKE_DO_TOKEN": TOKEN, "FAKE_LINODE_TOKEN": LINODE_TOKEN, "DIGITALOCEAN_TOKEN": TOKEN, "LINODE_TOKEN": LINODE_TOKEN,
           "AWS_ACCESS_KEY_ID": "fixture-session-key-id", "AWS_SECRET_ACCESS_KEY": "fixture-session-secret-not-a-real-one",
           "AWS_SESSION_TOKEN": "fixture-session-token-not-a-real-one", "AWS_REGION": "us-east-1",
           "DECKHEAD_SENSORS": SITE["DECKHEAD_SENSORS"]}  # fmt: skip
    audit = run(["bash", str(REPO / "scripts/fleet-audit.sh")], env)
    assert audit.returncode == 0 and audit.stdout.strip().endswith("fleet-audit: ok"), audit.stdout + audit.stderr
    assert "1 EC2 instance(s) tagged deckhead in 2 region(s), 1 AWS sensor(s) configured" in audit.stdout, "the sensor's region and the core region"

    # 6. A rebuild that failed half-way on AWS: the audit fails and names the same target the cleanup step applies.
    running["eu-central-1"]["instances"].append(ec2("aws-eu-central-1-01", "i-0old", "2026-11-27T04:09:00+00:00"))
    (state / "aws.json").write_text(json.dumps(running))
    audit = run(["bash", str(REPO / "scripts/fleet-audit.sh")], env)
    assert audit.returncode == 1 and "LEFTOVER  aws-eu-central-1-01  instance i-0old" in audit.stdout
    advised = re.search(r"scripts/tf\.sh fleet apply((?: -target=\S+)+)", audit.stdout).group(1).split()
    assert advised == ["-target=module.sensor_aws"] and set(advised) <= set(targets)
