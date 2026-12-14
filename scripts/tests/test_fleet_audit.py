"""scripts/fleet-audit.sh with a fake `curl` and a fake `aws` on PATH: no request leaves the machine.

Every provider has the same tests: one instance per sensor, leftover, unknown, missing, reserved addresses.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
TOKEN = "fixture-token-not-a-real-one"
LINODE_TOKEN = "fixture-linode-token-not-a-real-one"
SENSORS = {"do-nyc3-01": {"provider": "digitalocean", "region": "nyc3"},
           "do-fra1-01": {"provider": "digitalocean", "region": "fra1", "reserved_ip": True},
           "li-us-east-01": {"provider": "linode", "region": "us-east"},
           "li-eu-west-01": {"provider": "linode", "region": "eu-west", "reserved_ip": True},
           "aws-us-east-1-01": {"provider": "aws", "region": "us-east-1"},
           "aws-eu-central-1-01": {"provider": "aws", "region": "eu-central-1", "reserved_ip": True}}  # fmt: skip
DO_ONLY = {k: v for k, v in SENSORS.items() if v["provider"] == "digitalocean"}
LI_ONLY = {k: v for k, v in SENSORS.items() if v["provider"] == "linode"}
AWS_ONLY = {k: v for k, v in SENSORS.items() if v["provider"] == "aws"}
# What configure-aws-credentials puts in the environment for an OIDC session. Fixture values, not keys.
AWS_SESSION = {"AWS_ACCESS_KEY_ID": "fixture-session-key-id", "AWS_SECRET_ACCESS_KEY": "fixture-session-secret-not-a-real-one",
               "AWS_SESSION_TOKEN": "fixture-session-token-not-a-real-one", "AWS_REGION": "us-east-1"}  # fmt: skip

FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]
args = sys.argv[1:]
assert "-K" in args and args[args.index("-K") + 1] == "-", "the token must arrive on stdin"
config = sys.stdin.read()
url = args[-1]
names = {"api.digitalocean.com/v2/droplets": "droplets", "api.digitalocean.com/v2/reserved_ips": "reserved_ips",
         "api.linode.com/v4/linode/instances": "linode_instances", "api.linode.com/v4/networking/reserved/ips": "linode_reserved"}
name = next(n for prefix, n in names.items() if url.startswith("https://" + prefix + "?"))
token = os.environ["FAKE_LINODE_TOKEN" if name.startswith("linode") else "FAKE_DO_TOKEN"]
with open(os.path.join(state, "calls.log"), "a") as f:
    f.write(json.dumps({"tool": "curl", "args": args, "name": name, "right_token_on_stdin": config == 'header = "Authorization: Bearer %s"\n' % token}) + "\n")
code = os.environ.get("FAKE_CODE_" + name.upper(), "200")
sys.stdout.write(open(os.path.join(state, name + ".json")).read() + "\n" + code)
'''

# Answers `aws ec2 describe-instances` and `describe-addresses` per region from a file, applying the tag filters as EC2 would.
FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]
args = sys.argv[1:]
assert args[0] == "ec2" and args[1] in ("describe-instances", "describe-addresses"), args
region = args[args.index("--region") + 1]
filters = dict(a[len("Name="):].split(",Values=") for a in args[args.index("--filters") + 1:] if a.startswith("Name="))
with open(os.path.join(state, "calls.log"), "a") as f:
    f.write(json.dumps({"tool": "aws", "args": args, "name": "aws " + args[1] + " " + region, "filters": filters,
                        "session": all(os.environ.get(k) for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")),
                        "profile": os.environ.get("AWS_PROFILE", "")}) + "\n")
if os.environ.get("FAKE_AWS_FAIL") in (args[1], args[1] + " " + region):
    sys.stderr.write("An error occurred (UnauthorizedOperation) when calling the operation: arn:aws:sts::123456789012:assumed-role/x/y is not authorized\n")
    sys.exit(254)
def tagged(item):
    tags = {t["Key"]: t["Value"] for t in item.get("Tags", [])}
    return tags.get("Project") == filters["tag:Project"] and filters["tag-key"] in tags
data = json.load(open(os.path.join(state, "aws.json"))).get(region, {})
if args[1] == "describe-instances":
    states = filters["instance-state-name"].split(",")
    keep = [i for i in data.get("instances", []) if tagged(i) and i["State"]["Name"] in states]
    print(json.dumps({"Reservations": [{"Instances": [i]} for i in keep]}))
else:
    print(json.dumps({"Addresses": [a for a in data.get("addresses", []) if tagged(a)]}))
'''


def droplet(name, did, created, status="active"):
    return {"id": did, "name": name, "created_at": created, "status": status, "tags": ["deckhead"],
            "networks": {"v4": [{"ip_address": "192.0.2.77", "type": "public"}]}}  # fmt: skip


def linode(sensor, lid, created, status="running", label=None, tags=None):
    """An instance as the sensor-linode module makes it: a label with a generation suffix, the sensor named by a tag."""
    return {"id": lid, "label": label or "%s-%06x" % (sensor, lid), "created": created, "status": status,
            "tags": ["deckhead", "deckhead-sensor-" + sensor] if tags is None else tags, "ipv4": ["192.0.2.77"]}  # fmt: skip


def ec2(sensor, iid, launched, status="running", tags=None):
    """An instance as the sensor-aws module makes it: the sensor named by the deckhead-sensor tag, Project from the provider's default tags."""
    tags = {"Name": sensor, "deckhead-sensor": sensor, "Project": "deckhead", "Stack": "fleet"} if tags is None else tags
    return {"InstanceId": iid, "LaunchTime": launched, "State": {"Name": status}, "PublicIpAddress": "192.0.2.77",
            "Tags": [{"Key": k, "Value": v} for k, v in tags.items()]}  # fmt: skip


def elastic_ip(sensor, instance=None):
    out = {"AllocationId": "eipalloc-0f1", "PublicIp": "192.0.2.77", "NetworkInterfaceId": "eni-0f1",
           "Tags": [{"Key": "deckhead-sensor", "Value": sensor}, {"Key": "Project", "Value": "deckhead"}]}  # fmt: skip
    if instance:
        out["InstanceId"] = instance
    return out


@pytest.fixture
def audit(tmp_path):
    bindir, state = tmp_path / "bin", tmp_path / "state"
    bindir.mkdir()
    state.mkdir()
    for name, text in (("curl", FAKE_CURL), ("aws", FAKE_AWS)):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)

    def run(droplets=GOOD, reserved=(), sensors=SENSORS, linodes=GOOD_LINODES, linode_reserved=(), aws=None, **extra):
        (state / "calls.log").write_text("")
        (state / "droplets.json").write_text(json.dumps({"droplets": list(droplets), "links": {}}))
        (state / "reserved_ips.json").write_text(json.dumps({"reserved_ips": list(reserved)}))
        pages = int(extra.pop("FAKE_LINODE_PAGES", 1))
        (state / "linode_instances.json").write_text(json.dumps({"data": list(linodes), "page": 1, "pages": pages, "results": len(linodes)}))
        (state / "linode_reserved.json").write_text(json.dumps({"data": list(linode_reserved), "page": 1, "pages": 1}))
        (state / "aws.json").write_text(json.dumps(GOOD_AWS if aws is None else aws))
        env = {"PATH": "%s:%s" % (bindir, os.environ["PATH"]), "FAKE_STATE": str(state), "HOME": str(tmp_path),
               "FAKE_DO_TOKEN": TOKEN, "FAKE_LINODE_TOKEN": LINODE_TOKEN, "DIGITALOCEAN_TOKEN": TOKEN, "LINODE_TOKEN": LINODE_TOKEN,
               "DECKHEAD_SENSORS": json.dumps(sensors) if not isinstance(sensors, str) else sensors}  # fmt: skip
        env.update(AWS_SESSION)
        env.update(extra)
        r = subprocess.run(["bash", str(SCRIPTS / "fleet-audit.sh")], capture_output=True, text=True, env=env, timeout=60)
        assert TOKEN not in r.stdout + r.stderr and LINODE_TOKEN not in r.stdout + r.stderr, "a token is never printed"
        assert not any(v in r.stdout + r.stderr for k, v in AWS_SESSION.items() if k != "AWS_REGION"), "nor any part of the AWS session"
        assert "123456789012" not in r.stdout + r.stderr, "what the aws CLI says when it fails (it names the account) is not passed on"
        assert "192.0.2.77" not in r.stdout + r.stderr, "no address is printed"
        return r

    run.calls = lambda: [json.loads(line) for line in (state / "calls.log").read_text().splitlines()]
    return run


GOOD = [droplet("do-nyc3-01", 11, "2026-12-04T04:07:58Z"), droplet("do-fra1-01", 12, "2026-12-04T04:07:58Z")]
# The second has a reserved address: the module gives that one the bare sensor id as its label.
GOOD_LINODES = [linode("li-us-east-01", 31, "2026-12-04T04:08:10"), linode("li-eu-west-01", 32, "2026-12-04T04:08:10", label="li-eu-west-01")]
# Per region. The mgmt node is in the account too: Project = deckhead, but no sensor tag.
MGMT = ec2("deckhead-mgmt", "i-0mgmt", "2026-10-01T00:00:00+00:00", tags={"Name": "deckhead-mgmt", "Project": "deckhead", "Stack": "core"})
GOOD_AWS = {"us-east-1": {"instances": [ec2("aws-us-east-1-01", "i-0a1", "2026-12-04T04:09:00+00:00"), MGMT]},
            "eu-central-1": {"instances": [ec2("aws-eu-central-1-01", "i-0e1", "2026-12-04T04:09:00+00:00")],
                             "addresses": [elastic_ip("aws-eu-central-1-01", "i-0e1")]}}  # fmt: skip


def test_one_instance_per_sensor_is_ok_and_only_reads(audit):
    r = audit()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "2 droplet(s) tagged deckhead, 2 DigitalOcean sensor(s) configured" in r.stdout
    assert "2 Linode instance(s) tagged deckhead, 2 Linode sensor(s) configured" in r.stdout
    assert "2 EC2 instance(s) tagged deckhead in 2 region(s), 2 AWS sensor(s) configured" in r.stdout, "the mgmt node is not counted"
    assert r.stdout.strip().endswith("fleet-audit: ok") and "skipped" not in r.stdout and "note:" not in r.stdout
    aws_calls = [c for c in audit.calls() if c["tool"] == "aws"]
    assert [c["name"] for c in aws_calls] == ["aws describe-instances eu-central-1", "aws describe-addresses eu-central-1",
                                              "aws describe-instances us-east-1", "aws describe-addresses us-east-1"]  # fmt: skip
    assert all(c["args"][1].startswith("describe-") for c in aws_calls), "AWS is only asked to describe"
    assert all(c["session"] for c in aws_calls), "the aws CLI is given the session from the environment"
    assert all(c["filters"]["tag:Project"] == "deckhead" and c["filters"]["tag-key"] == "deckhead-sensor" for c in aws_calls), "only this fleet's sensors are asked for"
    assert aws_calls[0]["filters"]["instance-state-name"] == "pending,running,stopping,stopped", "an instance that is gone or going is not a leftover"
    assert not any(v in json.dumps(c["args"]) for c in aws_calls for k, v in AWS_SESSION.items() if k != "AWS_REGION"), "no credential is an argument"
    calls = [c for c in audit.calls() if c["tool"] == "curl"]
    assert [c["name"] for c in calls] == ["droplets", "reserved_ips", "linode_instances", "linode_reserved"]
    assert all(c["right_token_on_stdin"] for c in calls), "each provider gets its own token, and only its own"
    assert calls[0]["args"][-1] == "https://api.digitalocean.com/v2/droplets?tag_name=deckhead&per_page=200"
    assert calls[2]["args"][-1] == "https://api.linode.com/v4/linode/instances?page_size=500"
    assert calls[2]["args"][calls[2]["args"].index("-H") + 1] == 'X-Filter: {"tags":"deckhead"}', "only this fleet's instances are asked for"
    for c in calls:
        assert not {"-X", "-d", "--data", "--request"} & set(c["args"]), "GET only"
        assert TOKEN not in json.dumps(c["args"]) and LINODE_TOKEN not in json.dumps(c["args"]), "a token is not an argument"


def test_an_older_droplet_with_a_sensors_id_is_a_leftover(audit):
    r = audit(GOOD + [droplet("do-nyc3-01", 7, "2026-11-29T22:12:08Z"), droplet("do-nyc3-01", 3, "2026-11-20T00:00:00Z", "off")])
    assert r.returncode == 1
    lines = [line for line in r.stdout.splitlines() if line.startswith("LEFTOVER")]
    assert len(lines) == 2 and all("do-nyc3-01" in line for line in lines), "every droplet but the newest"
    assert "droplet 3 " in lines[0] and "(off)" in lines[0] and "droplet 7 " in lines[1]
    assert "droplet 11" not in r.stdout, "the newest one is the sensor"
    assert "fleet-audit: FAILED" in r.stdout and "-target=module.sensor_digitalocean" in r.stdout
    assert "-target=module.sensor_linode" not in r.stdout, "the advice names only the provider with the leftover"


def test_an_older_linode_with_a_sensors_tag_is_a_leftover(audit):
    """Old and new have different labels (li-us-east-01-<generation>), so the sensor is read from the tag."""
    r = audit(linodes=GOOD_LINODES + [linode("li-us-east-01", 27, "2026-11-27T04:09:00"), linode("li-us-east-01", 23, "2026-11-20T04:09:00", "offline")])
    assert r.returncode == 1
    lines = [line for line in r.stdout.splitlines() if line.startswith("LEFTOVER")]
    assert len(lines) == 2 and all(line.startswith("LEFTOVER  li-us-east-01  instance ") for line in lines), "every instance but the newest"
    assert "instance 23 " in lines[0] and "(offline)" in lines[0] and "instance 27 " in lines[1]
    assert "instance 31" not in r.stdout, "the newest one is the sensor"
    assert "fleet-audit: FAILED" in r.stdout and "-target=module.sensor_linode" in r.stdout
    assert "-target=module.sensor_digitalocean" not in r.stdout


def test_a_droplet_of_no_sensor_and_a_sensor_with_no_droplet_fail_too(audit):
    r = audit([GOOD[0], droplet("do-sgp1-01", 20, "2026-12-01T00:00:00Z")])
    assert r.returncode == 1
    assert "UNKNOWN   do-sgp1-01  droplet 20" in r.stdout
    assert "MISSING   do-fra1-01  has no droplet" in r.stdout
    assert "li-us-east-01" not in r.stdout, "a Linode sensor is not expected among DigitalOcean droplets"


def test_a_linode_of_no_sensor_and_a_sensor_with_no_linode_fail_too(audit):
    r = audit(linodes=[GOOD_LINODES[0], linode("li-ap-south-01", 40, "2026-12-01T00:00:00"),
                       linode("made-by-hand", 41, "2026-12-01T00:00:00", label="made-by-hand", tags=["deckhead"]),
                       linode("x", 42, "2026-12-01T00:00:00", label="somebody-elses", tags=["web"])])  # fmt: skip
    assert r.returncode == 1
    assert "UNKNOWN   li-ap-south-01  instance 40" in r.stdout
    assert "UNKNOWN   made-by-hand  instance 41" in r.stdout, "without a sensor tag the label is all there is to show"
    assert "MISSING   li-eu-west-01  has no instance" in r.stdout
    assert "instance 42" not in r.stdout, "an instance without the fleet tag is not Deckhead's, whatever the API returned"
    assert "do-nyc3-01" not in r.stdout and "do-fra1-01" not in r.stdout
    assert "3 Linode instance(s) tagged deckhead" in r.stdout


def test_an_older_ec2_instance_with_a_sensors_tag_is_a_leftover(audit):
    """What a failed create-before-destroy leaves behind: two running instances with one sensor tag."""
    aws = {**GOOD_AWS, "us-east-1": {"instances": GOOD_AWS["us-east-1"]["instances"] + [
        ec2("aws-us-east-1-01", "i-0old", "2026-11-27T04:09:00+00:00"), ec2("aws-us-east-1-01", "i-0older", "2026-11-20T04:09:00+00:00", "stopped"),
        ec2("aws-us-east-1-01", "i-0gone", "2026-11-13T04:09:00+00:00", "terminated")]}}  # fmt: skip
    r = audit(aws=aws)
    assert r.returncode == 1
    lines = [line for line in r.stdout.splitlines() if line.startswith("LEFTOVER")]
    assert len(lines) == 2 and all(line.startswith("LEFTOVER  aws-us-east-1-01  instance ") for line in lines), "every instance but the newest"
    assert "instance i-0older " in lines[0] and "(stopped)" in lines[0] and "instance i-0old " in lines[1]
    assert "i-0a1" not in r.stdout, "the newest one is the sensor"
    assert "i-0gone" not in r.stdout, "a terminated instance stays listed for an hour and is nobody's leftover"
    assert "fleet-audit: FAILED" in r.stdout and "apply -target=module.sensor_aws (" in r.stdout, "the advice names only the provider with the leftover"


def test_an_ec2_instance_of_no_sensor_and_a_sensor_with_no_instance_fail_too(audit):
    aws = {"us-east-1": {"instances": [MGMT, ec2("aws-us-west-2-01", "i-0w1", "2026-12-01T00:00:00+00:00"),
                                       ec2("x", "i-0else", "2026-12-01T00:00:00+00:00", tags={"Name": "aws-us-east-1-01", "deckhead-sensor": "aws-us-east-1-01", "Project": "other"}),
                                       ec2("x", "i-0named", "2026-12-01T00:00:00+00:00", tags={"Name": "aws-us-east-1-01", "Project": "deckhead"})]},
           "eu-central-1": GOOD_AWS["eu-central-1"]}  # fmt: skip
    r = audit(aws=aws)
    assert r.returncode == 1
    assert "UNKNOWN   aws-us-west-2-01  instance i-0w1" in r.stdout
    assert "MISSING   aws-us-east-1-01  has no instance" in r.stdout, "a Name tag alone, or another project's sensor tag, does not make an instance this sensor"
    assert "i-0else" not in r.stdout and "i-0named" not in r.stdout and "i-0mgmt" not in r.stdout, "instances that are not this fleet's sensors are left alone"
    assert "do-nyc3-01" not in r.stdout and "li-us-east-01" not in r.stdout and "aws-eu-central-1-01" not in r.stdout


def test_every_provider_is_reported_in_one_run(audit):
    r = audit(GOOD + [droplet("do-nyc3-01", 7, "2026-11-29T22:12:08Z")], linodes=GOOD_LINODES[:1], aws={"us-east-1": GOOD_AWS["us-east-1"]})
    assert r.returncode == 1
    assert "LEFTOVER  do-nyc3-01  droplet 7 " in r.stdout and "MISSING   li-eu-west-01  has no instance" in r.stdout
    assert "MISSING   aws-eu-central-1-01  has no instance" in r.stdout
    assert "apply -target=module.sensor_digitalocean -target=module.sensor_linode -target=module.sensor_aws (" in r.stdout


def test_aws_is_looked_at_in_every_region_it_is_told_about(audit):
    """A sensor's own region, AWS_REGION, and DECKHEAD_AWS_REGIONS for a region the last sensor was removed from."""
    aws = {"ap-southeast-2": {"instances": [ec2("aws-ap-southeast-2-01", "i-0s1", "2026-11-01T00:00:00+00:00")]}}
    r = audit(sensors=DO_ONLY, linodes=[], aws=aws)
    assert r.returncode == 0 and "0 EC2 instance(s) tagged deckhead in 1 region(s), 0 AWS sensor(s) configured" in r.stdout
    assert [c["name"] for c in audit.calls() if c["tool"] == "aws"] == ["aws describe-instances us-east-1", "aws describe-addresses us-east-1"]
    r = audit(sensors=DO_ONLY, linodes=[], aws=aws, DECKHEAD_AWS_REGIONS="ap-southeast-2,us-east-1")
    assert r.returncode == 1 and "UNKNOWN   aws-ap-southeast-2-01  instance i-0s1" in r.stdout and "in 2 region(s)" in r.stdout
    r = audit(sensors=DO_ONLY, linodes=[], aws=aws, AWS_REGION="")
    assert r.returncode == 0 and "AWS skipped: no AWS sensor is configured and neither AWS_REGION nor DECKHEAD_AWS_REGIONS names a region" in r.stdout
    assert not [c for c in audit.calls() if c["tool"] == "aws"]


def test_a_profile_is_credentials_enough_for_aws(audit):
    """By hand an operator names a profile; the workflow has a session from OIDC. Either will do, neither is printed."""
    r = audit(AWS_ACCESS_KEY_ID="", AWS_SECRET_ACCESS_KEY="", AWS_SESSION_TOKEN="", AWS_PROFILE="deckhead-read")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "2 AWS sensor(s) configured" in r.stdout
    assert all(c["profile"] == "deckhead-read" and not c["session"] for c in audit.calls() if c["tool"] == "aws")


def test_elastic_ips_on_no_instance_are_a_note_not_a_failure(audit):
    aws = {**GOOD_AWS, "us-east-1": {"instances": GOOD_AWS["us-east-1"]["instances"], "addresses": [
        elastic_ip("aws-us-east-1-09"), elastic_ip("aws-us-east-1-08", "i-0a1"), {"AllocationId": "eipalloc-0mgmt", "PublicIp": "192.0.2.77", "Tags": [{"Key": "Project", "Value": "deckhead"}]}]}}  # fmt: skip
    r = audit(aws=aws)
    assert r.returncode == 0
    assert "note: 1 Elastic IP address(es) tagged deckhead are on no instance" in r.stdout, "the mgmt node's address has no sensor tag and is not counted"
    r = audit(FAKE_AWS_FAIL="describe-addresses")
    assert r.returncode == 0 and "Elastic IP addresses could not be listed" in r.stdout


def test_unassigned_reserved_addresses_are_a_note_not_a_failure(audit):
    r = audit(GOOD, reserved=[{"ip": "192.0.2.77", "droplet": None}, {"ip": "192.0.2.78", "droplet": {"id": 12}}])
    assert r.returncode == 0
    assert "note: 1 reserved address(es) in this account are assigned to no droplet" in r.stdout
    r = audit(GOOD, FAKE_CODE_RESERVED_IPS="403")
    assert r.returncode == 0 and "reserved addresses could not be listed" in r.stdout


def test_unassigned_linode_reserved_addresses_are_a_note_and_only_deckheads_count(audit):
    r = audit(linode_reserved=[{"address": "192.0.2.77", "linode_id": None, "tags": ["deckhead"]},
                               {"address": "192.0.2.77", "linode_id": 32, "tags": ["deckhead"]},
                               {"address": "192.0.2.77", "linode_id": None, "tags": []}])  # fmt: skip
    assert r.returncode == 0
    assert "note: 1 reserved Linode address(es) tagged deckhead are assigned to no instance" in r.stdout
    r = audit(FAKE_CODE_LINODE_RESERVED="404")
    assert r.returncode == 0 and "reserved Linode addresses could not be listed" in r.stdout


def test_a_provider_with_no_token_and_no_sensors_is_skipped_and_said_so(audit):
    r = audit(sensors=DO_ONLY, aws={}, LINODE_TOKEN="")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "fleet-audit: Linode skipped: LINODE_TOKEN is not set and no Linode sensor is configured" in r.stdout
    assert [c["name"] for c in audit.calls() if c["tool"] == "curl"] == ["droplets", "reserved_ips"], "no request goes to a provider that is skipped"
    r = audit(sensors=LI_ONLY, aws={}, DIGITALOCEAN_TOKEN="")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "fleet-audit: DigitalOcean skipped: DIGITALOCEAN_TOKEN is not set and no DigitalOcean sensor is configured" in r.stdout
    assert [c["name"] for c in audit.calls() if c["tool"] == "curl"] == ["linode_instances", "linode_reserved"]
    r = audit(sensors=DO_ONLY, linodes=[], AWS_ACCESS_KEY_ID="")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "fleet-audit: AWS skipped: AWS_ACCESS_KEY_ID or AWS_PROFILE is not set and no AWS sensor is configured" in r.stdout
    assert not [c for c in audit.calls() if c["tool"] == "aws"], "the aws CLI is not run without credentials"


def test_a_provider_with_a_token_is_audited_even_with_no_sensors_configured(audit):
    """That is how an instance left behind by a sensor that was removed from the fleet is found."""
    r = audit(sensors=DO_ONLY)
    assert r.returncode == 1
    assert "UNKNOWN   li-us-east-01  instance 31" in r.stdout and "0 Linode sensor(s) configured" in r.stdout
    r = audit(sensors=DO_ONLY, linodes=[])
    assert r.returncode == 1 and "0 Linode instance(s) tagged deckhead, 0 Linode sensor(s) configured" in r.stdout
    assert "UNKNOWN   aws-eu-central-1-01  instance i-0e1" not in r.stdout, "eu-central-1 has no sensor now and nobody named it"
    assert "UNKNOWN   aws-us-east-1-01  instance i-0a1" in r.stdout, "the same holds for AWS, in the regions it is told to look in"
    r = audit(sensors=DO_ONLY, linodes=[], aws={})
    assert r.returncode == 0 and "0 EC2 instance(s) tagged deckhead in 1 region(s), 0 AWS sensor(s) configured" in r.stdout


def test_the_other_provider_is_still_reported_when_one_cannot_be_looked_at(audit):
    r = audit(linodes=GOOD_LINODES[:1], FAKE_CODE_DROPLETS="500")
    assert r.returncode == 2, "not having looked outranks what was found"
    assert "MISSING   li-eu-west-01  has no instance" in r.stdout
    assert "fleet-audit: ok" not in r.stdout and "could not look at every provider" in r.stderr


@pytest.mark.parametrize("extra,why", [
    ({"DIGITALOCEAN_TOKEN": ""}, "DIGITALOCEAN_TOKEN is not set"),
    ({"LINODE_TOKEN": ""}, "LINODE_TOKEN is not set"),
    ({"DECKHEAD_SENSORS": ""}, "DECKHEAD_SENSORS is not a JSON object"),
    ({"DECKHEAD_SENSORS": "[]"}, "DECKHEAD_SENSORS is not a JSON object"),
    ({"DECKHEAD_SENSORS": '{"hz-fsn1-01": {"provider": "hetzner"}}'}, "a provider this script cannot audit: hetzner"),
    ({"AWS_ACCESS_KEY_ID": ""}, "AWS_ACCESS_KEY_ID or AWS_PROFILE is not set"),
    ({"FAKE_AWS_FAIL": "describe-instances eu-central-1"}, "aws ec2 describe-instances failed in eu-central-1"),
    ({"DECKHEAD_AWS_REGIONS": "us-east-1;id"}, "is not an AWS region name"),
    ({"DECKHEAD_TAG": 'deckhead"}'}, "DECKHEAD_TAG may only contain"),
    ({"FAKE_CODE_DROPLETS": "401"}, "GET /droplets answered HTTP 401"),
    ({"FAKE_CODE_LINODE_INSTANCES": "401"}, "GET /linode/instances answered HTTP 401"),
])  # fmt: skip
def test_it_cannot_say_ok_when_it_could_not_look(audit, extra, why):
    r = audit(GOOD, **extra)
    assert r.returncode == 2 and why in r.stderr and "fleet-audit: ok" not in r.stdout


def test_more_linodes_than_one_page_is_not_read_as_the_whole_fleet(audit):
    r = audit(FAKE_LINODE_PAGES="2")
    assert r.returncode == 2 and "more than 500 Linode instances" in r.stderr and "fleet-audit: ok" not in r.stdout


def test_the_deploy_workflow_finishes_a_replacement_it_could_not_complete():
    import yaml

    steps = yaml.safe_load((SCRIPTS.parent / ".github/workflows/deploy.yml").read_text())["jobs"]["apply"]["steps"]
    names = [s.get("name") for s in steps]
    fleet, finish = names.index("apply fleet"), names.index("finish sensor replacement after a failed fleet apply")
    assert finish == fleet + 1 and steps[fleet]["id"] == "fleet"
    assert steps[finish]["if"] == "failure() && steps.fleet.conclusion == 'failure'"
    run = " ".join(steps[finish]["run"].split())
    assert "scripts/tf.sh fleet apply -auto-approve -lock-timeout=5m" in run
    # The targets are written out or come from scripts/sensor-targets.sh, which reads the module names from the stack.
    if "scripts/sensor-targets.sh" in run:
        run += " " + subprocess.run(["bash", str(SCRIPTS / "sensor-targets.sh")], capture_output=True, text=True, check=True).stdout
    targets = set(t for t in run.split() if t.startswith("-target="))
    assert {"-target=module.sensor_digitalocean", "-target=module.sensor_linode", "-target=module.sensor_aws"} <= targets, "every provider the audit knows is cleaned up"
    assert "-target=module.tripwire" in targets, "the origin rule gets the new sensors' addresses before they sign in"
    assert all(t.startswith("-target=module.sensor_") or t == "-target=module.tripwire" for t in targets), "sensor modules and their tripwire only: this is cleanup, not a deploy"
    audit = yaml.safe_load((SCRIPTS.parent / ".github/workflows/fleet-audit.yml").read_text())
    assert audit["concurrency"] == {"group": "fleet-audit", "cancel-in-progress": False}, "never queues in the deploy group"
    assert audit["permissions"] == {"contents": "read"}
    assert audit["jobs"]["audit"]["permissions"] == {"contents": "read", "id-token": "write", "actions": "read"}, "read-only, plus the OIDC token that gets the AWS session"
    step = audit["jobs"]["audit"]["steps"][-1]
    assert step["shell"] == "bash", "pipefail: the step pipes into tee and must fail when the audit does"
    env = step["env"]
    # It never looks while a deploy is replacing sensors: it waits before every look, and looks twice before it fails.
    lines = [l.strip() for l in step["run"].splitlines()]
    assert lines.index("scripts/wait-for-deploy.sh") < lines.index('scripts/fleet-audit.sh | tee -a "$GITHUB_STEP_SUMMARY" || rc=$?')
    assert lines[0] == "for attempt in first second; do" and 'if [[ $rc -ne 1 || $attempt == second ]]; then exit "$rc"; fi' in lines
    assert env["GITHUB_TOKEN"] == "${{ github.token }}", "the run's own read-only token, not a stored one"
    assert env["DIGITALOCEAN_TOKEN"] == "${{ secrets.DIGITALOCEAN_TOKEN_READ }}", "the read-only token is enough"
    assert env["LINODE_TOKEN"] == "${{ secrets.LINODE_TOKEN_READ }}", "and the same for Linode"
    # AWS: a session of the read-only role through OIDC, and no stored key anywhere in the workflow.
    aws = audit["jobs"]["audit"]["steps"][-2]
    assert aws["uses"].startswith("aws-actions/configure-aws-credentials@") and len(aws["uses"].split("@")[1]) == 40, "pinned by commit"
    assert aws["with"]["role-to-assume"] == "${{ vars.AWS_PLAN_ROLE_ARN }}", "the plan role: it can describe and nothing else"
    assert aws["continue-on-error"] is True, "without a session the script decides: skip AWS, or fail if there are AWS sensors"
    text = (SCRIPTS.parent / ".github/workflows/fleet-audit.yml").read_text()
    assert "aws-access-key-id" not in text and "AWS_SECRET_ACCESS_KEY" not in text and "secrets.AWS" not in text, "no long-lived AWS key"
    assert not [k for k in env if k.startswith("AWS_")], "the audit step is handed no AWS credential of its own"


# Answers the workflow-runs request from a list of replies, one per call; the last one repeats.
FAKE_GITHUB_CURL = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]
args = sys.argv[1:]
assert "-K" in args and args[args.index("-K") + 1] == "-", "the token must arrive on stdin"
config = sys.stdin.read()
log = os.path.join(state, "github.log")
n = len(open(log).read().splitlines()) if os.path.exists(log) else 0
with open(log, "a") as f:
    f.write(json.dumps({"url": args[-1], "token_on_stdin": config == 'header = "Authorization: Bearer %s"\n' % os.environ["FAKE_GH_TOKEN"],
                        "token_in_args": os.environ["FAKE_GH_TOKEN"] in " ".join(args)}) + "\n")
replies = json.load(open(os.path.join(state, "replies.json")))
events, code = replies[min(n, len(replies) - 1)]
sys.stdout.write(json.dumps({"workflow_runs": [{"event": e, "status": "in_progress"} for e in events]}) + "\n" + str(code))
'''


def wait_for_deploy(tmp_path, replies, **extra):
    bindir = tmp_path / "ghbin"
    bindir.mkdir(exist_ok=True)
    (bindir / "curl").write_text(FAKE_GITHUB_CURL)
    (bindir / "curl").chmod(0o755)
    (bindir / "sleep").write_text('#!/bin/sh\necho "$1" >> "$FAKE_STATE/sleeps"\n')
    (bindir / "sleep").chmod(0o755)
    (tmp_path / "replies.json").write_text(json.dumps(replies))
    for name in ("github.log", "sleeps"):
        (tmp_path / name).unlink(missing_ok=True)
    env = {"PATH": "%s:%s" % (bindir, os.environ["PATH"]), "FAKE_STATE": str(tmp_path), "FAKE_GH_TOKEN": TOKEN,
           "GITHUB_TOKEN": TOKEN, "GITHUB_REPOSITORY": "your-org/deckhead", "DEPLOY_WAIT_SECONDS": "90", **extra}
    r = subprocess.run(["bash", str(SCRIPTS / "wait-for-deploy.sh")], capture_output=True, text=True, env=env, timeout=30)
    calls = [json.loads(l) for l in (tmp_path / "github.log").read_text().splitlines()] if (tmp_path / "github.log").exists() else []
    sleeps = (tmp_path / "sleeps").read_text().split() if (tmp_path / "sleeps").exists() else []
    return r, calls, sleeps


def test_with_no_deploy_running_the_audit_goes_ahead_at_once(tmp_path):
    r, calls, sleeps = wait_for_deploy(tmp_path, [[[], 200]])
    assert r.returncode == 0 and r.stdout == "" and sleeps == []
    assert calls[0]["url"] == "https://api.github.com/repos/your-org/deckhead/actions/workflows/deploy.yml/runs?status=in_progress&per_page=100"
    assert calls[0]["token_on_stdin"] and not calls[0]["token_in_args"] and TOKEN not in r.stdout + r.stderr


def test_it_waits_for_a_running_deploy_and_then_lets_the_audit_look(tmp_path):
    r, calls, sleeps = wait_for_deploy(tmp_path, [[["push"], 200], [["schedule"], 200], [[], 200]])
    assert r.returncode == 0 and len(calls) == 3 and sleeps == ["30", "30"]
    assert "1 deploy run(s) in progress" in r.stdout and "finished after 60s" in r.stdout


def test_a_pull_request_plan_is_not_a_deploy(tmp_path):
    r, calls, sleeps = wait_for_deploy(tmp_path, [[["pull_request", "pull_request"], 200]])
    assert r.returncode == 0 and sleeps == []


def test_a_deploy_that_never_ends_fails_the_run_instead_of_passing_unlooked(tmp_path):
    r, calls, sleeps = wait_for_deploy(tmp_path, [[["push"], 200]])
    assert r.returncode == 2 and "still running after 90s" in r.stderr and sleeps == ["30", "30", "30"]


@pytest.mark.parametrize("replies,extra", [([[[], 403]], {}), ([[[], 200]], {"GITHUB_TOKEN": ""}),
                                           ([[[], 200]], {"GITHUB_REPOSITORY": "your-org/deckhead/../x"}),
                                           ([[[], 200]], {"DEPLOY_WORKFLOW": "a/b.yml"}), ([[[], 200]], {"DEPLOY_POLL_SECONDS": "0"})])
def test_when_github_cannot_be_asked_it_is_an_error_not_a_pass(tmp_path, replies, extra):
    r, calls, sleeps = wait_for_deploy(tmp_path, replies, **extra)
    assert r.returncode == 2 and r.stderr.startswith("wait-for-deploy: ") and TOKEN not in r.stdout + r.stderr
    assert extra == {} or calls == [], "nothing is asked with a value that does not look right"
