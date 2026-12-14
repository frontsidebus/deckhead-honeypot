"""The sensor providers are named in several places that cannot import one another: the fleet stack,
the cloud-init module, the preflight, the fleet audit, the cleanup targets and the console's map.
A provider added to one and forgotten in another fails late and far from the cause (a sensor that
deploys but is never audited, say), so the lists are compared here, read from the files themselves.
The same goes for the ports every provider's firewall opens."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FLEET = REPO / "terraform/stacks/fleet"
MODULES = REPO / "terraform/modules"


def read(rel: str) -> str:
    return (REPO / rel).read_text()


def fleet_providers() -> dict[str, str]:
    """provider -> sensor id prefix, from the validation in the fleet stack's sensors variable."""
    m = re.search(r"lookup\(\{([^}]+)\}, s\.provider", read("terraform/stacks/fleet/variables.tf"))
    assert m, "the id prefix validation has moved; point this test at it"
    return dict(re.findall(r'(\w+)\s*=\s*"([a-z]+)-"', m.group(1)))


def test_the_fleet_stack_names_its_providers_once_and_consistently() -> None:
    providers = fleet_providers()
    assert set(providers) == {"digitalocean", "linode", "aws"}
    text = read("terraform/stacks/fleet/variables.tf")
    allowed = re.search(r'contains\(\[([^\]]+)\], s\.provider\)', text)
    assert allowed and set(re.findall(r'"(\w+)"', allowed.group(1))) == set(providers)
    assert len(set(providers.values())) == len(providers), "one id prefix per provider"


def test_every_provider_has_a_sensor_module_that_the_cleanup_step_targets() -> None:
    providers = fleet_providers()
    main = read("terraform/stacks/fleet/main.tf")
    for provider in providers:
        block = re.search(r'^module "sensor_%s" \{\n(.*?)^\}' % provider, main, re.S | re.M)
        assert block, f"module sensor_{provider}"
        assert f'source   = "../../modules/sensor-{provider}"' in block.group(1)
        assert (MODULES / f"sensor-{provider}").is_dir()
        # Every sensor module gets the same fleet-wide settings.
        for arg in ("sensor_id", "region", "reserved_ip", "user_data", "rebuild_token", "admin_cidrs", "admin_ssh_port"):
            assert re.search(r"^\s+%s\s+=" % arg, block.group(1), re.M), (provider, arg)
        assert "user_data      = module.cloudinit[each.key].user_data" in block.group(1)
    r = subprocess.run(["bash", str(REPO / "scripts/sensor-targets.sh")], capture_output=True, text=True, check=True)
    assert r.stdout.split() == sorted(f"-target=module.sensor_{p}" for p in providers) + ["-target=module.tripwire"]


def test_the_stack_reports_and_watches_sensors_of_every_provider() -> None:
    providers = fleet_providers()
    outputs = read("terraform/stacks/fleet/outputs.tf")
    tripwire = re.search(r'^module "tripwire" \{\n(.*?)^\}', read("terraform/stacks/fleet/main.tf"), re.S | re.M).group(1)
    for provider in providers:
        assert f'for id, m in module.sensor_{provider} : id => {{ provider = "{provider}", ip = m.ipv4_address, size = m.size }}' in outputs
        assert f"for id, m in module.sensor_{provider} : m.own_ipv4_address" in tripwire, "the origin tripwire must know every sensor's address"


def test_cloud_init_preflight_audit_and_console_know_the_same_providers() -> None:
    providers = fleet_providers()
    cloudinit = re.search(r'contains\(\[([^\]]+)\], var\.sensor_provider\)', read("terraform/modules/sensor-cloudinit/variables.tf"))
    assert set(re.findall(r'"(\w+)"', cloudinit.group(1))) == set(providers)

    preflight = re.search(r"^PROVIDERS='(.+)'$", read("scripts/ci-preflight.sh"), re.M)
    assert set(json.loads(preflight.group(1))) == set(providers)

    audit = read("scripts/fleet-audit.sh")
    assert set(re.search(r"^PROVIDERS=\(([^)]+)\)$", audit, re.M).group(1).split()) == set(providers)
    for provider in providers:
        assert re.search(r"^audit_%s\(\) \{$" % provider, audit, re.M), f"audit_{provider}"
        assert f"[{provider}]=module.sensor_{provider}" in audit, "the advice names the module the deploy cleans up"
        for table in ("NAME", "TOKEN_VAR", "MODULE"):
            line = re.search(r"^declare -A %s=\((.+)\)$" % table, audit, re.M).group(1)
            assert f"[{provider}]=" in line, (table, provider)

    console = re.search(r"^PROVIDERS: dict\[str, str\] = (\{[^}]+\})", read("apps/console/app/geodata.py"), re.M)
    assert json.loads(console.group(1)) == {prefix: provider for provider, prefix in providers.items()}


def test_only_providers_that_need_a_token_have_secrets_and_the_names_agree_everywhere() -> None:
    # AWS sensors are created with the role the job assumes. The other two each have a read-only
    # token for plans and the audit, and a read-write one that only the gated apply job sees.
    preflight, deploy, audit = read("scripts/ci-preflight.sh"), read(".github/workflows/deploy.yml"), read(".github/workflows/fleet-audit.yml")
    providers_tf = read("terraform/stacks/fleet/providers.tf")
    for provider, env in (("digitalocean", "DIGITALOCEAN_TOKEN"), ("linode", "LINODE_TOKEN")):
        assert f'provider "{provider}" {{}}' in providers_tf, "the token comes from the environment, never from a variable or a file"
        assert f"need secret {env}_READ" in preflight and f"need env-secret {env}" in preflight
        assert f"{env}: ${{{{ secrets.{env}_READ }}}}" in deploy and f"{env}: ${{{{ secrets.{env} }}}}" in deploy
        assert f"{env}: ${{{{ secrets.{env}_READ }}}}" in audit and f"secrets.{env} }}}}" not in audit, "the audit only ever reads"
    for text in (preflight, deploy, audit):
        assert not re.search(r"secrets\.AWS_|need (env-)?secret AWS_", text), "no stored AWS key for AWS sensors"


def test_every_provider_s_firewall_opens_the_same_honeypot_ports() -> None:
    lists = {}
    for provider in fleet_providers():
        text = read(f"terraform/modules/sensor-{provider}/variables.tf")
        block = re.search(r'^variable "honeypot_tcp_ports" \{\n(.*?)^\}', text, re.S | re.M).group(1)
        lists[provider] = json.loads(re.search(r"default\s+= (\[[^\]]+\])", block).group(1))
    assert len({tuple(v) for v in lists.values()}) == 1, lists
    ports = lists["digitalocean"]
    assert ports == sorted(ports) and len(ports) == len(set(ports)) == 11
    # The admin sshd may never sit on one of them; the fleet stack refuses the unprivileged ones by name.
    refused = re.search(r"!contains\(\[([0-9, ]+)\], var\.admin_ssh_port\)", read("terraform/stacks/fleet/variables.tf"))
    assert sorted(json.loads("[%s]" % refused.group(1))) == [p for p in ports if p >= 1024]


def test_every_sensor_module_offers_the_outputs_the_stack_and_the_runbooks_use() -> None:
    common = {"sensor_id", "ipv4_address", "own_ipv4_address", "size", "size_for_new", "replacement_order",
              "resource_id", "firewall_id", "rebuild_token"}
    for provider in fleet_providers():
        outputs = set(re.findall(r'^output "(\w+)"', read(f"terraform/modules/sensor-{provider}/outputs.tf"), re.M))
        assert common <= outputs, (provider, common - outputs)
        variables = set(re.findall(r'^variable "(\w+)"', read(f"terraform/modules/sensor-{provider}/variables.tf"), re.M))
        assert {"sensor_id", "region", "user_data", "reserved_ip", "rebuild_token", "admin_cidrs", "admin_ssh_port",
                "honeypot_tcp_ports"} <= variables, provider


def test_the_example_fleet_shows_a_sensor_of_every_provider() -> None:
    example = read("terraform/stacks/fleet/terraform.tfvars.example")
    for provider, prefix in fleet_providers().items():
        assert re.search(r'^\s*(#\s*)?"%s-[a-z0-9-]+-\d\d" = \{\n\s*(#\s*)?provider = "%s"' % (prefix, provider), example, re.M), provider
    assert "TOKEN" not in example and "token" not in example, "tokens come from the environment, never from tfvars"
