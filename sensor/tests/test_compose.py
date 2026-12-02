"""compose.yaml against ARCHITECTURE.md sections 7 and 8."""

from __future__ import annotations

import re

import pytest

from conftest import CONTRACT_PORTS, SENSOR

ATTACKER_FACING = ("cowrie", "decoy")
ALL = ("cowrie", "decoy", "suricata", "vector")
PINNED = re.compile(r"^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")


def test_services_are_exactly_the_four(services):
    assert set(services) == set(ALL)


@pytest.mark.parametrize("name", ATTACKER_FACING + ("vector",))
def test_unprivileged_services_are_locked_down(services, name):
    svc = services[name]
    assert svc["cap_drop"] == ["ALL"]
    assert "cap_add" not in svc
    assert svc["read_only"] is True
    assert "no-new-privileges:true" in svc["security_opt"]
    uid, gid = svc["user"].split(":")
    assert int(uid) >= 100 and int(gid) >= 100, "must not run as root or a low system id"


def test_suricata_capabilities_are_the_documented_minimum(services):
    svc = services["suricata"]
    assert svc["cap_drop"] == ["ALL"]
    # The three it keeps, plus the three it needs once to switch to uid 998.
    assert sorted(svc["cap_add"]) == ["NET_ADMIN", "NET_RAW", "SETGID", "SETPCAP", "SETUID", "SYS_NICE"]
    assert svc["read_only"] is True
    assert "no-new-privileges:true" in svc["security_opt"]
    command = svc["command"]
    assert command[command.index("--user") + 1] == "suricata"
    assert command[command.index("--group") + 1] == "suricata"


@pytest.mark.parametrize("name", ALL)
def test_no_escape_hatches(services, name):
    svc = services[name]
    for key in ("privileged", "pid", "ipc", "devices", "cap_add_all", "userns_mode", "volumes_from", "extra_hosts", "dns"):
        assert key not in svc, f"{name} sets {key}"
    opts = svc.get("security_opt", [])
    assert not any("unconfined" in o or o.endswith(":false") for o in opts)
    mounts = [str(v) for v in svc.get("volumes", [])]
    assert not any("docker.sock" in m or "/var/run/docker" in m or "/run/docker" in m or "containerd" in m for m in mounts)
    assert not any(re.match(r"^/(:|$)|^/(proc|sys|dev|root|home)(/|:)", m) for m in mounts)


@pytest.mark.parametrize("name", ALL)
def test_limits_logging_health_restart(services, name):
    svc = services[name]
    assert re.fullmatch(r"\d+m", svc["mem_limit"])
    assert svc["memswap_limit"] == svc["mem_limit"], "no swap beyond the memory limit"
    assert 0 < float(svc["cpus"]) <= 1.0
    assert 0 < int(svc["pids_limit"]) <= 512
    assert svc["logging"]["driver"] == "json-file"
    assert svc["logging"]["options"]["max-size"] and int(svc["logging"]["options"]["max-file"]) >= 2
    assert svc["healthcheck"]["test"]
    assert svc["restart"] == "unless-stopped"


def test_memory_fits_a_2gb_sensor(services):
    total = sum(int(s["mem_limit"][:-1]) for s in services.values())
    assert total <= 1800


def test_pulled_images_are_pinned_by_tag_and_digest(services):
    for name in ("cowrie", "suricata", "vector"):
        assert PINNED.match(services[name]["image"]), name
        assert ":latest@" not in services[name]["image"]
        assert "build" not in services[name]
    assert services["cowrie"]["image"].startswith("cowrie/cowrie:")
    assert services["suricata"]["image"].startswith("jasonish/suricata:")
    assert services["vector"]["image"].startswith("timberio/vector:")


def test_decoy_is_built_locally_from_the_bundle_root(services):
    decoy = services["decoy"]
    assert decoy["build"]["context"] == ".."
    assert decoy["build"]["dockerfile"] == "apps/decoy/Dockerfile"
    assert decoy["pull_policy"] == "never"
    assert decoy["image"] == "deckhead/decoy:local"


def test_bootstrap_uses_the_same_pinned_images(services):
    text = (SENSOR / "bootstrap.sh").read_text()
    assert f"COWRIE_IMAGE='{services['cowrie']['image']}'" in text
    assert f"SURICATA_IMAGE='{services['suricata']['image']}'" in text


@pytest.mark.parametrize("name", ATTACKER_FACING)
def test_port_map_matches_contract(services, name):
    published = {}
    for entry in services[name]["ports"]:
        match = re.fullmatch(r"(\d+):(\d+)/tcp", entry)
        assert match, f"{entry}: ports must be host:container/tcp on all addresses"
        published[int(match.group(1))] = int(match.group(2))
    assert published == CONTRACT_PORTS[name]
    assert all(port >= 1024 for port in published.values()), "containers listen on unprivileged ports"


def test_only_cowrie_and_decoy_publish_ports(services):
    assert "ports" not in services["suricata"] and "ports" not in services["vector"]
    host_ports = [int(p.split(":")[0]) for n in ATTACKER_FACING for p in services[n]["ports"]]
    assert sorted(host_ports) == [22, 23, 80, 443, 2375, 3000, 8000, 8080, 8787, 8888, 11434]


def test_attacker_facing_containers_use_the_default_bridge(services):
    # No user-defined network: its embedded DNS would be a way out through dockerd.
    for name in ATTACKER_FACING:
        assert services[name]["network_mode"] == "bridge"
        assert "networks" not in services[name]
    assert services["suricata"]["network_mode"] == "host"
    assert services["vector"]["network_mode"] == "host"


def test_writable_mounts_are_only_log_and_state_dirs(services):
    writable = {
        name: sorted(str(v).split(":")[0] for v in svc.get("volumes", []) if not str(v).endswith(":ro"))
        for name, svc in services.items()
    }
    assert writable == {
        "cowrie": ["/var/lib/deckhead/cowrie", "/var/log/deckhead/cowrie"],
        "decoy": ["/var/log/deckhead/decoy"],
        "suricata": ["/var/log/deckhead/suricata"],
        "vector": ["/var/lib/deckhead/vector"],
    }


def test_decoy_gets_only_its_own_env_file(services):
    decoy = services["decoy"]
    assert decoy["env_file"] == ["${DECOY_ENV_FILE:-/etc/deckhead/decoy.env}"]
    assert "environment" not in decoy
    mounts = " ".join(decoy["volumes"])
    assert "sensor.env" not in mounts and "pki" not in mounts
    assert "/etc/deckhead/tls:/run/deckhead/tls:ro" in decoy["volumes"]


def test_nothing_but_the_signer_can_see_the_sensor_key(services):
    for name, svc in services.items():
        for mount in svc.get("volumes", []):
            source = str(mount).split(":")[0]
            assert not source.startswith("/etc/deckhead/pki"), name
            assert source != "/etc/deckhead" and source != "/etc", name


def test_vector_reads_logs_read_only_and_has_no_static_credentials(services):
    vector = services["vector"]
    for kind in ("cowrie", "decoy", "suricata"):
        assert f"/var/log/deckhead/{kind}:/var/log/deckhead/{kind}:ro" in vector["volumes"]
    env = vector["environment"]
    assert env["AWS_EC2_METADATA_SERVICE_ENDPOINT"] == "http://127.0.0.1:9911"
    assert not any(k in env for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "BAIT_SEED"))


def test_suricata_command_enables_contract_fingerprints(services):
    command = services["suricata"]["command"]
    sets = {command[i + 1] for i, arg in enumerate(command) if arg == "--set"}
    assert "app-layer.protocols.tls.ja3-fingerprints=yes" in sets
    assert "app-layer.protocols.tls.ja4-fingerprints=yes" in sets
    assert "app-layer.protocols.ssh.hassh=yes" in sets
    assert any(s.startswith("vars.address-groups.HOME_NET=${SURICATA_HOME_NET") for s in sets)
    assert "vars.port-groups.HTTP_PORTS=[80,443,2375,3000,8000,8080,8787,8888,11434]" in sets
    assert command[command.index("--include") + 1] == "/etc/suricata/deckhead.yaml"
