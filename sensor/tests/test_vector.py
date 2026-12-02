"""vector.yaml against the storage and event contracts (sections 4 and 5)."""

from __future__ import annotations

import pytest

LOG_FILES = {
    "cowrie": "/var/log/deckhead/cowrie/cowrie.json",
    "decoy": "/var/log/deckhead/decoy/events.json",
    # One file per hour, started by Suricata itself (suricata/deckhead.yaml).
    "suricata": "/var/log/deckhead/suricata/eve-*.json",
}


@pytest.mark.parametrize("kind", LOG_FILES)
def test_source_reads_the_contract_file(vector_config, kind):
    source = vector_config["sources"][f"{kind}_file"]
    assert source["type"] == "file"
    assert source["include"] == [LOG_FILES[kind]]


def test_no_source_needs_the_docker_socket(vector_config):
    assert {s["type"] for s in vector_config["sources"].values()} == {"file"}


@pytest.mark.parametrize("kind", LOG_FILES)
def test_transform_sets_contract_fields_and_drops_bad_lines(vector_config, kind):
    transform = vector_config["transforms"][f"{kind}_normalise"]
    assert transform["type"] == "remap"
    assert transform["inputs"] == [f"{kind}_file"]
    assert transform["drop_on_error"] is True and transform["drop_on_abort"] is True
    assert transform["reroute_dropped"] is True
    source = transform["source"]
    assert '.sensor = "${SENSOR_ID}"' in source
    assert f'.log_type = "{kind}"' in source
    assert '.timestamp = format_timestamp!(ts, format: "%Y-%m-%dT%H:%M:%S%.6fZ")' in source
    assert ".src_ip" in source
    assert f"{kind}_normalise.dropped" in vector_config["sinks"]["unparseable"]["inputs"]


def test_suricata_timestamp_format_is_parsed(vector_config):
    assert '"%Y-%m-%dT%H:%M:%S%.f%z"' in vector_config["transforms"]["suricata_normalise"]["source"]


@pytest.mark.parametrize("kind", LOG_FILES)
def test_s3_sink_matches_storage_contract(vector_config, kind):
    sink = vector_config["sinks"][f"{kind}_s3"]
    assert sink["type"] == "aws_s3"
    assert sink["inputs"] == [f"{kind}_normalise"]
    assert sink["bucket"] == "${RAW_BUCKET}"
    assert sink["region"] == "${AWS_REGION}"
    # raw/<log_type>/<sensor_id>/date=YYYY-MM-DD/<epoch>-<uuid>.json.gz
    assert sink["key_prefix"] == f"raw/{kind}/${{SENSOR_ID}}/date=%F/"
    assert sink["filename_time_format"] == "%s"
    assert sink["filename_append_uuid"] is True
    assert sink["filename_extension"] == "json.gz"
    assert sink["compression"] == "gzip"
    assert sink["encoding"]["codec"] == "json"
    assert sink["encoding"]["except_fields"] == ["_ts"]
    assert sink["framing"]["method"] == "newline_delimited"
    assert sink["batch"]["timeout_secs"] == 60
    assert sink["buffer"]["type"] == "disk" and sink["buffer"]["when_full"] == "block"
    assert sink["acknowledgements"]["enabled"] is True
    # The role cannot HeadBucket or ListBucket.
    assert sink["healthcheck"]["enabled"] is False
    assert "endpoint" not in sink


@pytest.mark.parametrize("kind", LOG_FILES)
def test_s3_sink_has_no_static_credentials(vector_config, kind):
    auth = vector_config["sinks"][f"{kind}_s3"]["auth"]
    assert not {"access_key_id", "secret_access_key", "assume_role", "credentials_file"} & set(auth)


def test_only_s3_leaves_the_sensor(vector_config):
    assert {s["type"] for s in vector_config["sinks"].values()} == {"aws_s3", "blackhole"}


def test_api_is_loopback_only(vector_config):
    assert vector_config["api"]["address"].startswith("127.0.0.1:")


def test_every_transform_has_unit_tests(vector_config):
    targets = {i["insert_at"] for t in vector_config["tests"] for i in t["inputs"]}
    assert targets == {f"{kind}_normalise" for kind in LOG_FILES}
