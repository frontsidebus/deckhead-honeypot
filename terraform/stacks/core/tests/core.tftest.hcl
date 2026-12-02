# Wiring and security invariants for the core stack. The AWS provider is
# mocked; the bundle is built for real (python3 only) from a fixture tree, so
# the result does not depend on what the rest of the repository contains.
# The modules have their own, more detailed suites.

mock_provider "cloudflare" {}

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
    }
  }
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "us-east-1"
    }
  }
  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-1a", "us-east-1b"]
    }
  }
  mock_data "aws_ssm_parameter" {
    defaults = {
      value = "ami-0123456789abcdef0"
    }
  }
  # The provider still validates ARN-typed arguments under mocking.
  mock_resource "aws_sqs_queue" {
    defaults = {
      arn = "arn:aws:sqs:us-east-1:123456789012:deckhead-raw-mock"
      url = "https://sqs.us-east-1.amazonaws.com/123456789012/deckhead-raw-mock"
    }
  }
  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:us-east-1:123456789012:deckhead-alerts"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/deckhead-mgmt"
    }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-east-1:123456789012:log-group:/deckhead/mgmt/vpc-flow"
    }
  }
  mock_resource "aws_eip" {
    defaults = {
      public_ip = "203.0.113.10"
    }
  }
  mock_resource "aws_instance" {
    defaults = {
      id = "i-0123456789abcdef0"
    }
  }
}

variables {
  zone               = "example.test"
  id_host            = "id.example.test"
  letsencrypt_email  = "ops@example.test"
  sensor_ids         = ["do-nyc3-01"]
  bundle_source_root = "./tests/fixtures/bundle"
}

run "bundle_is_reproducible_and_published" {
  command = apply

  # The fixture holds five bundled files (one of them binary) and one under
  # tests/ that must be left out.
  assert {
    condition     = data.external.mgmt_bundle.result.file_count == "5"
    error_message = "The bundle must contain the fixture's five files and exclude tests/."
  }

  # Pinned: the build is byte-for-byte reproducible, so this digest only
  # changes if the fixture or the zip layout changes.
  assert {
    condition     = data.external.mgmt_bundle.result.sha256 == "678ee058fb44d640b02622f5f5dd96c927b9256a72377b7935a53ed1122f0a62"
    error_message = "The bundle digest changed: the build is no longer reproducible, or the fixture was edited."
  }

  assert {
    condition     = aws_s3_object.mgmt_bundle.key == "mgmt/bundle-678ee058fb44d640b02622f5f5dd96c927b9256a72377b7935a53ed1122f0a62.zip"
    error_message = "The bundle must be uploaded as mgmt/bundle-<sha256>.zip."
  }

  assert {
    condition     = aws_s3_object.mgmt_bundle.bucket == "deckhead-artifacts-123456789012"
    error_message = "The bundle must go to the artifacts bucket."
  }

  assert {
    condition = (
      aws_ssm_parameter.mgmt_bundle.name == "/deckhead/mgmt/bundle" &&
      aws_ssm_parameter.mgmt_bundle.type == "String" &&
      jsondecode(aws_ssm_parameter.mgmt_bundle.value) == {
        key    = "mgmt/bundle-678ee058fb44d640b02622f5f5dd96c927b9256a72377b7935a53ed1122f0a62.zip"
        sha256 = "678ee058fb44d640b02622f5f5dd96c927b9256a72377b7935a53ed1122f0a62"
      }
    )
    error_message = "The /deckhead/mgmt/bundle pointer must be JSON {key, sha256} for the uploaded object."
  }
}

run "secrets_and_outputs" {
  command = apply

  assert {
    condition     = aws_ssm_parameter.bait_seed.name == "/deckhead/bait-seed" && aws_ssm_parameter.bait_seed.type == "SecureString"
    error_message = "The bait seed must be a SecureString at /deckhead/bait-seed."
  }

  assert {
    condition     = issensitive(output.bait_seed) && length(nonsensitive(output.bait_seed)) == 48
    error_message = "The bait_seed output must be sensitive and 48 characters."
  }

  assert {
    condition = (
      output.raw_bucket_name == "deckhead-raw-123456789012" &&
      output.raw_bucket_arn == "arn:aws:s3:::deckhead-raw-123456789012" &&
      output.index_bucket_name == "deckhead-index-123456789012" &&
      output.artifacts_bucket_name == "deckhead-artifacts-123456789012"
    )
    error_message = "Bucket outputs are off contract."
  }

  assert {
    condition     = toset(keys(output.queue_urls)) == toset(["cowrie", "decoy", "suricata"]) && toset(keys(output.queue_arns)) == toset(["cowrie", "decoy", "suricata"])
    error_message = "Queue outputs must be keyed by log type."
  }

  assert {
    condition = output.console_host == "deckhead.example.test" && output.grafana_host == "deckhead-grafana.example.test" && output.dns_records == [
      { name = "deckhead.example.test", type = "A", value = "203.0.113.10" },
      { name = "deckhead-grafana.example.test", type = "A", value = "203.0.113.10" },
    ]
    error_message = "Hostnames must be <label>.<zone> and dns_records must point them at the mgmt Elastic IP."
  }

  assert {
    condition     = output.mgmt_instance_id == "i-0123456789abcdef0"
    error_message = "mgmt_instance_id must expose the instance for CD."
  }
}

run "rejects_malformed_zone" {
  command = plan

  variables {
    zone = "Example.Test."
  }

  expect_failures = [var.zone]
}

run "an_empty_alarm_email_plans_like_an_unset_one" {
  command = plan

  variables {
    alarm_email = ""
  }

  assert {
    condition     = output.alerts_topic_arn != ""
    error_message = "an empty alarm_email (an unset CI secret) must be accepted and mean no subscription"
  }
}

run "dns_is_left_alone_without_a_zone_id" {
  command = plan

  assert {
    condition     = length(module.dns) == 0 && output.dns_managed == false
    error_message = "no Cloudflare records may be planned unless cloudflare_zone_id is set"
  }
}

run "dns_is_left_alone_with_an_empty_zone_id" {
  command = plan

  variables {
    cloudflare_zone_id = ""
  }

  assert {
    condition     = length(module.dns) == 0
    error_message = "an empty zone id (an unset CI secret) must behave like null"
  }
}

run "dns_records_follow_the_mgmt_hosts" {
  command = plan

  variables {
    cloudflare_zone_id = "0123456789abcdef0123456789abcdef"
  }

  assert {
    condition     = length(module.dns) == 1 && output.dns_managed == true
    error_message = "setting cloudflare_zone_id must turn DNS management on"
  }
  assert {
    condition = toset(keys(module.dns[0].record_ids)) == toset([
      "A/deckhead.example.test",
      "A/deckhead-grafana.example.test",
    ])
    error_message = "exactly the console and grafana A records must be managed"
  }
}
