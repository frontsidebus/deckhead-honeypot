# The whole fleet stack on mock providers. The sensor bundle is built for
# real (python3, stdlib) from this checkout; nothing is uploaded.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }

  mock_resource "aws_rolesanywhere_trust_anchor" {
    defaults = {
      arn = "arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/11111111-1111-1111-1111-111111111111"
    }
  }

  mock_resource "aws_rolesanywhere_profile" {
    defaults = {
      arn = "arn:aws:rolesanywhere:us-east-1:000000000000:profile/22222222-2222-2222-2222-222222222222"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::000000000000:role/deckhead-sensor"
    }
  }
}

mock_provider "digitalocean" {
  mock_data "digitalocean_sizes" {
    defaults = {
      sizes = [
        { slug = "s-1vcpu-2gb-amd", memory = 2048, vcpus = 1, disk = 50, transfer = 2, price_monthly = 14, price_hourly = 0.021, available = true, regions = ["nyc3"], gpu_info = [] },
      ]
    }
  }

  mock_resource "digitalocean_droplet" {
    defaults = {
      ipv4_address = "192.0.2.11"
    }
  }
}

mock_provider "linode" {
  mock_resource "linode_firewall" {
    defaults = {
      id = "424242"
    }
  }

  mock_resource "linode_instance" {
    defaults = {
      ipv4 = ["192.0.2.12"]
    }
  }
}

override_data {
  target = data.terraform_remote_state.core
  values = {
    outputs = {
      raw_bucket_name       = "deckhead-raw-000000000000"
      raw_bucket_arn        = "arn:aws:s3:::deckhead-raw-000000000000"
      artifacts_bucket_name = "deckhead-artifacts-000000000000"
      artifacts_bucket_arn  = "arn:aws:s3:::deckhead-artifacts-000000000000"
      bait_seed             = "testseedtestseedtestseedtestseedtestseedtestseed"
      region                = "us-east-1"
    }
  }
}

variables {
  core_state_bucket = "deckhead-tfstate-000000000000"

  sensors = {
    "do-nyc3-01" = {
      provider = "digitalocean"
      region   = "nyc3"
      size     = "s-1vcpu-2gb"
    }
    "li-us-east-01" = {
      provider = "linode"
      region   = "us-east"
      size     = "g6-standard-1"
      persona  = "default"
    }
  }
}

run "empty_fleet_plans" {
  command = plan

  variables {
    sensors = {}
  }

  assert {
    condition     = length(output.sensor_ids) == 0 && output.core_sensor_ids_tfvars == "sensor_ids = []"
    error_message = "An empty fleet is valid."
  }

  assert {
    condition     = length(module.sensor_digitalocean) == 0 && length(module.sensor_linode) == 0
    error_message = "No sensors, no instances."
  }
}

run "two_sensors" {
  command = apply

  assert {
    condition     = output.sensor_ids == tolist(["do-nyc3-01", "li-us-east-01"])
    error_message = "sensor_ids lists every sensor, sorted."
  }

  assert {
    condition     = output.core_sensor_ids_tfvars == "sensor_ids = [\"do-nyc3-01\",\"li-us-east-01\"]"
    error_message = "core_sensor_ids_tfvars is ready to paste into core's tfvars."
  }

  assert {
    condition = output.sensors == {
      "do-nyc3-01"    = { provider = "digitalocean", ip = "192.0.2.11", size = "s-1vcpu-2gb" }
      "li-us-east-01" = { provider = "linode", ip = "192.0.2.12", size = "g6-standard-1" }
    }
    error_message = "sensors maps each id to its provider, address and size."
  }

  assert {
    condition     = can(regex("^sensor/bundle-[0-9a-f]{64}\\.zip$", aws_s3_object.sensor_bundle.key)) && aws_s3_object.sensor_bundle.key == "sensor/bundle-${output.sensor_bundle.sha256}.zip"
    error_message = "The bundle key carries its own sha256."
  }

  assert {
    condition     = aws_s3_object.sensor_bundle.bucket == "deckhead-artifacts-000000000000" && filesha256(aws_s3_object.sensor_bundle.source) == output.sensor_bundle.sha256
    error_message = "The uploaded file is the bundle whose sha256 the sensors verify."
  }

  assert {
    condition = alltrue([for id, m in module.cloudinit : alltrue([
      for needle in ["BUNDLE_SHA256=${output.sensor_bundle.sha256}\n", "SENSOR_ID=${id}\n", "ADMIN_SSH_PORT=\n", "RAW_BUCKET=deckhead-raw-000000000000\n"] :
      strcontains(one([for f in yamldecode(nonsensitive(m.user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), needle)
    ]) && m.user_data_bytes < 12000])
    error_message = "Each sensor's user_data pins the bundle, names the sensor, has no admin SSH and is small."
  }

  assert {
    condition     = alltrue([for id, m in module.cloudinit : !can(regex("(AKIA|ASIA)[0-9A-Z]{16}|(?i)aws_secret_access_key", nonsensitive(m.user_data)))])
    error_message = "No AWS keys in user_data."
  }

  assert {
    condition     = jsondecode(module.identity.trust_policy_json).Statement[0].Condition.StringEquals["aws:PrincipalTag/x509Subject/CN"] == ["do-nyc3-01", "li-us-east-01"]
    error_message = "The role trusts exactly the fleet's sensor ids."
  }

  assert {
    condition     = one([for s in jsondecode(module.identity.role_policy_json).Statement : s.Resource if s.Action == "s3:PutObject"]) == "arn:aws:s3:::deckhead-raw-000000000000/raw/*/$${aws:PrincipalTag/x509Subject/CN}/*"
    error_message = "The role writes to the core stack's raw bucket, own prefix only."
  }
}

run "admin_cidrs_without_keys_is_refused" {
  command = plan

  variables {
    admin_cidrs = ["192.0.2.10/32"]
  }

  expect_failures = [var.admin_ssh_public_keys]
}

run "sensor_id_must_match_provider" {
  command = plan

  variables {
    sensors = {
      "li-nyc3-01" = {
        provider = "digitalocean"
        region   = "nyc3"
        size     = "s-1vcpu-2gb"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "sensor_id_format_is_enforced" {
  command = plan

  variables {
    sensors = {
      "do-NYC3-1" = {
        provider = "digitalocean"
        region   = "nyc3"
        size     = "s-1vcpu-2gb"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "unknown_provider_is_refused" {
  command = plan

  variables {
    sensors = {
      "do-nyc3-01" = {
        provider = "aws"
        region   = "nyc3"
        size     = "s-1vcpu-2gb"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "linode_sensor_without_size_is_refused" {
  command = plan

  variables {
    sensors = {
      "li-us-east-01" = {
        provider = "linode"
        region   = "us-east"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "digitalocean_sensor_may_leave_size_out" {
  command = plan

  variables {
    sensors = {
      "do-nyc3-01" = {
        provider = "digitalocean"
        region   = "nyc3"
      }
    }
  }

  # The mocked provider offers one size in nyc3. Selection rules are in sizes.tftest.hcl.
  assert {
    condition     = module.sensor_digitalocean["do-nyc3-01"].size_for_new == "s-1vcpu-2gb-amd"
    error_message = "A DigitalOcean sensor without a size gets one the region offers."
  }
}
