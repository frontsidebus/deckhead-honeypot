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

  # A numeric id: the assignment of a reserved address takes the droplet id
  # as a number, and a mock would make up a string.
  mock_resource "digitalocean_droplet" {
    defaults = {
      id           = "1001"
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
      alerts_topic_arn      = "arn:aws:sns:us-east-1:000000000000:deckhead-alerts"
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

run "tripwires_know_every_sensor_address" {
  command = apply

  assert {
    condition     = output.tripwire_alarms == { call = "deckhead-sensor-credentials-call", origin = "deckhead-sensor-credentials-origin" }
    error_message = "The fleet has both tripwire alarms."
  }

  assert {
    condition     = jsondecode(module.tripwire.event_patterns["origin"]).detail.sourceIPAddress == [{ "anything-but" = ["192.0.2.11", "192.0.2.12"] }]
    error_message = "A sign-in is expected from each sensor's own address and from nowhere else."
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
      "hz-fsn1-01" = {
        provider = "hetzner"
        region   = "fsn1"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "linode_sensor_id_must_fit_a_firewall_label" {
  command = plan

  variables {
    sensors = {
      "li-ap-southeast-aaaaa-01" = {
        provider = "linode"
        region   = "ap-southeast"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "linode_sensor_may_leave_size_out" {
  command = plan

  variables {
    sensors = {
      "li-us-east-01" = {
        provider = "linode"
        region   = "us-east"
      }
    }
  }

  # Linode has no per-region choice to make. Details are in linode.tftest.hcl.
  assert {
    condition     = module.sensor_linode["li-us-east-01"].size_for_new == "g6-standard-1"
    error_message = "A Linode sensor without a size gets the smallest shared plan with 2 GB."
  }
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

run "a_reserved_address_is_available_on_both_providers" {
  command = plan

  variables {
    sensors = {
      "do-nyc3-01" = {
        provider    = "digitalocean"
        region      = "nyc3"
        size        = "s-1vcpu-2gb"
        reserved_ip = true
      }
      "li-us-east-01" = {
        provider    = "linode"
        region      = "us-east"
        reserved_ip = true
      }
    }
  }

  # What Linode cannot do is said in an output, not found out during a rebuild.
  assert {
    condition     = module.sensor_digitalocean["do-nyc3-01"].replacement_order == "create_before_destroy" && module.sensor_linode["li-us-east-01"].replacement_order == "destroy_before_create"
    error_message = "A Linode sensor with a reserved IP is the only one replaced destroy-first."
  }
}

# The schedule: one token for the whole fleet, half a day short of the period
# so that a weekly run finds last week's token expired.
run "sensors_rebuild_on_a_schedule" {
  command = plan

  assert {
    condition     = length(time_rotating.rebuild) == 1 && time_rotating.rebuild[0].rotation_hours == 7 * 24 - 12
    error_message = "By default the rebuild token rotates every week, less half a day."
  }
}

run "the_schedule_can_be_turned_off" {
  command = plan

  variables {
    rebuild_every_days = 0
  }

  assert {
    condition     = length(time_rotating.rebuild) == 0
    error_message = "rebuild_every_days = 0 means no rebuild token."
  }

  assert {
    condition     = module.sensor_digitalocean["do-nyc3-01"].rebuild_token == "off" && module.sensor_linode["li-us-east-01"].rebuild_token == "off"
    error_message = "With the schedule off every sensor holds the same fixed token."
  }
}

run "a_partial_day_is_refused" {
  command = plan

  variables {
    rebuild_every_days = 2.5
  }

  expect_failures = [var.rebuild_every_days]
}
