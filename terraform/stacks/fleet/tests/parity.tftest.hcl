# One fleet with a sensor on each of the three providers, on mock providers.
# The other suites take the providers one or two at a time; this one holds
# them side by side and checks that the stack treats them alike: one identity,
# one user-data template, one rebuild token, one tripwire, and the same
# answers from each sensor module. What a provider genuinely cannot do (keep
# a reserved address through a create-first rebuild) is asserted as the
# exception it is.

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

  mock_data "aws_availability_zones" {
    defaults = {
      names = ["eu-central-1a", "eu-central-1b"]
    }
  }

  mock_data "aws_ami" {
    defaults = {
      id = "ami-0123456789abcdef0"
    }
  }

  mock_resource "aws_instance" {
    defaults = {
      public_ip = "192.0.2.13"
    }
  }

  mock_resource "aws_eip" {
    defaults = {
      public_ip = "192.0.2.23"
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

  # No size anywhere: every provider has a default. The AWS sensor is in a
  # region other than the core stack's, which is the usual case for a fleet
  # that wants to be seen from many places.
  sensors = {
    "do-nyc3-01" = {
      provider = "digitalocean"
      region   = "nyc3"
    }
    "li-us-east-01" = {
      provider = "linode"
      region   = "us-east"
    }
    "aws-eu-central-1-01" = {
      provider = "aws"
      region   = "eu-central-1"
    }
  }
}

run "one_sensor_on_each_provider_from_one_map" {
  command = apply

  assert {
    condition     = output.sensor_ids == tolist(["aws-eu-central-1-01", "do-nyc3-01", "li-us-east-01"])
    error_message = "sensor_ids lists the sensors of every provider, sorted."
  }

  assert {
    condition = output.sensors == {
      "aws-eu-central-1-01" = { provider = "aws", ip = "192.0.2.13", size = "t3.small" }
      "do-nyc3-01"          = { provider = "digitalocean", ip = "192.0.2.11", size = "s-1vcpu-2gb-amd" }
      "li-us-east-01"       = { provider = "linode", ip = "192.0.2.12", size = "g6-standard-1" }
    }
    error_message = "Each sensor is reported with its provider, address and the default size of that provider."
  }

  assert {
    condition     = keys(module.sensor_digitalocean) == ["do-nyc3-01"] && keys(module.sensor_linode) == ["li-us-east-01"] && keys(module.sensor_aws) == ["aws-eu-central-1-01"]
    error_message = "Each sensor is built by its own provider's module and by no other."
  }

  # Identity: one role, one certificate per sensor, whatever the provider.
  assert {
    condition     = jsondecode(module.identity.trust_policy_json).Statement[0].Condition.StringEquals["aws:PrincipalTag/x509Subject/CN"] == ["aws-eu-central-1-01", "do-nyc3-01", "li-us-east-01"]
    error_message = "Every sensor signs in with its own certificate; the AWS sensor is no exception."
  }

  # User data: the same sensor.env keys in the same order for every provider.
  assert {
    condition = alltrue([
      for id, s in var.sensors : alltrue([
        for needle in ["SENSOR_ID=${id}\n", "SENSOR_PROVIDER=${s.provider}\n", "AWS_REGION=us-east-1\n", "BUNDLE_SHA256=${output.sensor_bundle.sha256}\n", "ROLE_ARN=arn:aws:iam::000000000000:role/deckhead-sensor\n"] :
        strcontains(one([for f in yamldecode(nonsensitive(module.cloudinit[id].user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), needle)
      ])
    ])
    error_message = "Every sensor is told its id and provider, the one bundle, the one role, and the core region for S3 (not the region it runs in)."
  }

  assert {
    condition     = length(distinct([for id, m in module.cloudinit : join(",", m.sensor_env_keys)])) == 1
    error_message = "sensor.env has the same keys in the same order on every provider."
  }

  assert {
    condition = alltrue([
      for id, m in module.cloudinit : length(yamldecode(nonsensitive(m.user_data)).write_files) == (var.sensors[id].provider == "aws" ? 5 : 4)
    ])
    error_message = "The user data differs between providers by exactly one file, the EC2 first-boot wrapper."
  }

  # Rebuild: one token for the fleet, and every sensor replaced create-first.
  assert {
    condition = length(distinct(concat(
      [for id, m in module.sensor_digitalocean : m.rebuild_token],
      [for id, m in module.sensor_linode : m.rebuild_token],
      [for id, m in module.sensor_aws : m.rebuild_token],
    ))) == 1 && module.sensor_aws["aws-eu-central-1-01"].rebuild_token != "off"
    error_message = "The whole fleet shares one rebuild token."
  }

  assert {
    condition = distinct(concat(
      [for id, m in module.sensor_digitalocean : m.replacement_order],
      [for id, m in module.sensor_linode : m.replacement_order],
      [for id, m in module.sensor_aws : m.replacement_order],
    )) == tolist(["create_before_destroy"])
    error_message = "Without a reserved address a sensor is never dark during a rebuild, on any provider."
  }

  # Tripwire: the address of every sensor, from every provider.
  assert {
    condition     = jsondecode(module.tripwire.event_patterns["origin"]).detail.sourceIPAddress == [{ "anything-but" = ["192.0.2.11", "192.0.2.12", "192.0.2.13"] }]
    error_message = "The origin tripwire knows the address of every sensor in the fleet."
  }

  # The AWS sensor's network is where the sensor is, not where core is.
  assert {
    condition     = keys(module.aws_sensor_network) == ["eu-central-1"] && module.sensor_aws["aws-eu-central-1-01"].region == "eu-central-1"
    error_message = "An AWS sensor and its VPC are created in the sensor's own region."
  }
}

run "a_reserved_address_on_every_provider" {
  command = plan

  variables {
    sensors = {
      "do-nyc3-01" = {
        provider    = "digitalocean"
        region      = "nyc3"
        reserved_ip = true
      }
      "li-us-east-01" = {
        provider    = "linode"
        region      = "us-east"
        reserved_ip = true
      }
      "aws-eu-central-1-01" = {
        provider    = "aws"
        region      = "eu-central-1"
        reserved_ip = true
      }
    }
  }

  assert {
    condition = {
      digitalocean = module.sensor_digitalocean["do-nyc3-01"].replacement_order
      linode       = module.sensor_linode["li-us-east-01"].replacement_order
      aws          = module.sensor_aws["aws-eu-central-1-01"].replacement_order
      } == {
      digitalocean = "create_before_destroy"
      linode       = "destroy_before_create"
      aws          = "destroy_before_create"
    }
    error_message = "reserved_ip works on every provider. Only DigitalOcean can keep the address and stay up during a rebuild; the others say so in an output."
  }
}

run "admin_ssh_is_one_setting_for_every_provider" {
  command = plan

  variables {
    admin_cidrs           = ["198.51.100.7/32"]
    admin_ssh_public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureFixtureFixtureFixtureFixtureFixtureFi operator"]
  }

  assert {
    condition = alltrue([
      for id, m in module.cloudinit : strcontains(nonsensitive(m.user_data), "deckadmin") && strcontains(nonsensitive(m.user_data), "22222")
    ])
    error_message = "With admin_cidrs set, every sensor gets the deckadmin user and the admin port, on every provider."
  }
}

run "without_admin_cidrs_no_sensor_has_an_admin_user" {
  command = plan

  assert {
    condition     = alltrue([for id, m in module.cloudinit : !strcontains(nonsensitive(m.user_data), "deckadmin")])
    error_message = "The default fleet is sealed on every provider: no admin user in any sensor's user data."
  }
}

run "an_id_prefix_of_another_provider_is_refused_whichever_it_is" {
  command = plan

  variables {
    sensors = {
      "li-nyc3-01" = {
        provider = "digitalocean"
        region   = "nyc3"
      }
      "aws-us-east-01" = {
        provider = "linode"
        region   = "us-east"
      }
      "do-us-east-1-01" = {
        provider = "aws"
        region   = "us-east-1"
      }
    }
  }

  expect_failures = [var.sensors]
}
