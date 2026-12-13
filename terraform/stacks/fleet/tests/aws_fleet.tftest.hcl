# AWS sensors in the whole fleet stack, on mock providers: the counterpart of
# fleet.tftest.hcl for the third provider. An AWS sensor is wired like any
# other (certificate identity, shared cloud-init, rebuild token, tripwire
# address) and lives in a VPC per region that is not the mgmt node's.
# The module's own behaviour is in aws.tftest.hcl and aws_network.tftest.hcl.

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
      names = ["us-east-1a", "us-east-1b"]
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
  mock_resource "digitalocean_droplet" {
    defaults = {
      id           = "1001"
      ipv4_address = "192.0.2.11"
    }
  }
}

mock_provider "linode" {}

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
    "aws-us-east-1-01" = {
      provider = "aws"
      region   = "us-east-1"
    }
    "do-nyc3-01" = {
      provider = "digitalocean"
      region   = "nyc3"
      size     = "s-1vcpu-2gb"
    }
  }
}

run "a_fleet_without_aws_sensors_creates_nothing_in_ec2" {
  command = plan

  variables {
    sensors = {
      "do-nyc3-01" = {
        provider = "digitalocean"
        region   = "nyc3"
        size     = "s-1vcpu-2gb"
      }
    }
  }

  assert {
    condition     = length(module.sensor_aws) == 0 && length(module.aws_sensor_network) == 0
    error_message = "With no AWS sensor there is no sensor VPC and no instance: an existing fleet is not touched."
  }
}

run "an_aws_sensor_beside_a_droplet" {
  command = apply

  assert {
    condition     = output.sensor_ids == tolist(["aws-us-east-1-01", "do-nyc3-01"])
    error_message = "sensor_ids lists every sensor, sorted."
  }

  assert {
    condition = output.sensors == {
      "aws-us-east-1-01" = { provider = "aws", ip = "192.0.2.13", size = "t3.small" }
      "do-nyc3-01"       = { provider = "digitalocean", ip = "192.0.2.11", size = "s-1vcpu-2gb" }
    }
    error_message = "sensors maps each id to its provider, address and size; an AWS sensor without a size is a t3.small."
  }

  assert {
    condition     = jsondecode(module.identity.trust_policy_json).Statement[0].Condition.StringEquals["aws:PrincipalTag/x509Subject/CN"] == ["aws-us-east-1-01", "do-nyc3-01"]
    error_message = "An AWS sensor signs in with a certificate like every other sensor: its id is in the role's trust policy."
  }

  assert {
    condition = alltrue([
      for needle in ["SENSOR_ID=aws-us-east-1-01\n", "SENSOR_PROVIDER=aws\n", "ROLE_ARN=arn:aws:iam::000000000000:role/deckhead-sensor\n", "BUNDLE_SHA256=${output.sensor_bundle.sha256}\n"] :
      strcontains(one([for f in yamldecode(nonsensitive(module.cloudinit["aws-us-east-1-01"].user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), needle)
    ])
    error_message = "Its user_data names the sensor and the provider, pins the bundle and points at the shared sensor role."
  }

  assert {
    condition     = !can(regex("(AKIA|ASIA)[0-9A-Z]{16}|(?i)aws_secret_access_key", nonsensitive(module.cloudinit["aws-us-east-1-01"].user_data)))
    error_message = "No AWS keys in user_data."
  }

  assert {
    condition     = jsondecode(module.tripwire.event_patterns["origin"]).detail.sourceIPAddress == [{ "anything-but" = ["192.0.2.11", "192.0.2.13"] }]
    error_message = "The origin tripwire expects a sign-in from the AWS sensor's address as from any other sensor's."
  }

  assert {
    condition     = keys(module.aws_sensor_network) == ["us-east-1"] && module.aws_sensor_network["us-east-1"].vpc_cidr == "10.90.0.0/24"
    error_message = "One sensor VPC in the one region that has an AWS sensor."
  }

  assert {
    condition     = module.sensor_aws["aws-us-east-1-01"].region == "us-east-1" && module.sensor_aws["aws-us-east-1-01"].replacement_order == "create_before_destroy"
    error_message = "The sensor is in the region its entry names and is replaced create-first."
  }

  assert {
    condition     = module.sensor_aws["aws-us-east-1-01"].rebuild_token == module.sensor_digitalocean["do-nyc3-01"].rebuild_token && module.sensor_aws["aws-us-east-1-01"].rebuild_token != "off"
    error_message = "The AWS sensor holds the fleet's one rebuild token."
  }
}

run "aws_sensors_in_two_regions_get_a_network_each" {
  command = plan

  variables {
    sensors = {
      "aws-us-east-1-01" = {
        provider = "aws"
        region   = "us-east-1"
      }
      "aws-us-east-1-02" = {
        provider = "aws"
        region   = "us-east-1"
        size     = "t3.medium"
      }
      "aws-eu-central-1-01" = {
        provider    = "aws"
        region      = "eu-central-1"
        reserved_ip = true
      }
    }
  }

  assert {
    condition     = keys(module.aws_sensor_network) == ["eu-central-1", "us-east-1"]
    error_message = "One network per region, shared by the sensors of that region."
  }

  assert {
    condition     = module.sensor_aws["aws-eu-central-1-01"].region == "eu-central-1" && module.aws_sensor_network["eu-central-1"].region == "eu-central-1"
    error_message = "A sensor and its network are in the sensor's region, not the provider's."
  }

  assert {
    condition     = module.sensor_aws["aws-us-east-1-02"].size_for_new == "t3.medium" && module.sensor_aws["aws-us-east-1-01"].size_for_new == "t3.small"
    error_message = "size is the instance type; without one the default is used."
  }

  # What AWS cannot do with an Elastic IP is said in an output, as for Linode.
  assert {
    condition     = module.sensor_aws["aws-eu-central-1-01"].replacement_order == "destroy_before_create" && module.sensor_aws["aws-us-east-1-01"].replacement_order == "create_before_destroy"
    error_message = "reserved_ip is an Elastic IP, and that sensor is replaced destroy-first."
  }
}

run "admin_ssh_reaches_an_aws_sensor_like_any_other" {
  command = plan

  variables {
    admin_cidrs           = ["192.0.2.10/32"]
    admin_ssh_public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST operator"]
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(module.cloudinit["aws-us-east-1-01"].user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), "ADMIN_SSH_PORT=22222\n") && yamldecode(nonsensitive(module.cloudinit["aws-us-east-1-01"].user_data)).users[0].name == "deckadmin"
    error_message = "Admin SSH on an AWS sensor is the same key-only cloud-init user, not an EC2 key pair."
  }
}

run "the_schedule_can_be_turned_off_for_aws_too" {
  command = plan

  variables {
    rebuild_every_days = 0
  }

  assert {
    condition     = module.sensor_aws["aws-us-east-1-01"].rebuild_token == "off"
    error_message = "With the schedule off the AWS sensor holds the same fixed token as the others."
  }
}

run "an_aws_sensor_id_starts_with_aws" {
  command = plan

  variables {
    sensors = {
      "do-us-east-1-01" = {
        provider = "aws"
        region   = "us-east-1"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "an_aws_id_is_not_for_another_provider" {
  command = plan

  variables {
    sensors = {
      "aws-nyc3-01" = {
        provider = "digitalocean"
        region   = "nyc3"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "an_availability_zone_is_not_a_region" {
  command = plan

  variables {
    sensors = {
      "aws-us-east-1-01" = {
        provider = "aws"
        region   = "us-east-1a"
      }
    }
  }

  expect_failures = [var.sensors]
}

run "an_arm_instance_type_is_refused" {
  command = plan

  variables {
    sensors = {
      "aws-us-east-1-01" = {
        provider = "aws"
        region   = "us-east-1"
        size     = "t4g.small"
      }
    }
  }

  expect_failures = [var.sensors]
}
