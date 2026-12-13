# sensor-aws: the security group, the hardening of the instance, instance
# types and replacement. The counterpart, for EC2, of firewalls.tftest.hcl,
# sizes.tftest.hcl, linode.tftest.hcl and rebuild.tftest.hcl. The mock
# provider gives every created instance a new random id, so a changed
# resource_id means the instance was replaced.

mock_provider "aws" {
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

variables {
  sensor_id     = "aws-us-east-1-01"
  region        = "us-east-1"
  vpc_id        = "vpc-0aaaaaaaaaaaaaaaa"
  subnet_id     = "subnet-0bbbbbbbbbbbbbbbb"
  user_data     = "#cloud-config\n"
  rebuild_token = "2026-01-05T04:00:00Z"
}

# --- Security group ---------------------------------------------------------

run "default_has_no_admin_ingress" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  assert {
    condition     = toset([for r in aws_vpc_security_group_ingress_rule.honeypot : r.from_port]) == toset([22, 23, 80, 443, 2375, 3000, 8000, 8080, 8787, 8888, 11434])
    error_message = "Inbound TCP is exactly the honeypot ports of ARCHITECTURE.md section 7, the set the other providers open."
  }

  assert {
    condition = alltrue([
      for r in aws_vpc_security_group_ingress_rule.honeypot :
      r.ip_protocol == "tcp" && r.from_port == r.to_port && r.cidr_ipv4 == "0.0.0.0/0" && r.cidr_ipv6 == null
    ])
    error_message = "Each honeypot rule is one TCP port, IPv4 only."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.icmp.ip_protocol == "icmp" && aws_vpc_security_group_ingress_rule.icmp.cidr_ipv4 == "0.0.0.0/0"
    error_message = "ICMP is accepted, as on the other providers."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.admin) == 0
    error_message = "With no admin_cidrs there is no admin ingress rule at all."
  }

  assert {
    condition = { for k, r in aws_vpc_security_group_egress_rule.this : k => "${r.ip_protocol}/${r.from_port}-${r.to_port} ${r.cidr_ipv4}" } == {
      https   = "tcp/443-443 0.0.0.0/0"
      dns-tcp = "tcp/53-53 0.0.0.0/0"
      dns-udp = "udp/53-53 0.0.0.0/0"
      ntp     = "udp/123-123 0.0.0.0/0"
    }
    error_message = "Outbound is HTTPS, DNS and NTP and nothing else: no SSH, no SMTP, no plain HTTP, no all-protocols rule."
  }

  assert {
    condition     = aws_security_group.this.vpc_id == "vpc-0aaaaaaaaaaaaaaaa" && aws_security_group.this.name == "deckhead-aws-us-east-1-01"
    error_message = "The group is in the sensor VPC and named for the sensor."
  }

  assert {
    condition     = aws_security_group.this.revoke_rules_on_delete != true && !can(regex("(?m)^\\s*(ingress|egress)\\s*[={]", file("../../modules/sensor-aws/main.tf")))
    error_message = "The group has no inline rules: with none, the provider removes the allow-all egress rule AWS gives a new group."
  }
}

run "admin_only_from_admin_cidrs" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    admin_cidrs = ["192.0.2.10/32", "198.51.100.0/24"]
  }

  assert {
    condition     = toset([for r in aws_vpc_security_group_ingress_rule.admin : r.cidr_ipv4]) == toset(["192.0.2.10/32", "198.51.100.0/24"])
    error_message = "The admin port is open to admin_cidrs only."
  }

  assert {
    condition     = alltrue([for r in aws_vpc_security_group_ingress_rule.admin : r.ip_protocol == "tcp" && r.from_port == 22222 && r.to_port == 22222])
    error_message = "The admin rule is the one admin port."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.honeypot) == 11
    error_message = "Admin SSH adds a rule and changes no honeypot rule."
  }
}

run "refuses_open_admin" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    admin_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.admin_cidrs]
}

run "admin_port_collision_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    admin_cidrs    = ["192.0.2.10/32"]
    admin_ssh_port = 8080
  }

  expect_failures = [aws_security_group.this]
}

# --- The instance -----------------------------------------------------------

run "the_instance_has_no_cloud_identity_and_no_key_pair" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  # Both arguments are computed when left out, so a mock provider would make a
  # value up. What can be checked is that the module never sets them and
  # creates nothing in IAM: the module's own text is read. (The paths are
  # relative to the stack, where terraform test runs.)
  assert {
    condition     = length(aws_instance.this) == 1 && !can(regex("(?m)^\\s*(iam_instance_profile|key_name)\\s*=", file("../../modules/sensor-aws/main.tf")))
    error_message = "A sensor instance must not be given an instance profile or a key pair: it signs in with its certificate, like every other sensor."
  }

  assert {
    condition     = length(aws_instance.this) == 1 && !can(regex("\"aws_(iam_|key_pair|ssm_|vpc_peering|vpc_endpoint|ec2_transit)", join("\n", [for f in fileset("../../modules", "sensor-aws*/*.tf") : file("../../modules/${f}")])))
    error_message = "The AWS sensor modules create no IAM resource, key pair, SSM resource, peering, endpoint or transit gateway."
  }
}

run "metadata_service_is_version_2_and_cannot_leave_the_host" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  assert {
    condition     = aws_instance.this[0].metadata_options[0].http_tokens == "required" && aws_instance.this[0].metadata_options[0].http_put_response_hop_limit == 1
    error_message = "IMDSv2 is required, with a hop limit of 1 so that a container cannot get an answer."
  }

  assert {
    condition     = aws_instance.this[0].metadata_options[0].http_endpoint == "enabled" && aws_instance.this[0].metadata_options[0].http_protocol_ipv6 == "disabled" && aws_instance.this[0].metadata_options[0].instance_metadata_tags == "disabled"
    error_message = "The endpoint is on (cloud-init reads the user data from it), IPv4 only, without tags."
  }
}

run "root_volume_is_encrypted_and_the_image_is_canonicals" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  assert {
    condition     = aws_instance.this[0].root_block_device[0].encrypted == true && aws_instance.this[0].root_block_device[0].volume_type == "gp3" && aws_instance.this[0].root_block_device[0].delete_on_termination == true
    error_message = "The root volume is encrypted and goes with the instance."
  }

  assert {
    condition     = data.aws_ami.ubuntu[0].owners == tolist(["099720109477"]) && data.aws_ami.ubuntu[0].most_recent == true
    error_message = "The image is looked up with an owner filter: Canonical's account and no other."
  }

  assert {
    condition     = one([for f in data.aws_ami.ubuntu[0].filter : f.values if f.name == "name"]) == toset(["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"])
    error_message = "The image is Ubuntu 24.04 x86-64, the release bootstrap.sh targets on every provider."
  }

  assert {
    condition     = aws_instance.this[0].ami == "ami-0123456789abcdef0" && aws_instance.this[0].region == "us-east-1" && data.aws_ami.ubuntu[0].region == "us-east-1"
    error_message = "The instance is launched from that image, in the sensor's own region."
  }

  assert {
    condition     = aws_instance.this[0].associate_public_ip_address == true && aws_instance.this[0].subnet_id == "subnet-0bbbbbbbbbbbbbbbb" && aws_instance.this[0].monitoring == false && aws_instance.this[0].user_data_replace_on_change == true
    error_message = "The instance is in the sensor subnet with a public address."
  }

  assert {
    condition     = aws_instance.this[0].tags == tomap({ Name = "aws-us-east-1-01", deckhead-sensor = "aws-us-east-1-01" }) && aws_security_group.this.tags == aws_instance.this[0].tags
    error_message = "The instance carries the sensor tag the fleet audit looks for."
  }
}

run "an_exact_image_can_be_pinned" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    ami_id = "ami-0fedcba9876543210"
  }

  assert {
    condition     = length(data.aws_ami.ubuntu) == 0 && aws_instance.this[0].ami == "ami-0fedcba9876543210"
    error_message = "With ami_id nothing is looked up."
  }
}

run "an_owner_alias_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    ami_owner = "self"
  }

  expect_failures = [var.ami_owner]
}

run "a_tag_the_audit_reads_cannot_be_overridden" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    extra_tags = { deckhead-sensor = "aws-us-east-1-02" }
  }

  expect_failures = [var.extra_tags]
}

# --- Instance types ---------------------------------------------------------

run "default_type_is_the_smallest_with_enough_memory" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  assert {
    condition     = aws_instance.this[0].instance_type == "t3.small" && output.size_for_new == "t3.small"
    error_message = "Without a type, t3.small (2 GB) is used."
  }

  assert {
    condition     = aws_instance.this[0].credit_specification[0].cpu_credits == "standard"
    error_message = "A burstable instance must not run in unlimited mode, which bills for sustained load."
  }
}

run "a_null_type_means_the_default" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  # What the fleet stack passes for a sensor with no size.
  variables {
    instance_type = null
  }

  assert {
    condition     = aws_instance.this[0].instance_type == "t3.small"
    error_message = "A null type keeps the default."
  }
}

run "an_arm_type_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t4g.small"
  }

  expect_failures = [var.instance_type]
}

run "something_that_is_not_an_instance_type_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "s-1vcpu-2gb"
  }

  expect_failures = [var.instance_type]
}

run "a_type_that_does_not_burst_has_no_credit_setting" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "m7i.large"
  }

  assert {
    condition     = aws_instance.this[0].instance_type == "m7i.large" && length(aws_instance.this[0].credit_specification) == 0
    error_message = "CPU credits only exist on T-family types; EC2 refuses the setting on others."
  }
}

# trn1 starts with a t and is not a T-family type.
run "a_family_that_only_starts_with_t_has_no_credit_setting" {
  command = plan

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "trn1.2xlarge"
  }

  assert {
    condition     = length(aws_instance.this[0].credit_specification) == 0
    error_message = "Only t followed by a digit is a burstable family."
  }
}

# Applied, not planned: the mock provider fills an argument the module leaves
# out with false, so true here can only come from the module asking for it.
run "an_older_type_is_not_asked_for_ebs_optimisation_it_does_not_have" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t2.small"
  }

  assert {
    condition     = aws_instance.this[0].ebs_optimized != true
    error_message = "EC2 refuses to launch a t2 with EbsOptimized set; the module must leave it to EC2."
  }

  assert {
    condition     = aws_instance.this[0].credit_specification[0].cpu_credits == "standard"
    error_message = "t2 is a burstable family and gets the standard credit setting."
  }
}

run "a_reserved_address_sensor_is_not_asked_for_ebs_optimisation_either" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t2.small"
    reserved_ip   = true
  }

  assert {
    condition     = aws_instance.fixed[0].ebs_optimized != true
    error_message = "Both instance resources leave ebs_optimized to EC2."
  }
}

# --- Replacement ------------------------------------------------------------

run "first_build" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t3.medium"
  }

  assert {
    condition     = output.replacement_order == "create_before_destroy" && output.ipv4_address == "192.0.2.13" && output.own_ipv4_address == "192.0.2.13"
    error_message = "An instance is replaced create-first, is reached at its own address and makes its outbound connections from it."
  }

  assert {
    condition     = output.size == "t3.medium" && length(aws_eip.this) == 0 && length(aws_network_interface.fixed) == 0 && length(aws_instance.fixed) == 0
    error_message = "A given type is used verbatim, and without reserved_ip there is no Elastic IP."
  }
}

run "same_token_changes_nothing_and_a_running_sensor_is_not_resized" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t3.large"
  }

  assert {
    condition     = output.resource_id == run.first_build.resource_id
    error_message = "An apply with the same token and user data keeps the instance, also when the type in the configuration has changed."
  }

  assert {
    condition     = output.size == "t3.medium" && output.size_for_new == "t3.large"
    error_message = "The existing instance keeps the type it was created with; a new one would get the new type."
  }
}

run "new_token_replaces_the_instance" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t3.large"
    rebuild_token = "2026-01-12T04:00:00Z"
  }

  assert {
    condition     = output.resource_id != run.first_build.resource_id && output.rebuild_token == "2026-01-12T04:00:00Z"
    error_message = "A new rebuild token replaces the instance."
  }

  assert {
    condition     = output.firewall_id == run.first_build.firewall_id
    error_message = "The security group outlives the instance."
  }

  assert {
    condition     = output.size == "t3.large"
    error_message = "A rebuild is when a new type takes effect."
  }
}

run "new_user_data_replaces_the_instance" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t3.large"
    rebuild_token = "2026-01-12T04:00:00Z"
    user_data     = "#cloud-config\n# changed\n"
  }

  assert {
    condition     = output.resource_id != run.new_token_replaces_the_instance.resource_id
    error_message = "New user data means a new sensor, by this module's own trigger and not only by the provider's rule."
  }
}

run "reserved_address_first_build" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t3.large"
    rebuild_token = "2026-01-12T04:00:00Z"
    user_data     = "#cloud-config\n# changed\n"
    reserved_ip   = true
  }

  assert {
    condition     = output.replacement_order == "destroy_before_create" && length(aws_instance.this) == 0 && length(aws_instance.fixed) == 1
    error_message = "A sensor with an Elastic IP is the other resource, replaced destroy-first."
  }

  assert {
    condition     = output.ipv4_address == "192.0.2.23" && output.own_ipv4_address == "192.0.2.23"
    error_message = "The Elastic IP is the sensor's only public address: attackers reach it and outbound connections come from it."
  }

  assert {
    condition     = aws_eip.this[0].domain == "vpc" && aws_eip.this[0].network_interface == aws_network_interface.fixed[0].id && aws_instance.fixed[0].primary_network_interface[0].network_interface_id == aws_network_interface.fixed[0].id
    error_message = "The address is on an interface of its own, and the instance is launched on that interface."
  }

  assert {
    condition     = aws_network_interface.fixed[0].security_groups == toset([aws_security_group.this.id]) && aws_network_interface.fixed[0].subnet_id == "subnet-0bbbbbbbbbbbbbbbb"
    error_message = "The interface is in the sensor subnet behind the sensor's security group."
  }

  assert {
    condition     = aws_instance.fixed[0].metadata_options[0].http_tokens == "required" && aws_instance.fixed[0].metadata_options[0].http_put_response_hop_limit == 1 && aws_instance.fixed[0].root_block_device[0].encrypted == true
    error_message = "The second instance resource is hardened like the first."
  }
}

run "reserved_address_survives_a_rebuild" {
  command = apply

  module {
    source = "../../modules/sensor-aws"
  }

  variables {
    instance_type = "t3.large"
    rebuild_token = "2026-01-19T04:00:00Z"
    user_data     = "#cloud-config\n# changed\n"
    reserved_ip   = true
  }

  assert {
    condition     = output.resource_id != run.reserved_address_first_build.resource_id
    error_message = "A new rebuild token replaces the instance."
  }

  assert {
    condition     = aws_eip.this[0].id == run.reserved_address_first_build.elastic_ip_id && aws_network_interface.fixed[0].id == run.reserved_address_first_build.network_interface_id && output.ipv4_address == "192.0.2.23"
    error_message = "The Elastic IP and its interface are kept, so the address is the same after the rebuild."
  }
}
