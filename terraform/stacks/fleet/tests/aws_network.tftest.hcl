# sensor-aws-network: one VPC per region for the AWS sensors, with a way out
# to the internet and no way to anything else, and a subnet in a zone that
# has the instance types the sensors use.

mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-1c", "us-east-1a", "us-east-1b"]
    }
  }

  # One entry per (type, zone): us-east-1a lacks t3.small, us-east-1c lacks m7i.large.
  mock_data "aws_ec2_instance_type_offerings" {
    defaults = {
      instance_types = ["t3.small", "t3.small", "m7i.large", "m7i.large"]
      locations      = ["us-east-1b", "us-east-1c", "us-east-1a", "us-east-1b"]
    }
  }
}

variables {
  region = "us-east-1"
}

run "a_vpc_of_its_own_with_one_public_subnet" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  assert {
    condition     = aws_vpc.sensors.cidr_block == "10.90.0.0/24" && aws_subnet.public.cidr_block == "10.90.0.0/24" && aws_vpc.sensors.tags.Name == "deckhead-sensors"
    error_message = "The sensors get a VPC of their own, named apart from the mgmt node's."
  }

  assert {
    condition     = aws_subnet.public.map_public_ip_on_launch == false && aws_vpc.sensors.enable_dns_support == true
    error_message = "The subnet hands out no public address by itself, and the VPC resolver is on."
  }

  assert {
    condition     = length(aws_route_table.public.route) == 1 && one(aws_route_table.public.route).cidr_block == "0.0.0.0/0"
    error_message = "The only route out of the subnet is the default route."
  }

  assert {
    condition     = alltrue([for r in aws_route_table.public.route : r.vpc_peering_connection_id == null && r.transit_gateway_id == null && r.nat_gateway_id == null && r.vpc_endpoint_id == null && r.network_interface_id == null])
    error_message = "That route is to the internet gateway: no peering, transit gateway, NAT or endpoint, so no path to the mgmt node's VPC."
  }

  assert {
    condition     = alltrue([for r in [aws_vpc.sensors, aws_subnet.public, aws_internet_gateway.sensors, aws_route_table.public, aws_route_table_association.public] : r.region == "us-east-1"])
    error_message = "Every part is created in the region the module was given."
  }
}

run "no_types_given_means_the_first_zone_by_name" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  assert {
    condition     = aws_subnet.public.availability_zone == "us-east-1a" && length(data.aws_ec2_instance_type_offerings.wanted) == 0
    error_message = "With no instance types there is nothing to ask; the first zone by name is used."
  }
}

run "the_subnet_goes_where_the_instance_type_is_offered" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  variables {
    instance_types = ["t3.small"]
  }

  assert {
    condition     = aws_subnet.public.availability_zone == "us-east-1b"
    error_message = "us-east-1a does not offer t3.small, so the next zone by name that does is used."
  }
}

run "a_zone_must_offer_every_type" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  variables {
    instance_types = ["m7i.large", "t3.small"]
  }

  assert {
    condition     = aws_subnet.public.availability_zone == "us-east-1b"
    error_message = "Only us-east-1b offers both types."
  }
}

run "a_given_zone_is_used_without_asking" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  variables {
    instance_types    = ["t3.small"]
    availability_zone = "us-east-1c"
  }

  assert {
    condition     = aws_subnet.public.availability_zone == "us-east-1c" && length(data.aws_ec2_instance_type_offerings.wanted) == 0
    error_message = "An explicit zone wins."
  }
}

run "a_range_that_docker_uses_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  variables {
    vpc_cidr = "172.17.0.0/24"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_public_range_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  variables {
    vpc_cidr = "203.0.113.0/24"
  }

  expect_failures = [var.vpc_cidr]
}

run "an_availability_zone_is_not_a_region" {
  command = plan

  module {
    source = "../../modules/sensor-aws-network"
  }

  variables {
    region = "us-east-1a"
  }

  expect_failures = [var.region]
}
