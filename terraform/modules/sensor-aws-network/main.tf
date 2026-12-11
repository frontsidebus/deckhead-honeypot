# The network the AWS sensors of one region live in: a VPC with one public
# subnet and nothing else.
#
# It is not the mgmt node's VPC and has no route to it: no peering, no transit
# gateway, no VPC endpoint. A sensor reaches the internet through the internet
# gateway and nothing more, the same position a DigitalOcean droplet or a
# Linode is in. ARCHITECTURE.md section 1 ("no network path to the mgmt node")
# depends on that, also when both are in one account and one region.
#
# All AWS sensors of a region share it, because an account gets five VPCs per
# region by default. Sharing a subnet gives one sensor nothing it does not
# have anyway: each has its own security group, and those only open the
# honeypot ports that the whole internet can reach.
#
# Not here, on purpose:
#   - The default security group is left as AWS creates it (it only allows
#     traffic between its own members, of which there are none). It cannot be
#     tagged at creation, and the CI apply role cannot touch untagged
#     resources. modules/mgmt does the same.
#   - VPC flow logs. Suricata on every sensor already records each flow, with
#     payload-level detail, and ships it to S3.
#   - IPv6. The security groups only describe IPv4 intent.

data "aws_availability_zones" "available" {
  region = var.region
  state  = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

# Which zones offer which of the wanted instance types. Older zones lack the
# newer families, and which zone that is differs per account.
data "aws_ec2_instance_type_offerings" "wanted" {
  count = var.availability_zone == null && length(var.instance_types) > 0 ? 1 : 0

  region        = var.region
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = distinct(var.instance_types)
  }
}

locals {
  zones = sort(data.aws_availability_zones.available.names)

  # The data source returns two parallel lists: one entry per (type, zone).
  offered = length(data.aws_ec2_instance_type_offerings.wanted) == 0 ? {} : {
    for zone in local.zones : zone => toset([
      for i, t in data.aws_ec2_instance_type_offerings.wanted[0].instance_types : t
      if data.aws_ec2_instance_type_offerings.wanted[0].locations[i] == zone
    ])
  }
  fitting = [
    for zone in local.zones : zone
    if length(setsubtract(toset(var.instance_types), lookup(local.offered, zone, toset([])))) == 0
  ]

  # First fitting zone by name, so the choice is stable. With nothing to go
  # on (no types given, or no zone has them all) it is the first zone, and
  # EC2 says what is missing when an instance is launched.
  availability_zone = coalesce(var.availability_zone, try(local.fitting[0], null), local.zones[0])
}

resource "aws_vpc" "sensors" {
  region = var.region

  cidr_block         = var.vpc_cidr
  enable_dns_support = true
  # No public DNS names for the instances: nothing uses them.
  enable_dns_hostnames = false

  tags = { Name = var.name }
}

resource "aws_internet_gateway" "sensors" {
  region = var.region
  vpc_id = aws_vpc.sensors.id

  tags = { Name = var.name }
}

resource "aws_subnet" "public" {
  region = var.region
  vpc_id = aws_vpc.sensors.id

  cidr_block        = var.vpc_cidr
  availability_zone = local.availability_zone
  # A sensor asks for its public address itself, or brings an Elastic IP.
  map_public_ip_on_launch = false

  tags = { Name = "${var.name}-public" }

  lifecycle {
    # Chosen once. A later sensor with another instance type must not move
    # the subnet, which would replace every sensor in it.
    ignore_changes = [availability_zone]
  }
}

resource "aws_route_table" "public" {
  region = var.region
  vpc_id = aws_vpc.sensors.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.sensors.id
  }

  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table_association" "public" {
  region         = var.region
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}
