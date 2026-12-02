# A VPC of its own: one public subnet, nothing else in it. The node is reached
# only through nginx (80/443) and SSM.
#
# The VPC's default security group is not used by anything here and is left
# as AWS creates it (it only allows traffic between its own members, of which
# there are none). It is not managed because it cannot be tagged at creation,
# and the CI apply role is deliberately unable to touch untagged resources.

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

locals {
  az = coalesce(var.availability_zone, data.aws_availability_zones.available.names[0])
  # The Amazon DNS resolver sits at the VPC base address plus two.
  vpc_resolver_cidr = "${cidrhost(var.vpc_cidr, 2)}/32"
}

resource "aws_vpc" "mgmt" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.name }
}

resource "aws_internet_gateway" "mgmt" {
  vpc_id = aws_vpc.mgmt.id

  tags = { Name = var.name }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.mgmt.id
  cidr_block              = var.vpc_cidr
  availability_zone       = local.az
  map_public_ip_on_launch = false

  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.mgmt.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.mgmt.id
  }

  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# ------------------------------------------------------------- security group
locals {
  ingress_rules = {
    for pair in setproduct([80, 443], var.web_ingress_cidrs) :
    "${pair[0]}-${pair[1]}" => { port = pair[0], cidr = pair[1] }
  }

  # Everything the node needs to reach: AWS APIs, package mirrors, container
  # registries, Let's Encrypt and the OIDC issuer (443); Ubuntu mirrors (80);
  # the VPC resolver (53); time (123). Nothing else leaves, in particular no
  # SSH and no SMTP.
  egress_rules = {
    https   = { protocol = "tcp", port = 443, cidr = "0.0.0.0/0", description = "HTTPS" }
    http    = { protocol = "tcp", port = 80, cidr = "0.0.0.0/0", description = "HTTP (package mirrors)" }
    dns-udp = { protocol = "udp", port = 53, cidr = local.vpc_resolver_cidr, description = "DNS to the VPC resolver" }
    dns-tcp = { protocol = "tcp", port = 53, cidr = local.vpc_resolver_cidr, description = "DNS to the VPC resolver" }
    ntp     = { protocol = "udp", port = 123, cidr = "0.0.0.0/0", description = "NTP" }
  }
}

resource "aws_security_group" "mgmt" {
  name        = var.name
  description = "Deckhead mgmt node: web in, restricted egress"
  vpc_id      = aws_vpc.mgmt.id

  # No inline rules: they are managed as separate resources below, and with
  # none declared here the provider removes the allow-all egress rule AWS
  # adds to every new group.
  tags = { Name = var.name }
}

resource "aws_vpc_security_group_ingress_rule" "web" {
  for_each = local.ingress_rules

  security_group_id = aws_security_group.mgmt.id
  description       = "nginx ${each.value.port}"
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = each.value.cidr
}

resource "aws_vpc_security_group_egress_rule" "mgmt" {
  for_each = local.egress_rules

  security_group_id = aws_security_group.mgmt.id
  description       = each.value.description
  ip_protocol       = each.value.protocol
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = each.value.cidr
}

# ------------------------------------------------------------------ flow logs
resource "aws_cloudwatch_log_group" "flow" {
  count = var.enable_flow_logs ? 1 : 0

  name              = "/deckhead/mgmt/vpc-flow"
  retention_in_days = var.flow_log_retention_days
}

resource "aws_iam_role" "flow" {
  count = var.enable_flow_logs ? 1 : 0

  name = "${var.name}-flow-logs"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "flow" {
  count = var.enable_flow_logs ? 1 : 0

  name = "write-flow-logs"
  role = aws_iam_role.flow[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = "${aws_cloudwatch_log_group.flow[0].arn}:*"
    }]
  })
}

resource "aws_flow_log" "mgmt" {
  count = var.enable_flow_logs ? 1 : 0

  vpc_id               = aws_vpc.mgmt.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow[0].arn
  iam_role_arn         = aws_iam_role.flow[0].arn

  tags = { Name = var.name }

  depends_on = [aws_iam_role_policy.flow]
}
