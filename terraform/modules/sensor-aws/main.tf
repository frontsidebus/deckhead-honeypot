# One sensor EC2 instance behind its own security group.
#
# The security group exists before the instance and is given at launch, so
# the instance never has an address without rules, also during a rebuild: the
# group is kept and only the instance is replaced. A security group denies
# what no rule allows, in both directions, so "default-deny outbound" is
# expressed by listing only the outbound rules we want (the group is created
# with no inline rules, which removes the allow-all egress rule AWS adds).
#
# IDENTITY. The instance gets no instance profile and no IAM role, although
# it runs in the same account as the buckets it writes to. It signs in the
# way every other sensor does: an X.509 certificate through IAM Roles
# Anywhere (modules/sensor-identity). The credential tripwires and the threat
# model depend on a sensor having no cloud identity of its own that an
# intruder could pick up from the metadata service. What is left there is
# what AWS gives every instance whether it is wanted or not: the signed
# identity document and the instance-identity credentials, to which nothing
# in this repo grants any permission. The fleet stack's tests/aws.tftest.hcl
# asserts that no profile and no key pair is configured.
#
# How a sensor is replaced depends on reserved_ip, as in modules/sensor-linode:
#
#   reserved_ip = false  aws_instance.this, with an address EC2 assigns at
#                        launch. The new instance is created before the old
#                        one is destroyed, so the sensor id is never dark.
#   reserved_ip = true   aws_instance.fixed, on a network interface that is
#                        kept and holds the Elastic IP. The interface can
#                        only be attached to one instance, so the old one is
#                        destroyed first and the sensor is dark for the few
#                        minutes the new one takes to boot.
#
# Moving an Elastic IP to an already-running new instance (which would keep
# create-before-destroy) was rejected: associating it takes away the address
# the instance booted with and breaks every connection it has open, in the
# middle of its first-boot downloads. With the interface, a sensor has one
# public address from its first packet to its last, so its outbound
# connections also come from the reserved address and the tripwire can know
# it before the instance exists.
#
# Terraform's lifecycle settings cannot depend on a variable, which is why
# these are two resources with the same arguments.

locals {
  everyone_v4 = "0.0.0.0/0"

  # scripts/fleet-audit.sh finds every instance of this sensor by the
  # deckhead-sensor tag, the counterpart of the deckhead-sensor-<id> tag on
  # the other providers. The provider's default tags add Project, ManagedBy
  # and Stack, which the CI role's permissions are scoped by.
  sensor_tags = { Name = var.sensor_id, deckhead-sensor = var.sensor_id }
  tags        = merge(var.extra_tags, local.sensor_tags)

  # The same four as on the other providers. There is no rule for the
  # metadata address: security groups do not apply to it, nor to the VPC's
  # resolver and time service.
  outbound = {
    https   = { protocol = "tcp", port = 443, description = "HTTPS" }
    dns-tcp = { protocol = "tcp", port = 53, description = "DNS" }
    dns-udp = { protocol = "udp", port = 53, description = "DNS" }
    ntp     = { protocol = "udp", port = 123, description = "NTP" }
  }

  # T-family instances default to "unlimited" CPU credits, which bills for
  # sustained load beyond the baseline. A sensor that is being hammered
  # should slow down, not cost more. T followed by a digit, because EC2
  # refuses a credit setting on any other family and some of those also
  # start with a t (trn1).
  burstable = can(regex("^t[0-9]", var.instance_type))
}

resource "aws_security_group" "this" {
  region = var.region

  name        = "deckhead-${var.sensor_id}"
  description = "Deckhead sensor ${var.sensor_id}: honeypot ports in, restricted egress"
  vpc_id      = var.vpc_id

  # No inline rules: they are separate resources below.
  tags = local.sensor_tags

  lifecycle {
    precondition {
      condition     = !contains(var.honeypot_tcp_ports, var.admin_ssh_port)
      error_message = "admin_ssh_port collides with a honeypot port."
    }
  }
}

resource "aws_vpc_security_group_ingress_rule" "honeypot" {
  for_each = toset([for p in var.honeypot_tcp_ports : tostring(p)])

  region            = var.region
  security_group_id = aws_security_group.this.id
  description       = "honeypot tcp ${each.value}"
  ip_protocol       = "tcp"
  from_port         = tonumber(each.value)
  to_port           = tonumber(each.value)
  cidr_ipv4         = local.everyone_v4
}

resource "aws_vpc_security_group_ingress_rule" "icmp" {
  region            = var.region
  security_group_id = aws_security_group.this.id
  description       = "icmp"
  ip_protocol       = "icmp"
  # -1 is every ICMP type and code.
  from_port = -1
  to_port   = -1
  cidr_ipv4 = local.everyone_v4
}

resource "aws_vpc_security_group_ingress_rule" "admin" {
  for_each = toset(var.admin_cidrs)

  region            = var.region
  security_group_id = aws_security_group.this.id
  description       = "admin ssh"
  ip_protocol       = "tcp"
  from_port         = var.admin_ssh_port
  to_port           = var.admin_ssh_port
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "this" {
  for_each = local.outbound

  region            = var.region
  security_group_id = aws_security_group.this.id
  description       = each.value.description
  ip_protocol       = each.value.protocol
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = local.everyone_v4
}

# The image is looked up by name and by owner. The owner is what makes it
# safe: anyone can publish an image under any name, and without the owner
# filter the newest match could be somebody else's.
data "aws_ami" "ubuntu" {
  count = var.ami_id == null ? 1 : 0

  region      = var.region
  most_recent = true
  owners      = [var.ami_owner]

  filter {
    name   = "name"
    values = [var.ami_name_pattern]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  filter {
    name   = "root-device-type"
    values = ["ebs"]
  }

  filter {
    name   = "state"
    values = ["available"]
  }
}

locals {
  ami = var.ami_id != null ? var.ami_id : data.aws_ami.ubuntu[0].id
}

resource "aws_instance" "this" {
  count = var.reserved_ip ? 0 : 1

  region        = var.region
  ami           = local.ami
  instance_type = var.instance_type

  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [aws_security_group.this.id]
  associate_public_ip_address = true

  # No iam_instance_profile and no key_name, on purpose. See IDENTITY at the
  # top of this file. Admin SSH, when it is configured, is a cloud-init user
  # with its own keys (modules/sensor-cloudinit), as on the other providers.

  user_data                   = var.user_data
  user_data_replace_on_change = true

  # ebs_optimized is left to EC2. Every current type is EBS-optimised whether
  # asked or not, and asking for it on a type that is not (t2) fails the
  # launch.
  monitoring = false

  # The metadata service stays on, because it is where cloud-init reads the
  # user data from: an instance launched with it disabled never runs its
  # first-boot script. It is limited instead. Version 2 only (a session token
  # from a PUT, which a forwarded or server-side-forged request cannot make),
  # and a hop limit of 1 so that the answer cannot leave the host: a
  # container is one hop further away. The host firewall allows the address
  # to root alone. With no role attached it serves no usable credentials.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_protocol_ipv6          = "disabled"
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  dynamic "credit_specification" {
    for_each = local.burstable ? ["standard"] : []

    content {
      cpu_credits = credit_specification.value
    }
  }

  tags = local.tags

  lifecycle {
    create_before_destroy = true
    # New user data must mean a new sensor, whatever the provider would do
    # with the change.
    replace_triggered_by = [terraform_data.user_data_hash, terraform_data.rebuild]
    # ami: a new image from Canonical must not replace a running sensor; the
    #   next scheduled rebuild picks it up.
    # instance_type: chosen when an instance is created and then left alone,
    #   as a droplet's size is. An in-place change stops the sensor.
    # associate_public_ip_address: reads back false while an instance is
    #   stopped, which would otherwise force a replacement.
    ignore_changes = [ami, instance_type, associate_public_ip_address]

    precondition {
      condition     = length(var.user_data) <= 16384
      error_message = "Rendered user_data exceeds the 16 KiB EC2 limit."
    }
  }
}

# Kept across rebuilds: it is what holds the reserved address.
resource "aws_network_interface" "fixed" {
  count = var.reserved_ip ? 1 : 0

  region          = var.region
  subnet_id       = var.subnet_id
  security_groups = [aws_security_group.this.id]
  description     = "Deckhead sensor ${var.sensor_id}"

  tags = local.sensor_tags
}

resource "aws_eip" "this" {
  count = var.reserved_ip ? 1 : 0

  region            = var.region
  domain            = "vpc"
  network_interface = aws_network_interface.fixed[0].id

  tags = local.sensor_tags
}

resource "aws_instance" "fixed" {
  count = var.reserved_ip ? 1 : 0

  region        = var.region
  ami           = local.ami
  instance_type = var.instance_type

  # Subnet, security group and public address all come with the interface.
  primary_network_interface {
    network_interface_id = aws_network_interface.fixed[0].id
  }

  user_data                   = var.user_data
  user_data_replace_on_change = true

  monitoring = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_protocol_ipv6          = "disabled"
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  dynamic "credit_specification" {
    for_each = local.burstable ? ["standard"] : []

    content {
      cpu_credits = credit_specification.value
    }
  }

  tags = local.tags

  # The address has to be on the interface before the instance boots: the
  # first thing a sensor does is download its bundle.
  depends_on = [aws_eip.this]

  lifecycle {
    # No create_before_destroy: see the top of this file.
    replace_triggered_by = [terraform_data.user_data_hash, terraform_data.rebuild]
    ignore_changes       = [ami, instance_type]

    precondition {
      condition     = length(var.user_data) <= 16384
      error_message = "Rendered user_data exceeds the 16 KiB EC2 limit."
    }
  }
}

# Whichever of the two exists. Attribute by attribute: a reference to the
# whole object would carry the sensitivity of user_data into every output.
locals {
  instance = {
    id        = one(concat(aws_instance.this[*].id, aws_instance.fixed[*].id))
    type      = one(concat(aws_instance.this[*].instance_type, aws_instance.fixed[*].instance_type))
    ami       = one(concat(aws_instance.this[*].ami, aws_instance.fixed[*].ami))
    public_ip = var.reserved_ip ? aws_eip.this[0].public_ip : aws_instance.this[0].public_ip
  }
}

# Holds the rebuild token so that a change to it can replace the instance.
# Always present: replace_triggered_by cannot refer to a resource with no
# instances.
resource "terraform_data" "rebuild" {
  input = var.rebuild_token
}

resource "terraform_data" "user_data_hash" {
  input = sha256(var.user_data)
}
