# One sensor Linode behind its own Cloud Firewall.
#
# The firewall is attached through firewall_id at creation, so the instance
# never has an address without rules, also during a rebuild: the firewall is
# kept and only the instance is replaced. Both policies are DROP.
#
# How a sensor is replaced depends on reserved_ip, and that is the one place
# where Linode cannot do what DigitalOcean does:
#
#   reserved_ip = false  linode_instance.this. The new instance is created
#                        before the old one is destroyed, as on DigitalOcean,
#                        so the sensor id is never dark. Labels are unique per
#                        account, so each instance carries a short generation
#                        suffix (li-us-east-01-3fa9c1).
#   reserved_ip = true   linode_instance.fixed. On Linode a reserved address
#                        is the instance's primary address and is given at
#                        creation; a new instance cannot have it until the old
#                        one has let go. So the old instance is destroyed
#                        first and the sensor is dark for the few minutes the
#                        new one takes to boot. (A DigitalOcean reserved IP is
#                        a separate object that is pointed at the new droplet.)
#
# Terraform's lifecycle settings cannot depend on a variable, which is why
# these are two resources with the same arguments.

locals {
  everyone_v4 = ["0.0.0.0/0"]
  # Every instance of this sensor carries this tag whatever its label is, the
  # same name DigitalOcean droplets carry. scripts/fleet-audit.sh groups by it.
  sensor_tag = "deckhead-sensor-${var.sensor_id}"
  tags       = concat(["deckhead", local.sensor_tag], var.extra_tags)
  admin_open = length(var.admin_cidrs) > 0
  tcp_ports  = join(",", [for p in sort(formatlist("%05d", var.honeypot_tcp_ports)) : tostring(tonumber(p))])

  outbound = concat(
    [
      { label = "https", protocol = "TCP", ports = "443", ipv4 = local.everyone_v4 },
      { label = "dns-tcp", protocol = "TCP", ports = "53", ipv4 = local.everyone_v4 },
      { label = "dns-udp", protocol = "UDP", ports = "53", ipv4 = local.everyone_v4 },
      { label = "ntp", protocol = "UDP", ports = "123", ipv4 = local.everyone_v4 },
    ],
    var.allow_metadata_egress ? [
      { label = "metadata", protocol = "TCP", ports = "80", ipv4 = ["169.254.169.254/32"] },
    ] : []
  )
}

resource "linode_firewall" "this" {
  label = "deckhead-${var.sensor_id}"
  tags  = ["deckhead"]

  inbound_policy  = "DROP"
  outbound_policy = "DROP"

  inbound {
    label    = "honeypot-tcp"
    action   = "ACCEPT"
    protocol = "TCP"
    ports    = local.tcp_ports
    ipv4     = local.everyone_v4
  }

  inbound {
    label    = "icmp"
    action   = "ACCEPT"
    protocol = "ICMP"
    ipv4     = local.everyone_v4
  }

  dynamic "inbound" {
    for_each = local.admin_open ? [var.admin_ssh_port] : []

    content {
      label    = "admin-ssh"
      action   = "ACCEPT"
      protocol = "TCP"
      ports    = tostring(inbound.value)
      ipv4     = var.admin_cidrs
    }
  }

  dynamic "outbound" {
    for_each = local.outbound

    content {
      label    = outbound.value.label
      action   = "ACCEPT"
      protocol = outbound.value.protocol
      ports    = outbound.value.ports
      ipv4     = outbound.value.ipv4
    }
  }

  lifecycle {
    precondition {
      condition     = !contains(var.honeypot_tcp_ports, var.admin_ssh_port)
      error_message = "admin_ssh_port collides with a honeypot port."
    }
  }
}

# The API wants a root password, an SSH key or a user when deploying an
# image. Nobody needs this one: it is never output, bootstrap.sh locks the
# root account, and password logins are off. It does sit in state.
resource "random_password" "root" {
  length  = 48
  special = false
}

resource "linode_reserved_ip" "this" {
  count = var.reserved_ip ? 1 : 0

  region = var.region
  tags   = ["deckhead"]
}

# One value per instance generation. It changes with everything that replaces
# the instance, so the replacement never asks for a label the old instance
# still holds. To replace a sensor by hand, replace this (the instance
# follows); replacing the instance alone would ask for the label in use:
#   terraform apply -replace='module.sensor_linode["<id>"].random_id.generation'
resource "random_id" "generation" {
  byte_length = 3

  keepers = {
    rebuild_token = var.rebuild_token
    user_data     = sha256(var.user_data)
    region        = var.region
    image         = var.image
  }
}

resource "linode_instance" "this" {
  count = var.reserved_ip ? 0 : 1

  label  = "${var.sensor_id}-${random_id.generation.hex}"
  region = var.region
  type   = var.type
  image  = var.image
  tags   = local.tags

  root_pass        = random_password.root.result
  firewall_id      = linode_firewall.this.id
  disk_encryption  = var.disk_encryption ? "enabled" : "disabled"
  backups_enabled  = false
  private_ip       = false
  watchdog_enabled = true

  metadata {
    user_data = base64encode(var.user_data)
  }

  lifecycle {
    create_before_destroy = true
    # New user data must mean a new sensor, whatever the provider would do
    # with an in-place change. The generation changes with both of the others
    # and is listed so that replacing it by hand replaces the instance.
    replace_triggered_by = [terraform_data.user_data_hash, terraform_data.rebuild, random_id.generation]
    # The plan is chosen when an instance is created and then left alone, as
    # a droplet's size is: an in-place resize shuts the sensor down. To resize
    # on purpose, replace the sensor.
    ignore_changes = [type]
  }
}

# Before there were two, the instance had no count. Terraform would work
# this move out for itself; it is written down so that the plan says so.
moved {
  from = linode_instance.this
  to   = linode_instance.this[0]
}

resource "linode_instance" "fixed" {
  count = var.reserved_ip ? 1 : 0

  label  = var.sensor_id
  region = var.region
  type   = var.type
  image  = var.image
  tags   = local.tags

  root_pass        = random_password.root.result
  firewall_id      = linode_firewall.this.id
  disk_encryption  = var.disk_encryption ? "enabled" : "disabled"
  backups_enabled  = false
  private_ip       = false
  watchdog_enabled = true
  ipv4             = [linode_reserved_ip.this[0].address]

  metadata {
    user_data = base64encode(var.user_data)
  }

  lifecycle {
    # No create_before_destroy: see the top of this file.
    replace_triggered_by = [terraform_data.user_data_hash, terraform_data.rebuild]
    ignore_changes       = [type]
  }
}

# Whichever of the two exists. Attribute by attribute: a reference to the
# whole object would carry the sensitivity of user_data and root_pass into
# every output.
locals {
  instance = {
    id    = one(concat(linode_instance.this[*].id, linode_instance.fixed[*].id))
    label = one(concat(linode_instance.this[*].label, linode_instance.fixed[*].label))
    type  = one(concat(linode_instance.this[*].type, linode_instance.fixed[*].type))
    ipv4  = one(concat(linode_instance.this[*].ipv4, linode_instance.fixed[*].ipv4))
  }
}

# Holds the rebuild token so that a change to it can replace the instance.
resource "terraform_data" "rebuild" {
  input = var.rebuild_token
}

resource "terraform_data" "user_data_hash" {
  input = sha256(var.user_data)
}
