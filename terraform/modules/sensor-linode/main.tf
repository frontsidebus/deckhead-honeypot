# One sensor Linode behind its own Cloud Firewall.
#
# The firewall is attached through firewall_id at creation, so the instance
# never has an address without rules. Both policies are DROP.
#
# No create_before_destroy here: labels are unique per account and a reserved
# IP can only be handed over once the old instance has released it, so a
# rebuild destroys first. Nothing on a sensor is worth keeping.

locals {
  everyone_v4 = ["0.0.0.0/0"]
  admin_open  = length(var.admin_cidrs) > 0
  tcp_ports   = join(",", [for p in sort(formatlist("%05d", var.honeypot_tcp_ports)) : tostring(tonumber(p))])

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

resource "linode_instance" "this" {
  label  = var.sensor_id
  region = var.region
  type   = var.type
  image  = var.image
  tags   = concat(["deckhead"], var.extra_tags)

  root_pass        = random_password.root.result
  firewall_id      = linode_firewall.this.id
  disk_encryption  = var.disk_encryption ? "enabled" : "disabled"
  backups_enabled  = false
  private_ip       = false
  watchdog_enabled = true
  ipv4             = var.reserved_ip ? [linode_reserved_ip.this[0].address] : null

  metadata {
    user_data = base64encode(var.user_data)
  }

  lifecycle {
    # New user data must mean a new sensor, whatever the provider would do
    # with an in-place change.
    replace_triggered_by = [terraform_data.user_data_hash]
  }
}

resource "terraform_data" "user_data_hash" {
  input = sha256(var.user_data)
}
