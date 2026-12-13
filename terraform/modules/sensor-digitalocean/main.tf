# One sensor droplet behind its own cloud firewall.
#
# DigitalOcean firewalls have no policy setting: once a firewall applies to a
# droplet, anything not matched by a rule is dropped, in both directions. So
# "default-deny outbound" is expressed by listing only the outbound rules we
# want. The firewall selects the droplet by tag, and the droplet depends on
# the firewall, so the rules are already in place when the droplet first
# boots and during a create-before-destroy rebuild.

locals {
  everyone   = var.ipv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"]
  sensor_tag = "deckhead-sensor-${var.sensor_id}"
  admin_open = length(var.admin_cidrs) > 0

  outbound = concat(
    [
      { protocol = "tcp", port_range = "443", destination_addresses = local.everyone },
      { protocol = "tcp", port_range = "53", destination_addresses = local.everyone },
      { protocol = "udp", port_range = "53", destination_addresses = local.everyone },
      { protocol = "udp", port_range = "123", destination_addresses = local.everyone },
    ],
    var.allow_metadata_egress ? [
      { protocol = "tcp", port_range = "80", destination_addresses = ["169.254.169.254/32"] },
    ] : []
  )
}

resource "digitalocean_tag" "sensor" {
  name = local.sensor_tag
}

resource "digitalocean_firewall" "this" {
  name = "deckhead-${var.sensor_id}"
  tags = [digitalocean_tag.sensor.name]

  dynamic "inbound_rule" {
    for_each = toset([for p in var.honeypot_tcp_ports : tostring(p)])

    content {
      protocol         = "tcp"
      port_range       = inbound_rule.value
      source_addresses = local.everyone
    }
  }

  inbound_rule {
    protocol         = "icmp"
    source_addresses = local.everyone
  }

  dynamic "inbound_rule" {
    for_each = local.admin_open ? [var.admin_ssh_port] : []

    content {
      protocol         = "tcp"
      port_range       = tostring(inbound_rule.value)
      source_addresses = var.admin_cidrs
    }
  }

  dynamic "outbound_rule" {
    for_each = local.outbound

    content {
      protocol              = outbound_rule.value.protocol
      port_range            = outbound_rule.value.port_range
      destination_addresses = outbound_rule.value.destination_addresses
    }
  }

  lifecycle {
    precondition {
      condition     = !contains(var.honeypot_tcp_ports, var.admin_ssh_port)
      error_message = "admin_ssh_port collides with a honeypot port."
    }
  }
}

# Sizes come and go per region as capacity fills ("Size is not available in
# this region"), so a fixed slug that worked yesterday can fail today. When no
# size is given, ask what the region offers now and take the cheapest that fits.
data "digitalocean_sizes" "region" {
  count = var.size == null ? 1 : 0

  filter {
    key    = "regions"
    values = [var.region]
  }

  filter {
    key    = "available"
    values = ["true"]
  }
}

locals {
  # The filters above are repeated here so the choice does not depend on how
  # the provider matches them.
  fitting = var.size != null ? [] : [
    for s in data.digitalocean_sizes.region[0].sizes : s
    if s.available && contains(s.regions, var.region) && s.memory >= var.min_memory_mb && s.price_monthly <= var.max_price_monthly
  ]
  # Cheapest first; the slug breaks ties so the choice is stable.
  ranked    = sort([for s in local.fitting : format("%010.2f|%s", s.price_monthly, s.slug)])
  auto_size = length(local.ranked) > 0 ? split("|", local.ranked[0])[1] : null
  size      = coalesce(var.size, local.auto_size, var.fallback_size)
}

check "size_available" {
  assert {
    condition     = var.size != null || local.auto_size != null
    error_message = "${var.sensor_id}: no droplet size with ${var.min_memory_mb} MB for at most ${var.max_price_monthly} USD a month is available in ${var.region} right now. A running sensor is unaffected; a new one cannot be created until one is, or until size is set."
  }
}

resource "digitalocean_droplet" "this" {
  name      = var.sensor_id
  region    = var.region
  size      = local.size
  image     = var.image
  user_data = var.user_data
  ssh_keys  = var.ssh_key_ids
  ipv6      = var.ipv6
  backups   = false
  # Both DigitalOcean agents are installed by vendor scripts that run before
  # this sensor's own first-boot script and use apt over plain HTTP. Egress on
  # port 80 is closed, so they retry for a long time and hold up the boot.
  # They would also be a provider fingerprint on a host meant to look ordinary.
  monitoring    = false
  droplet_agent = false
  # "deckhead" is created implicitly and shared by every sensor, so it is not a
  # managed tag resource: destroying one sensor must not delete it for the rest.
  tags = concat(["deckhead", digitalocean_tag.sensor.name], var.extra_tags)

  # The firewall must exist before the droplet has an address.
  depends_on = [digitalocean_firewall.this]

  lifecycle {
    create_before_destroy = true
    replace_triggered_by  = [terraform_data.rebuild]
    # The size is chosen when a droplet is created and then left alone. Without
    # this, a size that sells out or a cheaper one appearing would resize every
    # running sensor on the next apply. To resize on purpose, replace the
    # droplet: terraform apply -replace=<address>.
    ignore_changes = [size]
  }
}

# Holds the rebuild token so that a change to it can replace the droplet.
# Always present: replace_triggered_by cannot refer to a resource with no
# instances.
resource "terraform_data" "rebuild" {
  input = var.rebuild_token
}

resource "digitalocean_reserved_ip" "this" {
  count = var.reserved_ip ? 1 : 0

  region = var.region
}

resource "digitalocean_reserved_ip_assignment" "this" {
  count = var.reserved_ip ? 1 : 0

  ip_address = digitalocean_reserved_ip.this[0].ip_address
  droplet_id = digitalocean_droplet.this.id

  lifecycle {
    create_before_destroy = true
  }
}
