# Cloud firewalls of both providers: honeypot ports in, nothing else; no
# admin ingress unless admin_cidrs is set; outbound limited to 443/53/123.

mock_provider "digitalocean" {
  mock_data "digitalocean_sizes" {
    defaults = {
      sizes = [
        { slug = "s-1vcpu-2gb-amd", memory = 2048, vcpus = 1, disk = 50, transfer = 2, price_monthly = 14, price_hourly = 0.021, available = true, regions = ["nyc3"], gpu_info = [] },
      ]
    }
  }
}
mock_provider "linode" {}
mock_provider "random" {}

variables {
  sensor_id = "do-nyc3-01"
  region    = "nyc3"
  user_data = "#cloud-config\n"
}

run "digitalocean_default_has_no_admin_ingress" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  assert {
    condition = toset([for r in digitalocean_firewall.this.inbound_rule : r.port_range if r.protocol == "tcp"]) == toset([
      "22", "23", "80", "443", "2375", "3000", "8000", "8080", "8787", "8888", "11434",
    ])
    error_message = "Inbound TCP must be exactly the honeypot ports."
  }

  assert {
    condition     = toset([for r in digitalocean_firewall.this.inbound_rule : r.protocol]) == toset(["tcp", "icmp"])
    error_message = "Inbound is TCP honeypot ports and ICMP only."
  }

  assert {
    condition     = !contains([for r in digitalocean_firewall.this.inbound_rule : r.port_range], "22222")
    error_message = "The admin SSH port must be closed when admin_cidrs is empty."
  }

  assert {
    condition = toset([for r in digitalocean_firewall.this.outbound_rule : "${r.protocol}/${r.port_range}/${join(",", sort(tolist(r.destination_addresses)))}"]) == toset([
      "tcp/443/0.0.0.0/0", "tcp/53/0.0.0.0/0", "udp/53/0.0.0.0/0", "udp/123/0.0.0.0/0", "tcp/80/169.254.169.254/32",
    ])
    error_message = "Outbound must be 443, DNS, NTP and the metadata address only."
  }

  assert {
    condition     = digitalocean_firewall.this.tags == toset(["deckhead-sensor-do-nyc3-01"]) && digitalocean_firewall.this.droplet_ids == null
    error_message = "The firewall selects the droplet by its own tag, so it applies from first boot."
  }

  assert {
    condition     = contains(digitalocean_droplet.this.tags, "deckhead-sensor-do-nyc3-01") && digitalocean_droplet.this.monitoring == false && digitalocean_droplet.this.droplet_agent == false && digitalocean_droplet.this.ipv6 == false
    error_message = "The droplet carries the firewall tag, has both DigitalOcean agents and IPv6 off."
  }

  assert {
    condition     = length(digitalocean_reserved_ip.this) == 0
    error_message = "No reserved IP unless asked for."
  }
}

run "digitalocean_admin_only_from_admin_cidrs" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    admin_cidrs = ["192.0.2.10/32", "198.51.100.0/24"]
  }

  assert {
    condition     = one([for r in digitalocean_firewall.this.inbound_rule : r.source_addresses if r.port_range == "22222"]) == toset(["192.0.2.10/32", "198.51.100.0/24"])
    error_message = "The admin SSH port is reachable from admin_cidrs only."
  }

  assert {
    condition     = length([for r in digitalocean_firewall.this.inbound_rule : r if r.port_range == "22222"]) == 1
    error_message = "One admin rule."
  }
}

run "digitalocean_without_metadata_egress" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    allow_metadata_egress = false
  }

  assert {
    condition     = toset([for r in digitalocean_firewall.this.outbound_rule : "${r.protocol}/${r.port_range}"]) == toset(["tcp/443", "tcp/53", "udp/53", "udp/123"])
    error_message = "Outbound must be 443, DNS and NTP only."
  }
}

run "digitalocean_refuses_open_admin" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    admin_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.admin_cidrs]
}

run "linode_default_has_no_admin_ingress" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id = "li-us-east-01"
    region    = "us-east"
  }

  assert {
    condition     = linode_firewall.this.inbound_policy == "DROP" && linode_firewall.this.outbound_policy == "DROP"
    error_message = "Both firewall policies must be DROP."
  }

  assert {
    condition     = [for r in linode_firewall.this.inbound : r.label] == ["honeypot-tcp", "icmp"]
    error_message = "Inbound is the honeypot ports and ICMP; no admin rule when admin_cidrs is empty."
  }

  assert {
    condition     = linode_firewall.this.inbound[0].ports == "22,23,80,443,2375,3000,8000,8080,8787,8888,11434" && linode_firewall.this.inbound[0].protocol == "TCP"
    error_message = "Inbound TCP must be exactly the honeypot ports."
  }

  assert {
    condition     = alltrue([for r in linode_firewall.this.inbound : r.action == "ACCEPT"]) && alltrue([for r in linode_firewall.this.outbound : r.action == "ACCEPT"])
    error_message = "Rules are allow rules on top of DROP policies."
  }

  assert {
    condition = [for r in linode_firewall.this.outbound : "${r.protocol}/${r.ports}/${join(",", r.ipv4)}"] == [
      "TCP/443/0.0.0.0/0", "TCP/53/0.0.0.0/0", "UDP/53/0.0.0.0/0", "UDP/123/0.0.0.0/0", "TCP/80/169.254.169.254/32",
    ]
    error_message = "Outbound must be 443, DNS, NTP and the metadata address only."
  }

  assert {
    condition     = alltrue([for r in concat(linode_firewall.this.inbound, linode_firewall.this.outbound) : r.ipv6 == null])
    error_message = "No IPv6 rules: with DROP policies that means no IPv6 traffic."
  }

  assert {
    condition     = linode_instance.this[0].metadata[0].user_data == base64encode("#cloud-config\n") && linode_instance.this[0].disk_encryption == "enabled" && linode_instance.this[0].private_ip == false
    error_message = "User data goes through the Metadata service, base64-encoded; disk encryption on; no private IP."
  }

  assert {
    condition     = linode_instance.this[0].authorized_keys == null && linode_instance.this[0].authorized_users == null && length(linode_reserved_ip.this) == 0 && length(linode_instance.fixed) == 0
    error_message = "No SSH keys are installed for root and no reserved IP by default."
  }

  assert {
    condition     = linode_instance.this[0].tags == toset(["deckhead", "deckhead-sensor-li-us-east-01"]) && linode_instance.this[0].backups_enabled == false
    error_message = "The instance carries the fleet tag and its own sensor tag, which the fleet audit groups by, and has backups off."
  }
}

run "linode_without_metadata_egress" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id             = "li-us-east-01"
    region                = "us-east"
    allow_metadata_egress = false
  }

  assert {
    condition     = [for r in linode_firewall.this.outbound : "${r.protocol}/${r.ports}"] == ["TCP/443", "TCP/53", "UDP/53", "UDP/123"]
    error_message = "Outbound must be 443, DNS and NTP only."
  }
}

run "linode_refuses_open_admin" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id   = "li-us-east-01"
    region      = "us-east"
    admin_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.admin_cidrs]
}

run "linode_admin_only_from_admin_cidrs" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id      = "li-us-east-01"
    region         = "us-east"
    admin_cidrs    = ["192.0.2.10/32"]
    admin_ssh_port = 22022
  }

  assert {
    condition     = length([for r in linode_firewall.this.inbound : r if r.label == "admin-ssh"]) == 1
    error_message = "One admin rule."
  }

  assert {
    condition     = one([for r in linode_firewall.this.inbound : r if r.label == "admin-ssh"]).ipv4 == tolist(["192.0.2.10/32"]) && one([for r in linode_firewall.this.inbound : r if r.label == "admin-ssh"]).ports == "22022"
    error_message = "The admin SSH port is reachable from admin_cidrs only."
  }
}

run "linode_admin_port_collision_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id      = "li-us-east-01"
    region         = "us-east"
    admin_cidrs    = ["192.0.2.10/32"]
    admin_ssh_port = 8080
  }

  expect_failures = [linode_firewall.this]
}

run "digitalocean_admin_port_collision_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    admin_cidrs    = ["192.0.2.10/32"]
    admin_ssh_port = 8080
  }

  expect_failures = [digitalocean_firewall.this]
}
