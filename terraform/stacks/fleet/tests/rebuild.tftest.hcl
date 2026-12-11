# Replacing a sensor, on both providers: the rebuild token and new user data
# replace the instance, the new one exists before the old one goes, and a
# reserved address survives. The mock providers give every created instance a
# new random id, so a changed resource_id means the instance was replaced.
# The random provider is the real one: it makes no API call.

mock_provider "digitalocean" {
  mock_resource "digitalocean_droplet" {
    defaults = {
      ipv4_address = "192.0.2.11"
    }
  }

  mock_resource "digitalocean_reserved_ip" {
    defaults = {
      ip_address = "192.0.2.21"
    }
  }
}

mock_provider "linode" {
  mock_resource "linode_firewall" {
    defaults = {
      id = "424242"
    }
  }

  mock_resource "linode_reserved_ip" {
    defaults = {
      address = "192.0.2.22"
    }
  }
}

variables {
  user_data     = "#cloud-config\n"
  rebuild_token = "2026-01-05T04:00:00Z"
}

# --- DigitalOcean -----------------------------------------------------------

run "digitalocean_first_build" {
  command = apply

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    sensor_id = "do-nyc3-01"
    region    = "nyc3"
    size      = "s-1vcpu-2gb"
  }

  assert {
    condition     = output.replacement_order == "create_before_destroy" && output.ipv4_address == "192.0.2.11"
    error_message = "A droplet is replaced create-first and is reached at its own address."
  }
}

run "digitalocean_same_token_changes_nothing" {
  command = apply

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    sensor_id = "do-nyc3-01"
    region    = "nyc3"
    size      = "s-1vcpu-2gb"
  }

  assert {
    condition     = output.resource_id == run.digitalocean_first_build.resource_id
    error_message = "An apply with the same token and user data keeps the droplet."
  }
}

run "digitalocean_new_token_replaces_the_droplet" {
  command = apply

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    sensor_id     = "do-nyc3-01"
    region        = "nyc3"
    size          = "s-1vcpu-2gb"
    rebuild_token = "2026-01-12T04:00:00Z"
  }

  assert {
    condition     = output.resource_id != run.digitalocean_first_build.resource_id && output.rebuild_token == "2026-01-12T04:00:00Z"
    error_message = "A new rebuild token replaces the droplet."
  }

  assert {
    condition     = output.firewall_id == run.digitalocean_first_build.firewall_id
    error_message = "The firewall outlives the droplet."
  }
}

# New user data replaces a droplet too, but that is the provider's own rule
# for the user_data argument, and a mock provider has no such rules to test.
# The Linode module does not rely on its provider for this (see below).

# The rebuild in this run gives the mocked droplet a numeric id, which the
# assignment of a reserved address needs and a mock does not make up.
run "digitalocean_reserved_address_follows_the_droplet" {
  command = apply

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    sensor_id     = "do-nyc3-01"
    region        = "nyc3"
    size          = "s-1vcpu-2gb"
    reserved_ip   = true
    rebuild_token = "2026-01-19T04:00:00Z"
  }

  override_resource {
    target = digitalocean_droplet.this
    values = {
      id           = "1001"
      ipv4_address = "192.0.2.11"
    }
  }

  assert {
    condition     = output.ipv4_address == "192.0.2.21" && output.own_ipv4_address == "192.0.2.11"
    error_message = "Attackers reach the reserved address; the droplet's outbound connections come from its own, which is what the tripwire expects."
  }

  assert {
    condition     = digitalocean_reserved_ip_assignment.this[0].ip_address == "192.0.2.21" && digitalocean_reserved_ip_assignment.this[0].droplet_id == 1001 && digitalocean_reserved_ip.this[0].region == "nyc3"
    error_message = "The reserved address is in the sensor's region and points at the current droplet."
  }

  assert {
    condition     = output.replacement_order == "create_before_destroy"
    error_message = "A reserved address does not change how a droplet is replaced."
  }
}

# --- Linode, no reserved address --------------------------------------------

run "linode_first_build" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id = "li-us-east-01"
    region    = "us-east"
  }

  assert {
    condition     = output.replacement_order == "create_before_destroy" && length(linode_instance.this) == 1 && length(linode_instance.fixed) == 0
    error_message = "Without a reserved address a Linode sensor is replaced create-first, like a droplet."
  }

  assert {
    condition     = linode_instance.this[0].firewall_id == 424242
    error_message = "The firewall is attached when the instance is created."
  }
}

run "linode_same_token_changes_nothing" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id = "li-us-east-01"
    region    = "us-east"
  }

  assert {
    condition     = output.resource_id == run.linode_first_build.resource_id && output.label == run.linode_first_build.label
    error_message = "An apply with the same token and user data keeps the instance and its label."
  }
}

run "linode_new_token_replaces_the_instance" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id     = "li-us-east-01"
    region        = "us-east"
    rebuild_token = "2026-01-12T04:00:00Z"
  }

  assert {
    condition     = output.resource_id != run.linode_first_build.resource_id && output.rebuild_token == "2026-01-12T04:00:00Z"
    error_message = "A new rebuild token replaces the instance."
  }

  # Labels are unique per account. Old and new exist together for a moment,
  # so the new one must not ask for the label the old one holds.
  assert {
    condition     = output.label != run.linode_first_build.label && startswith(output.label, "li-us-east-01-")
    error_message = "The replacement has a label of its own."
  }

  assert {
    condition     = output.firewall_id == run.linode_first_build.firewall_id
    error_message = "The firewall outlives the instance."
  }
}

run "linode_new_user_data_replaces_the_instance" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id     = "li-us-east-01"
    region        = "us-east"
    rebuild_token = "2026-01-12T04:00:00Z"
    user_data     = "#cloud-config\n# a new bundle\n"
  }

  assert {
    condition     = output.resource_id != run.linode_new_token_replaces_the_instance.resource_id && output.label != run.linode_new_token_replaces_the_instance.label
    error_message = "New user data means a new sensor, with a new label."
  }
}

# --- Linode with a reserved address -----------------------------------------
#
# Runs in one file share state, so the first of these is also what happens
# when reserved_ip is turned on for a running sensor: the instance above is
# destroyed and one with the reserved address is created.

run "linode_reserved_first_build" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id   = "li-us-east-01"
    region      = "us-east"
    reserved_ip = true
  }

  assert {
    condition     = length(linode_instance.fixed) == 1 && length(linode_instance.this) == 0 && linode_instance.fixed[0].ipv4 == toset(["192.0.2.22"])
    error_message = "The reserved address is the instance's address from creation."
  }

  assert {
    condition     = output.ipv4_address == "192.0.2.22" && output.own_ipv4_address == "192.0.2.22"
    error_message = "On Linode the reserved address is also where outbound connections come from, so the tripwire expects it."
  }

  assert {
    condition     = output.label == "li-us-east-01" && output.replacement_order == "destroy_before_create"
    error_message = "The old instance goes first, so the label needs no suffix and the module says the sensor will be dark."
  }

  assert {
    condition     = linode_reserved_ip.this[0].region == "us-east" && linode_reserved_ip.this[0].tags == toset(["deckhead"])
    error_message = "The reserved address is in the sensor's region and tagged, so the fleet audit can tell it is Deckhead's."
  }

  assert {
    condition     = linode_instance.fixed[0].tags == toset(["deckhead", "deckhead-sensor-li-us-east-01"]) && linode_instance.fixed[0].firewall_id == 424242 && linode_instance.fixed[0].disk_encryption == "enabled"
    error_message = "Both kinds of instance have the same tags, firewall and disk encryption."
  }
}

run "linode_reserved_new_token_keeps_the_address" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id     = "li-us-east-01"
    region        = "us-east"
    reserved_ip   = true
    rebuild_token = "2026-01-19T04:00:00Z"
  }

  assert {
    condition     = output.resource_id != run.linode_reserved_first_build.resource_id
    error_message = "A new rebuild token replaces the instance."
  }

  assert {
    condition     = output.ipv4_address == "192.0.2.22" && output.label == "li-us-east-01"
    error_message = "The replacement has the same address and label."
  }
}
