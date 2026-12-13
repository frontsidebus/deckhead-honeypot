# Linode plan selection and instance naming: the counterpart of
# sizes.tftest.hcl. Linode offers its shared plans in every region, so the
# default is one fixed plan and there is no region to ask.

mock_provider "linode" {
  mock_resource "linode_firewall" {
    defaults = {
      id = "424242"
    }
  }

  mock_resource "linode_instance" {
    defaults = {
      ipv4 = ["192.0.2.12"]
    }
  }
}

variables {
  sensor_id = "li-us-east-01"
  region    = "us-east"
  user_data = "#cloud-config\n"
}

run "default_plan_is_the_smallest_with_enough_memory" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  assert {
    condition     = linode_instance.this[0].type == "g6-standard-1" && output.size_for_new == "g6-standard-1"
    error_message = "Without a plan, the smallest shared plan with 2 GB is used."
  }
}

run "a_null_plan_means_the_default" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  # What the fleet stack passes for a sensor with no size.
  variables {
    type = null
  }

  assert {
    condition     = linode_instance.this[0].type == "g6-standard-1"
    error_message = "A null plan keeps the default."
  }
}

run "something_that_is_not_a_plan_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    type = "s-1vcpu-2gb"
  }

  expect_failures = [var.type]
}

run "create_with_an_explicit_plan" {
  command = apply

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    type = "g6-standard-2"
  }

  assert {
    condition     = linode_instance.this[0].type == "g6-standard-2" && output.size == "g6-standard-2"
    error_message = "A given plan is used verbatim."
  }

  assert {
    condition     = can(regex("^li-us-east-01-[0-9a-f]{6}$", output.label)) && length(output.label) <= 64
    error_message = "The label is the sensor id and a generation suffix, within Linode's 64 characters."
  }

  assert {
    condition     = output.ipv4_address == "192.0.2.12" && output.own_ipv4_address == "192.0.2.12"
    error_message = "Attackers reach the instance's own address, and its outbound connections come from it."
  }
}

run "a_running_sensor_is_not_resized" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    type = "g6-standard-4"
  }

  assert {
    condition     = output.size_for_new == "g6-standard-4"
    error_message = "A new instance would now get a different plan."
  }

  assert {
    condition     = linode_instance.this[0].type == "g6-standard-2" && linode_instance.this[0].id == run.create_with_an_explicit_plan.resource_id
    error_message = "The existing instance keeps the plan it was created with and is not replaced."
  }
}

run "the_longest_sensor_id_fits_every_linode_name" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id = "li-ap-southeast-aaaa-01"
  }

  # Linode: firewall labels up to 32 characters, tags up to 50.
  assert {
    condition     = length(var.sensor_id) == 23 && length(linode_firewall.this.label) == 32 && alltrue([for t in linode_instance.this[0].tags : length(t) <= 50])
    error_message = "A 23-character sensor id gives a firewall label and tags Linode accepts."
  }
}

run "a_sensor_id_too_long_for_a_firewall_label_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    sensor_id = "li-ap-southeast-aaaaa-01"
  }

  expect_failures = [var.sensor_id]
}

run "a_tag_that_would_claim_another_sensor_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-linode"
  }

  variables {
    extra_tags = ["deckhead-sensor-li-us-east-02"]
  }

  expect_failures = [var.extra_tags]
}
