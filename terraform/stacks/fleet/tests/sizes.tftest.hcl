# Droplet size selection: the cheapest fitting size the region offers when no
# size is given, and no resize of a sensor that is already running.

mock_provider "digitalocean" {}

variables {
  sensor_id = "do-nyc3-01"
  region    = "nyc3"
  user_data = "#cloud-config\n"
}

override_data {
  target = data.digitalocean_sizes.region
  values = {
    sizes = [
      { slug = "s-1vcpu-1gb", memory = 1024, vcpus = 1, disk = 25, transfer = 1, price_monthly = 6, price_hourly = 0.009, available = true, regions = ["nyc3"], gpu_info = [] },
      { slug = "s-1vcpu-2gb", memory = 2048, vcpus = 1, disk = 50, transfer = 2, price_monthly = 12, price_hourly = 0.018, available = false, regions = ["nyc3"], gpu_info = [] },
      { slug = "s-2vcpu-2gb", memory = 2048, vcpus = 2, disk = 60, transfer = 3, price_monthly = 18, price_hourly = 0.027, available = true, regions = ["nyc3"], gpu_info = [] },
      { slug = "s-1vcpu-2gb-intel", memory = 2048, vcpus = 1, disk = 70, transfer = 2, price_monthly = 14, price_hourly = 0.021, available = true, regions = ["nyc3"], gpu_info = [] },
      { slug = "s-1vcpu-2gb-amd", memory = 2048, vcpus = 1, disk = 50, transfer = 2, price_monthly = 14, price_hourly = 0.021, available = true, regions = ["nyc3"], gpu_info = [] },
      { slug = "s-1vcpu-2gb-35gb-intel", memory = 2048, vcpus = 1, disk = 35, transfer = 2, price_monthly = 13, price_hourly = 0.019, available = true, regions = ["sfo3"], gpu_info = [] },
      { slug = "c-2", memory = 4096, vcpus = 2, disk = 25, transfer = 4, price_monthly = 42, price_hourly = 0.063, available = true, regions = ["nyc3"], gpu_info = [] },
    ]
  }
}

run "cheapest_fitting_size_in_the_region" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  # Skipped: too little memory (1gb), sold out (s-1vcpu-2gb), another region
  # (35gb-intel), over the price ceiling (c-2). Two cost 14; the slug decides.
  assert {
    condition     = digitalocean_droplet.this.size == "s-1vcpu-2gb-amd"
    error_message = "Without a size, the cheapest available size with enough memory in the region is used."
  }

  assert {
    condition     = output.size_for_new == "s-1vcpu-2gb-amd"
    error_message = "size_for_new reports the automatic choice."
  }
}

run "limits_are_adjustable" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    min_memory_mb     = 4096
    max_price_monthly = 50
  }

  assert {
    condition     = digitalocean_droplet.this.size == "c-2"
    error_message = "min_memory_mb and max_price_monthly bound the choice."
  }
}

run "explicit_size_is_used_as_given" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    size = "s-1vcpu-2gb"
  }

  assert {
    condition     = digitalocean_droplet.this.size == "s-1vcpu-2gb" && length(data.digitalocean_sizes.region) == 0
    error_message = "A given size is used verbatim and the region is not queried."
  }
}

run "nothing_fits_falls_back_and_warns" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  variables {
    min_memory_mb = 65536
  }

  # The fallback keeps the plan valid for a sensor that is already running;
  # the check reports that a new one could not be created.
  expect_failures = [check.size_available]

  assert {
    condition     = digitalocean_droplet.this.size == "s-1vcpu-2gb"
    error_message = "With nothing fitting, the fallback size is planned."
  }
}

run "create_with_the_automatic_size" {
  command = apply

  module {
    source = "../../modules/sensor-digitalocean"
  }

  assert {
    condition     = digitalocean_droplet.this.size == "s-1vcpu-2gb-amd"
    error_message = "The droplet is created with the automatic size."
  }
}

run "a_running_sensor_is_not_resized" {
  command = plan

  module {
    source = "../../modules/sensor-digitalocean"
  }

  # The size it runs on sells out and the choice for a new droplet moves on.
  override_data {
    target = data.digitalocean_sizes.region
    values = {
      sizes = [
        { slug = "s-2vcpu-2gb", memory = 2048, vcpus = 2, disk = 60, transfer = 3, price_monthly = 18, price_hourly = 0.027, available = true, regions = ["nyc3"], gpu_info = [] },
      ]
    }
  }

  assert {
    condition     = output.size_for_new == "s-2vcpu-2gb"
    error_message = "A new droplet would now get a different size."
  }

  assert {
    condition     = digitalocean_droplet.this.size == "s-1vcpu-2gb-amd"
    error_message = "The existing droplet keeps the size it was created with."
  }
}
