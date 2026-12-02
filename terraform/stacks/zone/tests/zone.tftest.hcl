mock_provider "cloudflare" {
  mock_resource "cloudflare_zone" {
    defaults = {
      id           = "0123456789abcdef0123456789abcdef"
      name_servers = ["a.ns.example.net", "b.ns.example.net"]
      status       = "pending"
    }
  }
}

variables {
  cloudflare_account_id = "fedcba9876543210fedcba9876543210"
  zone                  = "example.test"
  records = {
    apex = { name = "example.test", type = "A", content = "192.0.2.20" }
    chat = { name = "chat.example.test", type = "A", content = "192.0.2.20" }
  }
}

run "full_zone_with_dns_only_records" {
  command = apply

  assert {
    condition     = cloudflare_zone.this.type == "full"
    error_message = "the zone must be a full setup, with Cloudflare as the authoritative DNS"
  }
  assert {
    condition     = length(output.records) == 2 && length(output.name_servers) == 2
    error_message = "outputs must list the managed records and the nameservers"
  }
}

run "rejects_a_record_outside_the_zone" {
  command = plan

  variables {
    records = {
      stray = { name = "chat.example.org", type = "A", content = "192.0.2.20" }
    }
  }

  expect_failures = [var.records]
}

run "rejects_a_lookalike_suffix" {
  command = plan

  variables {
    records = {
      stray = { name = "chat.notexample.test", type = "A", content = "192.0.2.20" }
    }
  }

  expect_failures = [var.records]
}
