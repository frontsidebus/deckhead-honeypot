mock_provider "cloudflare" {}

variables {
  zone_id = "0123456789abcdef0123456789abcdef"
  records = {
    console = { name = "deckhead.example.test", type = "A", content = "192.0.2.10" }
    mail    = { name = "example.test", type = "MX", content = "mx.example.test", ttl = 3600, priority = 10 }
  }
}

run "records_are_never_proxied" {
  command = plan

  assert {
    condition     = alltrue([for r in values(cloudflare_dns_record.this) : r.proxied == false])
    error_message = "every record must be DNS-only"
  }
  assert {
    condition     = length(cloudflare_dns_record.this) == 2
    error_message = "one record per entry"
  }
  assert {
    condition     = cloudflare_dns_record.this["console"].ttl == 300 && cloudflare_dns_record.this["mail"].priority == 10
    error_message = "ttl default and priority must pass through"
  }
}

run "zone_name_is_rejected_as_zone_id" {
  command = plan

  variables {
    zone_id = "example.test"
  }

  expect_failures = [var.zone_id]
}

run "automatic_ttl_is_rejected" {
  command = plan

  variables {
    records = {
      console = { name = "deckhead.example.test", type = "A", content = "192.0.2.10", ttl = 1 }
    }
  }

  expect_failures = [var.records]
}
