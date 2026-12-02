resource "cloudflare_zone" "this" {
  account = {
    id = var.cloudflare_account_id
  }
  name = var.zone
  type = "full"

  lifecycle {
    # Destroying the zone takes every name in it off the internet.
    prevent_destroy = true
  }
}

module "records" {
  source = "../../modules/dns-cloudflare"

  zone_id = cloudflare_zone.this.id
  records = var.records
  comment = "managed by terraform (deckhead zone stack)"
}
