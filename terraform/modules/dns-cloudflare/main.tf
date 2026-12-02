resource "cloudflare_dns_record" "this" {
  for_each = var.records

  zone_id  = var.zone_id
  name     = each.value.name
  type     = each.value.type
  content  = each.value.content
  ttl      = each.value.ttl
  priority = each.value.priority
  comment  = var.comment

  # Never proxied, and not configurable. Proxying would put Cloudflare in the
  # path: it would terminate TLS for the gated apps and, for a sensor name,
  # replace the visitor's address and TLS fingerprint with Cloudflare's.
  proxied = false
}
