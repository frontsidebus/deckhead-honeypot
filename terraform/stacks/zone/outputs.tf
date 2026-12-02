output "zone_id" {
  description = "Cloudflare zone id. Set it as cloudflare_zone_id in the core stack."
  value       = cloudflare_zone.this.id
}

output "name_servers" {
  description = "Nameservers to set at the registrar for the cut-over."
  value       = cloudflare_zone.this.name_servers
}

output "status" {
  description = "pending until the registrar points at name_servers, then active."
  value       = cloudflare_zone.this.status
}

output "records" {
  description = "The records this stack manages, for scripts/dns-compare.sh."
  value       = [for r in values(var.records) : { name = r.name, type = r.type, content = r.content }]
}

output "zone" {
  description = "The zone name, for scripts/dns-compare.sh."
  value       = var.zone
}
