output "record_ids" {
  description = "Cloudflare record id for each key of var.records."
  value       = { for k, r in cloudflare_dns_record.this : k => r.id }
}
