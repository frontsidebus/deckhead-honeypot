output "sensor_id" {
  description = "Sensor id."
  value       = var.sensor_id
}

output "ipv4_address" {
  description = "Public IPv4 address attackers reach: the reserved IP when there is one."
  value       = var.reserved_ip ? digitalocean_reserved_ip.this[0].ip_address : digitalocean_droplet.this.ipv4_address
}

output "size" {
  description = "Size the droplet was created with."
  value       = digitalocean_droplet.this.size
}

output "size_for_new" {
  description = "Size a droplet created now would get: the given size, or the cheapest fitting one the region offers."
  value       = local.size
}

output "resource_id" {
  description = "Droplet id."
  value       = digitalocean_droplet.this.id
}

output "firewall_id" {
  description = "Cloud firewall id."
  value       = digitalocean_firewall.this.id
}
