output "sensor_id" {
  description = "Sensor id."
  value       = var.sensor_id
}

output "ipv4_address" {
  description = "Public IPv4 address attackers reach."
  value = var.reserved_ip ? linode_reserved_ip.this[0].address : one(
    [for a in sort(tolist(linode_instance.this.ipv4)) : a if !startswith(a, "192.168.")]
  )
}

output "resource_id" {
  description = "Linode instance id."
  value       = linode_instance.this.id
}

output "firewall_id" {
  description = "Cloud Firewall id."
  value       = linode_firewall.this.id
}
