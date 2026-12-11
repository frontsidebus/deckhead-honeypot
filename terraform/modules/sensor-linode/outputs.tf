output "sensor_id" {
  description = "Sensor id."
  value       = var.sensor_id
}

output "ipv4_address" {
  description = "Public IPv4 address attackers reach."
  value = var.reserved_ip ? linode_reserved_ip.this[0].address : one(
    [for a in sort(tolist(local.instance.ipv4)) : a if !startswith(a, "192.168.")]
  )
}

output "own_ipv4_address" {
  description = "The address the instance's outbound connections come from. On Linode a reserved IP is the instance's primary address."
  value = var.reserved_ip ? linode_reserved_ip.this[0].address : one(
    [for a in sort(tolist(local.instance.ipv4)) : a if !startswith(a, "192.168.")]
  )
}

output "size" {
  description = "Plan the instance was created with."
  value       = local.instance.type
}

output "size_for_new" {
  description = "Plan an instance created now would get."
  value       = var.type
}

output "label" {
  description = "The instance's label: the sensor id, and a generation suffix unless the sensor has a reserved IP."
  value       = local.instance.label
}

output "replacement_order" {
  description = "How a rebuild replaces this sensor: create_before_destroy, or destroy_before_create when it has a reserved IP (dark for a few minutes)."
  value       = var.reserved_ip ? "destroy_before_create" : "create_before_destroy"
}

output "resource_id" {
  description = "Linode instance id."
  value       = local.instance.id
}

output "firewall_id" {
  description = "Cloud Firewall id."
  value       = linode_firewall.this.id
}

output "rebuild_token" {
  description = "The token this sensor was last built for."
  value       = terraform_data.rebuild.input
}
