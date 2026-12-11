output "sensor_id" {
  description = "Sensor id."
  value       = var.sensor_id
}

output "ipv4_address" {
  description = "Public IPv4 address attackers reach: the Elastic IP when there is one."
  value       = local.instance.public_ip
}

output "own_ipv4_address" {
  description = "The address the instance's outbound connections come from. On AWS an Elastic IP is the instance's only public address, so it is the same one."
  value       = local.instance.public_ip
}

output "size" {
  description = "Instance type the instance was created with."
  value       = local.instance.type
}

output "size_for_new" {
  description = "Instance type an instance created now would get."
  value       = var.instance_type
}

output "ami_id" {
  description = "Image the instance was created from."
  value       = local.instance.ami
}

output "region" {
  description = "Region the sensor is in."
  value       = var.region
}

output "replacement_order" {
  description = "How a rebuild replaces this sensor: create_before_destroy, or destroy_before_create when it has an Elastic IP (dark for a few minutes)."
  value       = var.reserved_ip ? "destroy_before_create" : "create_before_destroy"
}

output "resource_id" {
  description = "EC2 instance id."
  value       = local.instance.id
}

output "firewall_id" {
  description = "Security group id."
  value       = aws_security_group.this.id
}

output "rebuild_token" {
  description = "The token this sensor was last built for."
  value       = terraform_data.rebuild.input
}

output "elastic_ip_id" {
  description = "Allocation id of the Elastic IP, or null without reserved_ip."
  value       = one(aws_eip.this[*].id)
}

output "network_interface_id" {
  description = "Id of the network interface that holds the Elastic IP, or null without reserved_ip. It is kept across rebuilds."
  value       = one(aws_network_interface.fixed[*].id)
}
