output "sensors" {
  description = "Sensor id to provider, public IPv4 address and size."
  value = merge(
    { for id, m in module.sensor_digitalocean : id => { provider = "digitalocean", ip = m.ipv4_address, size = m.size } },
    { for id, m in module.sensor_linode : id => { provider = "linode", ip = m.ipv4_address, size = m.size } },
    { for id, m in module.sensor_aws : id => { provider = "aws", ip = m.ipv4_address, size = m.size } },
  )
}

output "sensor_ids" {
  description = "All sensor ids, sorted."
  value       = local.sensor_ids
}

output "core_sensor_ids_tfvars" {
  description = "Paste into the core stack's terraform.tfvars."
  value       = "sensor_ids = ${jsonencode(local.sensor_ids)}"
}

output "sensor_bundle" {
  description = "Key and sha256 of the sensor bundle in the artifacts bucket."
  value = {
    key    = aws_s3_object.sensor_bundle.key
    sha256 = local.bundle_sha256
  }
}

output "sensor_role_arn" {
  description = "ARN of the role sensors assume through Roles Anywhere."
  value       = module.identity.role_arn
}

output "trust_anchor_arn" {
  description = "ARN of the Roles Anywhere trust anchor."
  value       = module.identity.trust_anchor_arn
}

output "profile_arn" {
  description = "ARN of the Roles Anywhere profile."
  value       = module.identity.profile_arn
}

output "tripwire_alarms" {
  description = "Alarms on misuse of the sensor role, by kind."
  value       = module.tripwire.alarm_names
}
