output "user_data" {
  description = "cloud-config for the sensor. Contains the sensor private key and the bait seed."
  sensitive   = true
  value       = local.user_data

  precondition {
    condition     = length(local.user_data) <= var.max_user_data_bytes
    error_message = "Rendered user_data exceeds max_user_data_bytes. Linode rejects user data over 16 KiB; move content into the bundle instead."
  }

  precondition {
    condition     = !local.admin_enabled || length(var.admin_ssh_public_keys) > 0
    error_message = "admin_ssh_port is set but admin_ssh_public_keys is empty: sshd would be reachable with no way to log in."
  }
}

output "user_data_bytes" {
  description = "Size of the rendered user_data."
  value       = length(nonsensitive(local.user_data))
}

output "sensor_env_keys" {
  description = "Keys written to /etc/deckhead/sensor.env, in order."
  value       = local.sensor_env_order
}
