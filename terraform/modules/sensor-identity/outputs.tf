output "trust_anchor_arn" {
  description = "ARN of the Roles Anywhere trust anchor."
  value       = aws_rolesanywhere_trust_anchor.this.arn
}

output "profile_arn" {
  description = "ARN of the Roles Anywhere profile."
  value       = aws_rolesanywhere_profile.this.arn
}

output "role_arn" {
  description = "ARN of the sensor role."
  value       = aws_iam_role.sensor.arn
}

output "role_name" {
  description = "Name of the sensor role."
  value       = aws_iam_role.sensor.name
}

output "ca_cert_pem" {
  description = "The private CA certificate (public material)."
  value       = tls_self_signed_cert.ca.cert_pem
}

output "sensor_certs" {
  description = "Per sensor id: client certificate and private key (PKCS#8), both PEM."
  sensitive   = true
  value = {
    for id in var.sensor_ids : id => {
      certificate_pem = tls_locally_signed_cert.sensor[id].cert_pem
      private_key_pem = tls_private_key.sensor[id].private_key_pem_pkcs8
    }
  }
}

output "role_policy_json" {
  description = "The sensor role's inline policy, for tests and review."
  value       = jsonencode(local.sensor_policy)
}

output "trust_policy_json" {
  description = "The sensor role's trust policy, for tests and review."
  value       = jsonencode(local.trust_policy)
}

output "session_policy_json" {
  description = "The Roles Anywhere profile's session policy, for tests and review."
  value       = jsonencode(local.session_policy)
}
