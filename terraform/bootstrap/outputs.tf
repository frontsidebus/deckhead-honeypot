output "state_bucket_name" {
  description = "S3 bucket holding Terraform state for every Deckhead stack."
  value       = aws_s3_bucket.state.id
}

output "state_kms_key_arn" {
  description = "KMS key the state is encrypted with. Use this exact ARN as `kms_key_id` in each stack's backend.hcl."
  value       = aws_kms_key.state.arn
}

output "oidc_provider_arn" {
  description = "ARN of the GitHub Actions OIDC provider the roles trust."
  value       = local.oidc_provider_arn
}

output "plan_role_arn" {
  description = "Role for `terraform plan` in CI (pull requests and main)."
  value       = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  description = "Role for `terraform apply` and mgmt deploys in CI (GitHub environment only)."
  value       = aws_iam_role.apply.arn
}

output "backend_config" {
  description = "Values for a stack's backend.hcl (add a per-stack `key`)."
  value = {
    bucket       = aws_s3_bucket.state.id
    region       = local.region
    kms_key_id   = aws_kms_key.state.arn
    encrypt      = true
    use_lockfile = true
  }
}

output "sensor_regions" {
  description = "Regions in which the apply role may create AWS sensors."
  value       = local.sensor_regions
}
