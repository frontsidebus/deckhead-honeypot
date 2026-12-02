output "region" {
  description = "Region the core stack is deployed in."
  value       = local.region
}

output "raw_bucket_name" {
  description = "Raw event bucket sensors write to."
  value       = module.logging.raw_bucket_name
}

output "raw_bucket_arn" {
  description = "ARN of the raw event bucket."
  value       = module.logging.raw_bucket_arn
}

output "index_bucket_name" {
  description = "Quickwit index and metastore bucket."
  value       = module.logging.index_bucket_name
}

output "index_bucket_arn" {
  description = "ARN of the Quickwit index bucket."
  value       = module.logging.index_bucket_arn
}

output "artifacts_bucket_name" {
  description = "Bundle bucket. The fleet stack uploads sensor/bundle-<sha256>.zip here."
  value       = module.logging.artifacts_bucket_name
}

output "artifacts_bucket_arn" {
  description = "ARN of the bundle bucket."
  value       = module.logging.artifacts_bucket_arn
}

output "access_logs_bucket_name" {
  description = "S3 server access log bucket."
  value       = module.logging.access_logs_bucket_name
}

output "queue_urls" {
  description = "Ingest queue URLs keyed by log type (cowrie, decoy, suricata)."
  value       = module.logging.queue_urls
}

output "queue_arns" {
  description = "Ingest queue ARNs keyed by log type."
  value       = module.logging.queue_arns
}

output "dlq_urls" {
  description = "Dead-letter queue URLs keyed by log type."
  value       = module.logging.dlq_urls
}

output "alerts_topic_arn" {
  description = "SNS topic for pipeline alarms."
  value       = module.logging.alerts_topic_arn
}

output "bait_seed" {
  description = "Fleet-wide bait seed, for the fleet stack to place in sensor.env as BAIT_SEED."
  value       = random_password.bait_seed.result
  sensitive   = true
}

output "bait_seed_parameter_name" {
  description = "SSM SecureString parameter holding the bait seed."
  value       = aws_ssm_parameter.bait_seed.name
}

output "mgmt_instance_id" {
  description = "Instance id of the mgmt node; the target of `aws ssm send-command` in CD."
  value       = module.mgmt.instance_id
}

output "mgmt_public_ip" {
  description = "Elastic IP of the mgmt node."
  value       = module.mgmt.public_ip
}

output "mgmt_instance_role_arn" {
  description = "ARN of the mgmt node's instance role."
  value       = module.mgmt.instance_role_arn
}

output "console_host" {
  description = "Public hostname of the console."
  value       = local.console_host
}

output "grafana_host" {
  description = "Public hostname of Grafana."
  value       = local.grafana_host
}

output "dns_records" {
  description = "DNS records the mgmt node needs, as a list of {name, type, value}. Created here when cloudflare_zone_id is set, otherwise by hand."
  value       = module.mgmt.dns_records
}

output "mgmt_bundle_key" {
  description = "Artifacts bucket key of the current mgmt bundle."
  value       = aws_s3_object.mgmt_bundle.key
}

output "mgmt_bundle_sha256" {
  description = "sha256 of the current mgmt bundle."
  value       = local.mgmt_bundle_sha256
}

output "mgmt_bundle_parameter_name" {
  description = "SSM parameter holding the mgmt bundle pointer."
  value       = aws_ssm_parameter.mgmt_bundle.name
}

output "mgmt_sync_command" {
  description = "Shell command to run on the mgmt node (through SSM Run Command, document AWS-RunShellScript) to deploy the current bundle."
  value       = "systemctl start deckhead-sync.service"
}

output "dns_managed" {
  description = "Whether the records in dns_records are managed by this stack."
  value       = local.manage_dns
}
