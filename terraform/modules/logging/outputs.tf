output "log_types" {
  description = "Log types the pipeline is built for; the keys of the queue maps."
  value       = local.log_types
}

output "raw_bucket_name" {
  description = "Raw event bucket (system of record)."
  value       = aws_s3_bucket.raw.bucket
}

output "raw_bucket_arn" {
  description = "ARN of the raw event bucket."
  value       = local.bucket_arns["raw"]
}

output "index_bucket_name" {
  description = "Quickwit index and metastore bucket."
  value       = aws_s3_bucket.index.bucket
}

output "index_bucket_arn" {
  description = "ARN of the Quickwit index bucket."
  value       = local.bucket_arns["index"]
}

output "artifacts_bucket_name" {
  description = "Bundle bucket (sensor/ and mgmt/ prefixes)."
  value       = aws_s3_bucket.artifacts.bucket
}

output "artifacts_bucket_arn" {
  description = "ARN of the bundle bucket."
  value       = local.bucket_arns["artifacts"]
}

output "access_logs_bucket_name" {
  description = "S3 server access log bucket."
  value       = aws_s3_bucket.access_logs.bucket
}

output "queue_urls" {
  description = "Ingest queue URLs, keyed by log type."
  value       = { for t, q in aws_sqs_queue.raw : t => q.url }
}

output "queue_arns" {
  description = "Ingest queue ARNs, keyed by log type."
  value       = { for t, q in aws_sqs_queue.raw : t => q.arn }
}

output "dlq_urls" {
  description = "Dead-letter queue URLs, keyed by log type."
  value       = { for t, q in aws_sqs_queue.dlq : t => q.url }
}

output "dlq_arns" {
  description = "Dead-letter queue ARNs, keyed by log type."
  value       = { for t, q in aws_sqs_queue.dlq : t => q.arn }
}

output "alerts_topic_arn" {
  description = "SNS topic the pipeline alarms publish to."
  value       = aws_sns_topic.alerts.arn
}
