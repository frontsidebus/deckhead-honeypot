# One ingest queue and one dead-letter queue per log type. S3 publishes
# ObjectCreated events straight to SQS; Quickwit on the mgmt node consumes
# them. SSE-SQS (not KMS) so S3 needs no key grant to deliver.

locals {
  queue_names = { for t in local.log_types : t => "${var.name_prefix}-raw-${t}" }
  queue_arns = {
    for t, name in local.queue_names :
    t => "arn:${local.partition}:sqs:${local.region}:${local.account_id}:${name}"
  }
}

resource "aws_sqs_queue" "dlq" {
  for_each = local.queue_names

  name                      = "${each.value}-dlq"
  message_retention_seconds = 1209600 # 14 days, the SQS maximum
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "raw" {
  for_each = local.queue_names

  name                       = each.value
  message_retention_seconds  = 1209600
  visibility_timeout_seconds = var.queue_visibility_timeout_seconds
  receive_wait_time_seconds  = 20
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq[each.key].arn
    maxReceiveCount     = var.queue_max_receive_count
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "dlq" {
  for_each = local.queue_names

  queue_url = aws_sqs_queue.dlq[each.key].id

  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.raw[each.key].arn]
  })
}

resource "aws_sqs_queue_policy" "raw" {
  for_each = local.queue_names

  queue_url = aws_sqs_queue.raw[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "RawBucketNotificationsOnly"
        Effect    = "Allow"
        Principal = { Service = "s3.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = local.queue_arns[each.key]
        Condition = {
          ArnEquals    = { "aws:SourceArn" = local.bucket_arns["raw"] }
          StringEquals = { "aws:SourceAccount" = local.account_id }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sqs:*"
        Resource  = local.queue_arns[each.key]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}

resource "aws_sqs_queue_policy" "dlq" {
  for_each = local.queue_names

  queue_url = aws_sqs_queue.dlq[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "sqs:*"
      Resource  = "${local.queue_arns[each.key]}-dlq"
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_s3_bucket_notification" "raw" {
  bucket      = aws_s3_bucket.raw.id
  eventbridge = false

  dynamic "queue" {
    for_each = local.queue_names

    content {
      id            = queue.value
      queue_arn     = aws_sqs_queue.raw[queue.key].arn
      events        = ["s3:ObjectCreated:*"]
      filter_prefix = "raw/${queue.key}/"
      filter_suffix = ".json.gz"
    }
  }

  # S3 validates that it can deliver when the configuration is written.
  depends_on = [aws_sqs_queue_policy.raw]
}
