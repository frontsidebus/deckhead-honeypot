# Alerts for the ways this pipeline goes wrong quietly: someone floods the
# raw bucket with junk, ingestion stops and notifications pile up, or a log
# type stops arriving at all.

locals {
  # An unset CI secret arrives as an empty string, not null.
  alarm_email = try(length(var.alarm_email), 0) > 0 ? var.alarm_email : null
}

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"

  # Not encrypted on purpose: CloudWatch alarms cannot publish to a topic
  # encrypted with the AWS managed SNS key, and the messages carry only alarm
  # names, metric values and, for a sensor tripwire, the name, time and source
  # address of one API call.
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudWatchAlarmsInThisAccount"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:${local.partition}:cloudwatch:${local.region}:${local.account_id}:alarm:${var.name_prefix}-*" }
        }
      },
      {
        # The sensor tripwires (fleet stack) send the matched CloudTrail call
        # here as well as raising an alarm.
        Sid       = "EventRulesInThisAccount"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:${local.partition}:events:${local.region}:${local.account_id}:rule/${var.name_prefix}-*" }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}

resource "aws_sns_topic_subscription" "email" {
  count = local.alarm_email == null ? 0 : 1

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = local.alarm_email
}

resource "aws_cloudwatch_metric_alarm" "raw_bucket_size" {
  alarm_name        = "${var.name_prefix}-raw-bucket-size"
  alarm_description = "Raw bucket STANDARD storage is above ${var.raw_size_alarm_gb} GiB. Check for junk flooding before the lifecycle and lock periods make it expensive."

  namespace   = "AWS/S3"
  metric_name = "BucketSizeBytes"
  dimensions = {
    BucketName  = aws_s3_bucket.raw.id
    StorageType = "StandardStorage"
  }

  # S3 storage metrics are reported once a day.
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.raw_size_alarm_gb * 1024 * 1024 * 1024
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "dlq_depth" {
  for_each = local.queue_names

  alarm_name        = "${each.value}-dlq-depth"
  alarm_description = "Notifications for ${each.key} objects are landing in the dead-letter queue: Quickwit failed to ingest them ${var.queue_max_receive_count} times."

  namespace   = "AWS/SQS"
  metric_name = "ApproximateNumberOfMessagesVisible"
  dimensions  = { QueueName = aws_sqs_queue.dlq[each.key].name }

  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "queue_age" {
  for_each = local.queue_names

  alarm_name        = "${each.value}-queue-age"
  alarm_description = "The oldest ${each.key} notification has waited more than ${var.queue_age_alarm_seconds}s: ingestion on the mgmt node is stuck or down."

  namespace   = "AWS/SQS"
  metric_name = "ApproximateAgeOfOldestMessage"
  dimensions  = { QueueName = aws_sqs_queue.raw[each.key].name }

  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 3
  threshold           = var.queue_age_alarm_seconds
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

# Nothing new in the raw bucket for a log type. Neither alarm above sees
# this: with no objects the queue stays empty and young. Every object under
# raw/<log_type>/ sends one message to that type's queue, so the hourly sum
# of NumberOfMessagesSent is the arrival rate for the whole fleet.
#
# It is fleet-wide on purpose. One sensor of several going quiet keeps the
# sum above zero and does not fire this; the console's Overview shows
# staleness per sensor and log type.
resource "aws_cloudwatch_metric_alarm" "silent" {
  for_each = var.silence_alarm_hours

  alarm_name        = "${local.queue_names[each.key]}-silent"
  alarm_description = "No ${each.key} objects have reached the raw bucket for ${each.value}h: that log source or the shipper has stopped on every sensor. The console's Overview shows which."

  namespace   = "AWS/SQS"
  metric_name = "NumberOfMessagesSent"
  dimensions  = { QueueName = aws_sqs_queue.raw[each.key].name }

  # SQS stops publishing metrics for a queue that has been idle for six
  # hours, so missing data means the same as zero here.
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = each.value
  threshold           = 0
  comparison_operator = "LessThanOrEqualToThreshold"
  treat_missing_data  = "breaching"

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}
