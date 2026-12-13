# Security invariants for the logging module, against a mock provider.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
    }
  }
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "us-east-1"
    }
  }
  # The provider still validates ARN-typed arguments under mocking.
  mock_resource "aws_sqs_queue" {
    defaults = {
      arn = "arn:aws:sqs:us-east-1:123456789012:deckhead-raw-mock"
    }
  }
  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:us-east-1:123456789012:deckhead-alerts"
    }
  }
}

run "buckets_are_private_and_tls_only" {
  command = apply

  assert {
    condition = alltrue(flatten([
      for b in [
        aws_s3_bucket_public_access_block.raw,
        aws_s3_bucket_public_access_block.index,
        aws_s3_bucket_public_access_block.artifacts,
        aws_s3_bucket_public_access_block.access_logs,
      ] : [b.block_public_acls, b.block_public_policy, b.ignore_public_acls, b.restrict_public_buckets]
    ]))
    error_message = "All four public access block settings must be on for every bucket."
  }

  assert {
    condition = alltrue([
      for p in [
        aws_s3_bucket_policy.raw,
        aws_s3_bucket_policy.index,
        aws_s3_bucket_policy.artifacts,
        aws_s3_bucket_policy.access_logs,
        ] : anytrue([
          for s in jsondecode(p.policy).Statement :
          s.Effect == "Deny" && s.Principal == "*" && s.Action == "s3:*" && try(s.Condition.Bool["aws:SecureTransport"], "") == "false" && length(s.Resource) == 2
      ])
    ])
    error_message = "Every bucket policy must deny non-TLS access to the bucket and its objects."
  }

  assert {
    condition = alltrue(flatten([
      for p in [aws_s3_bucket_policy.raw, aws_s3_bucket_policy.index, aws_s3_bucket_policy.artifacts] : [
        for s in jsondecode(p.policy).Statement : s.Effect == "Deny"
      ]
    ]))
    error_message = "The raw, index and artifacts bucket policies must not grant anything."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.access_logs.policy).Statement :
      s.Principal == { Service = "logging.s3.amazonaws.com" } && s.Action == "s3:PutObject" && s.Condition.StringEquals["aws:SourceAccount"] == "123456789012" && can(s.Condition.ArnEquals["aws:SourceArn"])
      if s.Effect == "Allow"
    ])
    error_message = "The access log bucket may only accept S3 log delivery from this account's buckets."
  }

  assert {
    condition = alltrue([
      for e in [
        aws_s3_bucket_server_side_encryption_configuration.raw,
        aws_s3_bucket_server_side_encryption_configuration.index,
        aws_s3_bucket_server_side_encryption_configuration.artifacts,
        aws_s3_bucket_server_side_encryption_configuration.access_logs,
      ] : one(one(e.rule).apply_server_side_encryption_by_default).sse_algorithm == "AES256"
    ])
    error_message = "Every bucket must have default encryption."
  }

  assert {
    condition = (
      aws_s3_bucket.raw.bucket == "deckhead-raw-123456789012" &&
      aws_s3_bucket.index.bucket == "deckhead-index-123456789012" &&
      aws_s3_bucket.artifacts.bucket == "deckhead-artifacts-123456789012" &&
      aws_s3_bucket.access_logs.bucket == "deckhead-access-logs-123456789012"
    )
    error_message = "Bucket names must follow deckhead-<purpose>-<account_id>."
  }
}

run "raw_bucket_is_locked_and_logged" {
  command = apply

  assert {
    condition     = aws_s3_bucket.raw.object_lock_enabled
    error_message = "Raw bucket must be created with Object Lock."
  }

  assert {
    condition = (
      one(aws_s3_bucket_object_lock_configuration.raw.rule[0].default_retention).mode == "GOVERNANCE" &&
      one(aws_s3_bucket_object_lock_configuration.raw.rule[0].default_retention).days == 30
    )
    error_message = "Raw bucket must default to 30 days of GOVERNANCE retention."
  }

  assert {
    condition     = aws_s3_bucket_versioning.raw.versioning_configuration[0].status == "Enabled" && aws_s3_bucket_versioning.artifacts.versioning_configuration[0].status == "Enabled"
    error_message = "Raw and artifacts buckets must be versioned."
  }

  assert {
    condition     = aws_s3_bucket_logging.raw.target_prefix == "raw/" && aws_s3_bucket_logging.artifacts.target_prefix == "artifacts/"
    error_message = "Raw and artifacts buckets must write server access logs."
  }

  assert {
    condition     = length(aws_s3_bucket_versioning.index) == 0
    error_message = "Index bucket versioning should be off by default."
  }

  assert {
    condition = (
      one(aws_s3_bucket_lifecycle_configuration.raw.rule[0].transition).storage_class == "STANDARD_IA" &&
      one(aws_s3_bucket_lifecycle_configuration.raw.rule[0].transition).days == 30 &&
      one(aws_s3_bucket_lifecycle_configuration.raw.rule[0].expiration).days == 365 &&
      one(aws_s3_bucket_lifecycle_configuration.raw.rule[0].noncurrent_version_expiration).noncurrent_days == 30 &&
      one(aws_s3_bucket_lifecycle_configuration.raw.rule[0].abort_incomplete_multipart_upload).days_after_initiation == 7
    )
    error_message = "Raw lifecycle must tier at 30d, expire at raw_retention_days, drop noncurrent versions after the lock period and abort stale uploads."
  }
}

run "queues_only_accept_the_raw_bucket" {
  command = apply

  assert {
    condition     = toset(keys(aws_sqs_queue.raw)) == toset(["cowrie", "decoy", "suricata"])
    error_message = "There must be one queue per log type."
  }

  assert {
    condition = alltrue([
      for t, q in aws_sqs_queue.raw :
      q.name == "deckhead-raw-${t}" && aws_sqs_queue.dlq[t].name == "deckhead-raw-${t}-dlq" && q.sqs_managed_sse_enabled && aws_sqs_queue.dlq[t].sqs_managed_sse_enabled && jsondecode(q.redrive_policy).maxReceiveCount == 5
    ])
    error_message = "Queue naming, encryption or redrive settings are off contract."
  }

  assert {
    condition = alltrue(flatten([
      for t, p in aws_sqs_queue_policy.raw : [
        for s in jsondecode(p.policy).Statement : (
          s.Principal == { Service = "s3.amazonaws.com" } &&
          s.Action == "sqs:SendMessage" &&
          s.Condition.ArnEquals["aws:SourceArn"] == "arn:aws:s3:::deckhead-raw-123456789012" &&
          s.Condition.StringEquals["aws:SourceAccount"] == "123456789012"
        ) if s.Effect == "Allow"
      ]
    ]))
    error_message = "Queue policies must allow only the raw bucket in this account to send."
  }

  assert {
    condition = alltrue([
      for t, p in aws_sqs_queue_policy.raw :
      length([for s in jsondecode(p.policy).Statement : s if s.Effect == "Allow"]) == 1
    ])
    error_message = "Each queue policy must have exactly one Allow statement."
  }

  assert {
    condition = alltrue([
      for q in aws_s3_bucket_notification.raw.queue :
      q.filter_prefix == "raw/${trimprefix(q.id, "deckhead-raw-")}/" && q.filter_suffix == ".json.gz" && q.events == toset(["s3:ObjectCreated:*"])
    ]) && length(aws_s3_bucket_notification.raw.queue) == 3
    error_message = "Notifications must be raw/<log_type>/ + .json.gz, one per log type."
  }

  assert {
    condition     = aws_s3_bucket_notification.raw.eventbridge == false
    error_message = "EventBridge delivery must stay off."
  }
}

run "alarms_exist" {
  command = apply

  variables {
    alarm_email = "ops@example.test"
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.dlq_depth) == 3 && length(aws_cloudwatch_metric_alarm.queue_age) == 3
    error_message = "Each log type needs a DLQ depth alarm and a queue age alarm."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.raw_bucket_size.threshold == 50 * 1024 * 1024 * 1024
    error_message = "Raw bucket size alarm threshold is wrong."
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 1 && aws_sns_topic_subscription.email[0].endpoint == "ops@example.test"
    error_message = "alarm_email must create an email subscription."
  }
}

run "a_silent_log_type_alarms" {
  command = apply

  assert {
    condition     = toset(keys(aws_cloudwatch_metric_alarm.silent)) == toset(["cowrie", "decoy", "suricata"])
    error_message = "Each log type needs an alarm for nothing arriving."
  }

  assert {
    condition = alltrue([
      for t, a in aws_cloudwatch_metric_alarm.silent :
      a.alarm_name == "deckhead-raw-${t}-silent" &&
      a.namespace == "AWS/SQS" && a.metric_name == "NumberOfMessagesSent" && a.dimensions == tomap({ QueueName = "deckhead-raw-${t}" }) &&
      a.statistic == "Sum" && a.period == 3600 && a.threshold == 0 && a.comparison_operator == "LessThanOrEqualToThreshold" &&
      a.treat_missing_data == "breaching"
    ])
    error_message = "A silence alarm must fire on zero or missing hourly sums of messages sent to its own raw queue."
  }

  assert {
    condition = (
      aws_cloudwatch_metric_alarm.silent["cowrie"].evaluation_periods == 3 &&
      aws_cloudwatch_metric_alarm.silent["suricata"].evaluation_periods == 3 &&
      aws_cloudwatch_metric_alarm.silent["decoy"].evaluation_periods == 12
    )
    error_message = "Default silence windows are 3h for cowrie and suricata and 12h for the decoy."
  }

  assert {
    condition = alltrue([
      for a in aws_cloudwatch_metric_alarm.silent :
      a.alarm_actions == toset([aws_sns_topic.alerts.arn]) && a.ok_actions == toset([aws_sns_topic.alerts.arn])
    ])
    error_message = "Silence alarms must publish to the alerts topic."
  }

  assert {
    condition = alltrue([
      for a in aws_cloudwatch_metric_alarm.silent :
      startswith(a.alarm_name, "deckhead-")
    ])
    error_message = "Alarm names must start with the name prefix: the topic policy and the CI roles match on it."
  }
}

run "silence_windows_are_adjustable" {
  command = apply

  variables {
    silence_alarm_hours = { suricata = 6 }
  }

  assert {
    condition     = keys(aws_cloudwatch_metric_alarm.silent) == ["suricata"] && aws_cloudwatch_metric_alarm.silent["suricata"].evaluation_periods == 6
    error_message = "silence_alarm_hours must set the window, and a log type left out gets no alarm."
  }
}

run "rejects_a_silence_window_for_an_unknown_log_type" {
  command = plan

  variables {
    silence_alarm_hours = { zeek = 3 }
  }

  expect_failures = [var.silence_alarm_hours]
}

run "rejects_a_silence_window_cloudwatch_cannot_evaluate" {
  command = plan

  variables {
    silence_alarm_hours = { cowrie = 200 }
  }

  expect_failures = [var.silence_alarm_hours]
}

run "no_subscription_without_an_alarm_email" {
  command = apply

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "A null alarm_email must not create a subscription."
  }
}

run "an_empty_alarm_email_is_no_subscription" {
  command = apply

  variables {
    alarm_email = ""
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "An empty alarm_email (an unset CI secret) must behave like null."
  }
}

run "rejects_an_alarm_email_that_is_not_an_address" {
  command = plan

  variables {
    alarm_email = "ops"
  }

  expect_failures = [var.alarm_email]
}

run "rejects_retention_shorter_than_tiering" {
  command = plan

  variables {
    raw_retention_days = 30
  }

  expect_failures = [var.raw_retention_days]
}

run "only_alarms_and_event_rules_of_this_prefix_may_publish" {
  command = plan

  assert {
    condition = {
      for st in jsondecode(aws_sns_topic_policy.alerts.policy).Statement :
      st.Sid => [st.Principal, try(st.Condition.ArnLike["aws:SourceArn"], null)] if st.Effect == "Allow"
      } == {
      CloudWatchAlarmsInThisAccount = [{ Service = "cloudwatch.amazonaws.com" }, "arn:aws:cloudwatch:us-east-1:123456789012:alarm:deckhead-*"]
      EventRulesInThisAccount       = [{ Service = "events.amazonaws.com" }, "arn:aws:events:us-east-1:123456789012:rule/deckhead-*"]
    }
    error_message = "Exactly two services may publish to the alerts topic, each only for resources named deckhead-*."
  }
}

