# Tripwires on the sensors' AWS identity, watched from outside the sensors.
#
# A sensor is attacker-facing. If one is taken over, whatever runs on it can
# be made to lie, so the question "is its identity being misused?" is asked
# of CloudTrail instead. Two things a healthy fleet never does:
#
#   call    - any management API call made with the sensor role. Sensors only
#             PutObject their logs and GetObject their bundle, which are S3
#             data events and are not management calls. Whoever steals a
#             session and looks around (GetCallerIdentity, ListBuckets, ...)
#             makes one, allowed or denied.
#   origin  - a Roles Anywhere sign-in for the sensor role from an address
#             that is not a sensor. That is a stolen certificate and key in
#             use somewhere else, even if all it then does is PutObject.
#
# Each is an EventBridge rule on the default bus. The matched event goes to
# the alerts topic as a short message, and an alarm on the rule's
# MatchedEvents metric holds the state for the console's Health view.
#
# Limits, on purpose and worth knowing:
#   - EventBridge is regional. `call` sees calls to global services and to
#     this region; a call to a regional endpoint elsewhere is in CloudTrail
#     but not here. `origin` has no such gap: a sign-in has to go to the
#     region of the trust anchor.
#   - Both need a CloudTrail trail that logs management events in this
#     account. This module does not create one.
#   - During a rebuild the new sensor's address is added to `origin` in the
#     same apply that creates it, after the instance exists. A sensor that
#     signed in at once would be seconds ahead of that and set the alarm
#     off, so the first-boot script waits (modules/sensor-cloudinit,
#     first_sign_in_after_seconds).

locals {
  # arn:aws:iam::<account>:role/<name>  ->  arn:aws:sts::<account>:assumed-role/<name>/
  session_arn_prefix = "${replace(replace(var.role_arn, ":iam::", ":sts::"), ":role/", ":assumed-role/")}/"

  addresses = sort(distinct(var.sensor_addresses))

  # Patterns are encoded here so that both entries have the same type.
  all_rules = {
    call = {
      description = "The sensor role made an AWS management call. Sensors never do; treat it as stolen credentials."
      pattern = jsonencode({
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          userIdentity = { arn = [{ prefix = local.session_arn_prefix }] }
          # Only relevant if S3 data events are ever logged: these two are
          # the sensors' whole job.
          eventName = [{ "anything-but" = ["PutObject", "GetObject"] }]
        }
      })
    }
    origin = {
      description = "A sensor certificate was used to sign in from an address that is not a sensor."
      pattern = jsonencode({
        source        = ["aws.rolesanywhere"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource       = ["rolesanywhere.amazonaws.com"]
          eventName         = ["CreateSession"]
          requestParameters = { roleArn = [var.role_arn] }
          sourceIPAddress   = [{ "anything-but" = local.addresses }]
        }
      })
    }
  }

  rules = { for k, r in local.all_rules : k => r if k != "origin" || var.watch_origin }
}

resource "aws_cloudwatch_event_rule" "this" {
  for_each = local.rules

  name        = "${var.name_prefix}-sensor-credentials-${each.key}"
  description = each.value.description

  # Not plain ENABLED: that leaves out read-only calls (List*, Get*,
  # Describe*), which are exactly what somebody looking around makes.
  state         = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = each.value.pattern
}

resource "aws_cloudwatch_event_target" "alert" {
  for_each = local.rules

  rule      = aws_cloudwatch_event_rule.this[each.key].name
  target_id = "alerts"
  arn       = var.alerts_topic_arn

  # A line a person can read. The values are quoted from CloudTrail; the
  # user agent is whatever the caller sent and is left out.
  input_transformer {
    input_paths = {
      name   = "$.detail.eventName"
      source = "$.detail.eventSource"
      ip     = "$.detail.sourceIPAddress"
      time   = "$.detail.eventTime"
      region = "$.detail.awsRegion"
      error  = "$.detail.errorCode"
    }
    input_template = "\"Deckhead tripwire (${each.key}): ${each.value.description} Call: <name> on <source> in <region> at <time>, from <ip>, error code: <error>. Rebuild the sensors and read docs/runbooks/operations.md, 'A tripwire fired'.\""
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each = local.rules

  alarm_name        = "${var.name_prefix}-sensor-credentials-${each.key}"
  alarm_description = "${each.value.description} Stays in alarm for ${var.hold_hours}h after the last event."

  namespace   = "AWS/Events"
  metric_name = "MatchedEvents"
  dimensions  = { RuleName = aws_cloudwatch_event_rule.this[each.key].name }

  # One event in any of the last hold_hours hours keeps the alarm up. The
  # metric only exists while the rule matches something, so missing data is
  # the healthy state.
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = var.hold_hours
  datapoints_to_alarm = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = [var.alerts_topic_arn]
  ok_actions    = [var.alerts_topic_arn]
}
