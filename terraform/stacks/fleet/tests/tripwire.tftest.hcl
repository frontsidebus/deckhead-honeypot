# sensor-tripwire: two rules that match what a healthy sensor never does, and
# an alarm on each that holds its state long enough to be seen.

mock_provider "aws" {}

variables {
  role_arn         = "arn:aws:iam::000000000000:role/deckhead-sensor"
  alerts_topic_arn = "arn:aws:sns:us-east-1:000000000000:deckhead-alerts"
  sensor_addresses = ["192.0.2.12", "192.0.2.11", "192.0.2.11"]
}

run "two_tripwires" {
  command = plan

  module {
    source = "../../modules/sensor-tripwire"
  }

  assert {
    condition     = sort(keys(aws_cloudwatch_event_rule.this)) == tolist(["call", "origin"])
    error_message = "With sensors there is a rule for calls and a rule for sign-in origin."
  }

  assert {
    condition = alltrue([
      for k, r in aws_cloudwatch_event_rule.this :
      r.state == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" && startswith(r.name, "deckhead-sensor-credentials-")
    ])
    error_message = "Rules must see read-only management calls too, and be named so that the CI roles may manage them."
  }

  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.this["call"].event_pattern).detail.userIdentity.arn == [{ prefix = "arn:aws:sts::000000000000:assumed-role/deckhead-sensor/" }]
    error_message = "The call rule matches sessions of the sensor role and of no role whose name merely starts the same."
  }

  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.this["origin"].event_pattern).detail.sourceIPAddress == [{ "anything-but" = ["192.0.2.11", "192.0.2.12"] }]
    error_message = "The origin rule lists every sensor address once, sorted."
  }

  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.this["origin"].event_pattern).detail.requestParameters.roleArn == ["arn:aws:iam::000000000000:role/deckhead-sensor"]
    error_message = "The origin rule is about sign-ins for the sensor role only."
  }

  assert {
    condition = alltrue([
      for k, a in aws_cloudwatch_metric_alarm.this :
      a.namespace == "AWS/Events" && a.metric_name == "MatchedEvents" && a.dimensions.RuleName == "deckhead-sensor-credentials-${k}" &&
      a.threshold == 0 && a.comparison_operator == "GreaterThanThreshold" && a.treat_missing_data == "notBreaching" &&
      a.period == 3600 && a.evaluation_periods == 24 && a.datapoints_to_alarm == 1 &&
      a.alarm_actions == toset(["arn:aws:sns:us-east-1:000000000000:deckhead-alerts"])
    ])
    error_message = "One matched event raises the alarm, it stays up for a day, and no data means healthy."
  }

  assert {
    condition = alltrue([
      for k, t in aws_cloudwatch_event_target.alert :
      t.arn == "arn:aws:sns:us-east-1:000000000000:deckhead-alerts" && can(jsondecode(t.input_transformer[0].input_template)) &&
      !contains(keys(t.input_transformer[0].input_paths), "agent")
    ])
    error_message = "The matched call goes to the alerts topic as one JSON string, without the caller's user agent."
  }
}

run "no_sensors_no_origin_rule" {
  command = plan

  module {
    source = "../../modules/sensor-tripwire"
  }

  variables {
    sensor_addresses = []
    watch_origin     = false
  }

  assert {
    condition     = sort(keys(aws_cloudwatch_event_rule.this)) == tolist(["call"])
    error_message = "Without sensors there is nothing to compare a sign-in with."
  }
}

run "a_role_with_a_path_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-tripwire"
  }

  variables {
    role_arn = "arn:aws:iam::000000000000:role/path/deckhead-sensor"
  }

  expect_failures = [var.role_arn]
}
