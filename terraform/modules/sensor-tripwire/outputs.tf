output "alarm_names" {
  description = "Tripwire alarms by kind (call, origin)."
  value       = { for k, a in aws_cloudwatch_metric_alarm.this : k => a.alarm_name }
}

output "event_patterns" {
  description = "The EventBridge pattern of each tripwire, as JSON."
  value       = { for k, r in aws_cloudwatch_event_rule.this : k => r.event_pattern }
}
