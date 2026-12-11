variable "name_prefix" {
  description = "Prefix of every name here. The CI roles may only manage rules and alarms that start with it."
  type        = string
  default     = "deckhead"
}

variable "role_arn" {
  description = "ARN of the role sensors assume through IAM Roles Anywhere."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z-]+:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", var.role_arn))
    error_message = "role_arn must be an IAM role ARN without a path."
  }
}

variable "sensor_addresses" {
  description = "Public addresses the sensors sign in from: each instance's own address, not a reserved one. A sign-in from anywhere else raises the origin alarm."
  type        = list(string)
}

variable "watch_origin" {
  description = "Create the origin tripwire. Set it from something known at plan time (are there any sensors?): the addresses themselves are unknown while a sensor is being created, and the set of rules cannot depend on them."
  type        = bool
  default     = true
}

variable "alerts_topic_arn" {
  description = "SNS topic that receives the matched event and the alarm state changes. Its policy must let EventBridge rules named <name_prefix>-* publish."
  type        = string
}

variable "hold_hours" {
  description = "How long an alarm stays in ALARM after the last matching event, so that it is still showing when somebody looks."
  type        = number
  default     = 24

  validation {
    condition     = var.hold_hours >= 1 && var.hold_hours <= 168 && var.hold_hours == floor(var.hold_hours)
    error_message = "hold_hours must be a whole number from 1 to 168."
  }
}
