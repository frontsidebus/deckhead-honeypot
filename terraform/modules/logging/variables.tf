variable "name_prefix" {
  description = "Prefix for bucket, queue, topic and alarm names."
  type        = string
  default     = "deckhead"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,20}$", var.name_prefix))
    error_message = "name_prefix must be 3-21 chars of lowercase letters, digits and hyphens, starting with a letter."
  }
}

# ------------------------------------------------------------------- raw bucket
variable "raw_lock_days" {
  description = "Default Object Lock (GOVERNANCE) retention on every raw object, in days. Within this window a version cannot be deleted without s3:BypassGovernanceRetention."
  type        = number
  default     = 30

  validation {
    condition     = var.raw_lock_days >= 1 && var.raw_lock_days <= 3650 && floor(var.raw_lock_days) == var.raw_lock_days
    error_message = "raw_lock_days must be a whole number between 1 and 3650."
  }
}

variable "raw_retention_days" {
  description = "Days after which a raw object is expired (the current version becomes noncurrent and is removed once its lock has passed)."
  type        = number
  default     = 365

  validation {
    condition     = var.raw_retention_days > 30 && floor(var.raw_retention_days) == var.raw_retention_days
    error_message = "raw_retention_days must be a whole number greater than 30 (objects move to STANDARD_IA at day 30)."
  }
}

variable "access_log_retention_days" {
  description = "Days to keep S3 server access logs."
  type        = number
  default     = 90

  validation {
    condition     = var.access_log_retention_days >= 1
    error_message = "access_log_retention_days must be at least 1."
  }
}

# ----------------------------------------------------------------- other buckets
variable "index_versioning" {
  description = "Version the Quickwit index bucket. Off by default: Quickwit rewrites and deletes splits constantly, and the index can be rebuilt from the raw bucket."
  type        = bool
  default     = false
}

variable "artifacts_noncurrent_version_days" {
  description = "Days to keep superseded versions of bundle objects."
  type        = number
  default     = 90

  validation {
    condition     = var.artifacts_noncurrent_version_days >= 1
    error_message = "artifacts_noncurrent_version_days must be at least 1."
  }
}

# ------------------------------------------------------------------------ queues
variable "queue_visibility_timeout_seconds" {
  description = "SQS visibility timeout for the ingest queues. Must exceed the time Quickwit needs to index one object."
  type        = number
  default     = 300

  validation {
    condition     = var.queue_visibility_timeout_seconds >= 30 && var.queue_visibility_timeout_seconds <= 43200
    error_message = "queue_visibility_timeout_seconds must be between 30 and 43200."
  }
}

variable "queue_max_receive_count" {
  description = "Deliveries of one notification before it is moved to the dead-letter queue."
  type        = number
  default     = 5

  validation {
    condition     = var.queue_max_receive_count >= 1 && var.queue_max_receive_count <= 1000
    error_message = "queue_max_receive_count must be between 1 and 1000."
  }
}

# ------------------------------------------------------------------------ alarms
variable "alarm_email" {
  description = "Email address subscribed to the alerts topic. Null or an empty string (an unset CI secret) creates the topic without a subscription. The address must confirm the subscription by hand."
  type        = string
  default     = null

  validation {
    condition     = var.alarm_email == null || var.alarm_email == "" || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alarm_email))
    error_message = "alarm_email must be an email address, or null or empty for no subscription."
  }
}

variable "raw_size_alarm_gb" {
  description = "Alarm when the raw bucket's STANDARD storage exceeds this many GiB (junk flooding)."
  type        = number
  default     = 50

  validation {
    condition     = var.raw_size_alarm_gb > 0
    error_message = "raw_size_alarm_gb must be positive."
  }
}

variable "queue_age_alarm_seconds" {
  description = "Alarm when the oldest notification in an ingest queue is older than this (ingestion stuck)."
  type        = number
  default     = 3600

  validation {
    condition     = var.queue_age_alarm_seconds >= 300
    error_message = "queue_age_alarm_seconds must be at least 300."
  }
}

variable "silence_alarm_hours" {
  description = "Alarm when no object of a log type has reached the raw bucket from any sensor for this many hours, keyed by log type. Cowrie and Suricata are never quiet for long on a public address; the decoy can be. A log type left out gets no alarm."
  type        = map(number)
  nullable    = false
  default = {
    cowrie   = 3
    decoy    = 12
    suricata = 3
  }

  validation {
    condition     = alltrue([for t, h in var.silence_alarm_hours : contains(["cowrie", "decoy", "suricata"], t)])
    error_message = "silence_alarm_hours keys must be log types: cowrie, decoy or suricata."
  }

  validation {
    condition     = alltrue([for t, h in var.silence_alarm_hours : h >= 1 && h <= 168 && floor(h) == h])
    error_message = "silence_alarm_hours values must be whole hours between 1 and 168 (CloudWatch evaluates at most seven days)."
  }
}
