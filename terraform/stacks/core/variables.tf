variable "region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "us-east-1"
}

# ------------------------------------------------------------------------- names
variable "zone" {
  description = "DNS zone the public hostnames live in. No default: the real zone must only ever come from terraform.tfvars or CI variables."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.zone))
    error_message = "zone must be a lowercase DNS name without a trailing dot, e.g. example.test."
  }
}

variable "console_label" {
  description = "Host label of the console within the zone (console is served at <console_label>.<zone>)."
  type        = string
  default     = "deckhead"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.console_label))
    error_message = "console_label must be a single lowercase DNS label."
  }
}

variable "grafana_label" {
  description = "Host label of Grafana within the zone."
  type        = string
  default     = "deckhead-grafana"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.grafana_label))
    error_message = "grafana_label must be a single lowercase DNS label."
  }
}

variable "id_host" {
  description = "Full hostname of the existing Pocket ID issuer, e.g. id.example.test. It is not hosted by this stack."
  type        = string
}

variable "letsencrypt_email" {
  description = "Contact address for the Let's Encrypt account on the mgmt node."
  type        = string
}

variable "console_group" {
  description = "Pocket ID group allowed into the console."
  type        = string
  default     = "deckhead-console"
}

variable "grafana_group" {
  description = "Pocket ID group allowed into Grafana."
  type        = string
  default     = "deckhead-grafana"
}

variable "sensor_ids" {
  description = "Ids of the sensors in the fleet stack (<provider>-<region>-<nn>). The console uses them to resolve bait tokens. Keep in step with the fleet stack."
  type        = list(string)
  default     = []
}

# ----------------------------------------------------------------------- logging
variable "raw_lock_days" {
  description = "Object Lock (GOVERNANCE) retention applied to every raw object, in days."
  type        = number
  default     = 30
}

variable "raw_retention_days" {
  description = "Days after which raw objects expire."
  type        = number
  default     = 365
}

variable "raw_size_alarm_gb" {
  description = "Alarm when the raw bucket's STANDARD storage exceeds this many GiB."
  type        = number
  default     = 50
}

variable "alarm_email" {
  description = "Email address for pipeline alarms. Null or empty creates the topic with no subscription."
  type        = string
  default     = null
}

variable "silence_alarm_hours" {
  description = "Hours without any new object of a log type, from the whole fleet, before its alarm fires, keyed by log type. Null keeps the module default (cowrie 3, decoy 12, suricata 3); {} turns the alarms off."
  type        = map(number)
  default     = null
}

# -------------------------------------------------------------------------- mgmt
variable "instance_type" {
  description = "EC2 instance type of the mgmt node (x86_64)."
  type        = string
  default     = "t3.medium"
}

variable "data_volume_gb" {
  description = "Size in GiB of the mgmt node's persistent data volume."
  type        = number
  default     = 40
}

variable "web_ingress_cidrs" {
  description = "IPv4 CIDRs allowed to reach the mgmt node on 80 and 443. Let's Encrypt http-01 needs 80 open to the internet."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "enable_flow_logs" {
  description = "Record VPC flow logs for the mgmt VPC."
  type        = bool
  default     = true
}

# --------------------------------------------------------------------------- dns
variable "cloudflare_zone_id" {
  description = "Cloudflare zone id for var.zone. When set, the console and grafana A records are managed here and CLOUDFLARE_API_TOKEN must be in the environment. Null leaves DNS to be created by hand from the dns_records output."
  type        = string
  default     = null
}

# ------------------------------------------------------------------------ bundle
variable "bundle_source_root" {
  description = "Directory containing mgmt/, apps/console/, lib/ and detections/. Null means the repository root. Only tests should need to set this."
  type        = string
  default     = null
}
