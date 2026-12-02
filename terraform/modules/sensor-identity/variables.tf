variable "name_prefix" {
  description = "Prefix for the trust anchor, profile, role and policy names."
  type        = string
  default     = "deckhead"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,24}$", var.name_prefix))
    error_message = "name_prefix must be lowercase letters, digits and hyphens, 2 to 25 characters."
  }
}

variable "sensor_ids" {
  description = "Sensor ids to issue a client certificate for. Each id becomes a certificate CN and an S3 prefix component."
  type        = set(string)

  validation {
    condition     = alltrue([for id in var.sensor_ids : can(regex("^[a-z0-9]+(-[a-z0-9]+)+$", id)) && length(id) <= 32])
    error_message = "Sensor ids must look like <provider>-<region>-<nn>: lowercase [a-z0-9-], at most 32 characters."
  }
}

variable "sensor_cn_pattern" {
  description = "StringLike pattern the certificate CN must match before the role can be assumed. Must not be a bare wildcard."
  type        = string
  default     = "*-*-*"

  validation {
    condition     = can(regex("^[a-z0-9*?-]+$", var.sensor_cn_pattern)) && length(replace(replace(var.sensor_cn_pattern, "*", ""), "?", "")) >= 2
    error_message = "sensor_cn_pattern may contain only [a-z0-9-] plus * and ?, and needs at least two literal characters."
  }
}

variable "raw_bucket_name" {
  description = "Name of the raw log bucket sensors write to."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.raw_bucket_name))
    error_message = "raw_bucket_name must be a valid S3 bucket name, not an ARN."
  }
}

variable "artifacts_bucket_name" {
  description = "Name of the artifacts bucket sensors read their bundle from."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.artifacts_bucket_name))
    error_message = "artifacts_bucket_name must be a valid S3 bucket name, not an ARN."
  }
}

variable "ca_validity_hours" {
  description = "Lifetime of the private CA certificate. Replacing the CA replaces every sensor certificate."
  type        = number
  default     = 87600

  validation {
    condition     = var.ca_validity_hours >= 8760
    error_message = "ca_validity_hours must be at least one year."
  }
}

variable "cert_validity_hours" {
  description = "Lifetime of each sensor certificate."
  type        = number
  default     = 2160

  validation {
    condition     = var.cert_validity_hours >= 48 && var.cert_validity_hours <= 9528
    error_message = "cert_validity_hours must be between 48 and 9528 (397 days)."
  }
}

variable "cert_early_renewal_hours" {
  description = "A certificate this close to expiry is reissued by the next apply, which also replaces its sensor."
  type        = number
  default     = 720

  validation {
    condition     = var.cert_early_renewal_hours >= 24
    error_message = "cert_early_renewal_hours must be at least 24."
  }
}

variable "session_duration_seconds" {
  description = "Lifetime of the temporary credentials Roles Anywhere hands to a sensor."
  type        = number
  default     = 3600

  validation {
    condition     = var.session_duration_seconds >= 900 && var.session_duration_seconds <= 3600
    error_message = "session_duration_seconds must be between 900 and 3600."
  }
}
