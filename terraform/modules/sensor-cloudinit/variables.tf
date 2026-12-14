variable "sensor_id" {
  description = "Sensor id (<provider>-<region>-<nn>). Also the certificate CN."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]+(-[a-z0-9]+)+$", var.sensor_id)) && length(var.sensor_id) <= 32
    error_message = "sensor_id must be lowercase [a-z0-9-], at most 32 characters."
  }
}

variable "sensor_provider" {
  description = "Cloud the sensor runs in."
  type        = string

  validation {
    condition     = contains(["digitalocean", "linode", "aws"], var.sensor_provider)
    error_message = "sensor_provider must be digitalocean, linode or aws."
  }
}

variable "aws_region" {
  description = "AWS region of the buckets and of Roles Anywhere."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.aws_region))
    error_message = "aws_region must be an AWS region name."
  }
}

variable "raw_bucket" {
  description = "Raw log bucket name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.raw_bucket))
    error_message = "raw_bucket must be a bucket name."
  }
}

variable "artifacts_bucket" {
  description = "Artifacts bucket name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.artifacts_bucket))
    error_message = "artifacts_bucket must be a bucket name without dots (it is used as a TLS host name)."
  }
}

variable "bundle_key" {
  description = "Object key of the sensor bundle in the artifacts bucket."
  type        = string

  validation {
    condition     = can(regex("^sensor/bundle-[0-9a-f]{64}\\.zip$", var.bundle_key))
    error_message = "bundle_key must be sensor/bundle-<sha256>.zip."
  }
}

variable "bundle_sha256" {
  description = "Hex sha256 of the sensor bundle. The sensor refuses to unpack anything else."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.bundle_sha256))
    error_message = "bundle_sha256 must be 64 lowercase hex characters."
  }
}

variable "trust_anchor_arn" {
  description = "Roles Anywhere trust anchor ARN."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z-]+:rolesanywhere:[a-z0-9-]+:[0-9]{12}:trust-anchor/[A-Za-z0-9-]+$", var.trust_anchor_arn))
    error_message = "trust_anchor_arn must be a Roles Anywhere trust anchor ARN."
  }
}

variable "profile_arn" {
  description = "Roles Anywhere profile ARN."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z-]+:rolesanywhere:[a-z0-9-]+:[0-9]{12}:profile/[A-Za-z0-9-]+$", var.profile_arn))
    error_message = "profile_arn must be a Roles Anywhere profile ARN."
  }
}

variable "role_arn" {
  description = "ARN of the sensor role."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z-]+:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.role_arn))
    error_message = "role_arn must be an IAM role ARN."
  }
}

variable "bait_seed" {
  description = "Fleet-wide bait seed. Written to sensor.env, so it is part of user_data."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_+/=-]{16,128}$", var.bait_seed))
    error_message = "bait_seed must be 16 to 128 characters of [A-Za-z0-9_+/=-] so it survives an env file unquoted."
  }
}

variable "persona" {
  description = "Decoy persona name."
  type        = string
  default     = "default"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9_-]{0,31}$", var.persona))
    error_message = "persona must be lowercase [a-z0-9_-], at most 32 characters."
  }
}

variable "admin_ssh_port" {
  description = "Port for the real sshd, or null for no admin SSH at all (the default: sshd is masked)."
  type        = number
  default     = null

  validation {
    condition = var.admin_ssh_port == null ? true : (
      var.admin_ssh_port >= 1024 && var.admin_ssh_port <= 65535 &&
      !contains([2375, 3000, 8000, 8080, 8787, 8888, 11434], var.admin_ssh_port)
    )
    error_message = "admin_ssh_port must be an unprivileged port that is not a honeypot port."
  }
}

variable "admin_ssh_public_keys" {
  description = "OpenSSH public keys for the admin user. Only used when admin_ssh_port is set."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for k in var.admin_ssh_public_keys : can(regex("^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$", k))])
    error_message = "admin_ssh_public_keys must be single-line ed25519 or ECDSA OpenSSH public keys."
  }
}

variable "certificate_pem" {
  description = "The sensor's client certificate."
  type        = string

  validation {
    condition     = startswith(var.certificate_pem, "-----BEGIN CERTIFICATE-----")
    error_message = "certificate_pem must be a PEM certificate."
  }
}

variable "private_key_pem" {
  description = "The sensor's private key, unencrypted PEM."
  type        = string
  sensitive   = true
}

variable "signing_helper_version" {
  description = "aws_signing_helper release to install (https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html)."
  type        = string
  nullable    = false
  default     = "1.8.6"

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.signing_helper_version))
    error_message = "signing_helper_version must be MAJOR.MINOR.PATCH."
  }
}

variable "signing_helper_sha256" {
  description = "sha256 of the X86_64/Linux/Amzn2023 aws_signing_helper binary for signing_helper_version."
  type        = string
  nullable    = false
  default     = "3553fdc515e5682541a9ebdd37031ec7f461169aa13ccbb6fbd5b7259644113d"

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.signing_helper_sha256))
    error_message = "signing_helper_sha256 must be 64 lowercase hex characters."
  }
}

variable "first_sign_in_after_seconds" {
  description = "A new sensor makes its first Roles Anywhere sign-in only once it has been up this long. The apply that creates a sensor adds its address to the origin tripwire after the instance exists (on DigitalOcean after the reserved IPs are assigned as well, about 15 s), and a sign-in before that raises the alarm. 0 turns the wait off."
  type        = number
  nullable    = false
  default     = 120

  validation {
    condition     = var.first_sign_in_after_seconds >= 0 && var.first_sign_in_after_seconds <= 900 && var.first_sign_in_after_seconds == floor(var.first_sign_in_after_seconds)
    error_message = "first_sign_in_after_seconds must be a whole number of seconds from 0 to 900."
  }
}

variable "max_user_data_bytes" {
  description = "Upper bound on the rendered user_data. Linode rejects metadata user data over 16 KiB, and so does EC2."
  type        = number
  default     = 12000

  validation {
    condition     = var.max_user_data_bytes <= 16000
    error_message = "max_user_data_bytes must not exceed 16000."
  }
}
