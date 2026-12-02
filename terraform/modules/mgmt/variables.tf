variable "name" {
  description = "Name for the instance, its role, VPC and related resources. Must keep the `deckhead-` prefix: the CI apply role is scoped to it."
  type        = string
  default     = "deckhead-mgmt"

  validation {
    condition     = can(regex("^deckhead-[a-z0-9-]{1,23}$", var.name))
    error_message = "name must be deckhead-<suffix>, lowercase letters, digits and hyphens, at most 32 chars."
  }
}

# ----------------------------------------------------------------------- network
variable "vpc_cidr" {
  description = "CIDR of the dedicated mgmt VPC. A single public subnet uses all of it."
  type        = string
  default     = "10.87.0.0/24"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 2)) && tonumber(split("/", var.vpc_cidr)[1]) <= 28
    error_message = "vpc_cidr must be a valid IPv4 CIDR no smaller than /28."
  }
}

variable "availability_zone" {
  description = "Availability zone for the subnet, instance and data volume. Null picks the first available zone. Changing it later replaces the data volume."
  type        = string
  default     = null
}

variable "web_ingress_cidrs" {
  description = "IPv4 CIDRs allowed to reach nginx on 80 and 443."
  type        = list(string)
  # Open by default: Let's Encrypt http-01 validation comes from unpublished
  # addresses and needs port 80 reachable, and every app behind nginx
  # requires an OIDC login. Narrowing this breaks certificate issuance and
  # renewal unless 80 stays open.
  default = ["0.0.0.0/0"]

  validation {
    condition     = length(var.web_ingress_cidrs) > 0 && alltrue([for c in var.web_ingress_cidrs : can(cidrhost(c, 0))])
    error_message = "web_ingress_cidrs must be a non-empty list of IPv4 CIDRs."
  }
}

variable "enable_flow_logs" {
  description = "Record VPC flow logs to CloudWatch Logs, to confirm the node only talks to what is expected."
  type        = bool
  default     = true
}

variable "flow_log_retention_days" {
  description = "Retention for the VPC flow log group."
  type        = number
  default     = 30
}

# ---------------------------------------------------------------------- instance
variable "instance_type" {
  description = "EC2 instance type. Must be x86_64 (the AMI and the pinned AWS CLI build are amd64)."
  type        = string
  default     = "t3.medium"
}

variable "root_volume_gb" {
  description = "Root volume size in GiB (OS, Docker images)."
  type        = number
  default     = 30

  validation {
    condition     = var.root_volume_gb >= 16
    error_message = "root_volume_gb must be at least 16."
  }
}

variable "data_volume_gb" {
  description = "Size in GiB of the persistent data volume mounted at /var/lib/deckhead (letsencrypt, grafana, quickwit cache)."
  type        = number
  default     = 40

  validation {
    condition     = var.data_volume_gb >= 10
    error_message = "data_volume_gb must be at least 10."
  }
}

variable "awscli_version" {
  description = "AWS CLI v2 version installed on the node."
  type        = string
  default     = "2.42.1"

  validation {
    condition     = can(regex("^2\\.[0-9]+\\.[0-9]+$", var.awscli_version))
    error_message = "awscli_version must be a 2.x.y version."
  }
}

variable "awscli_sha256" {
  description = "sha256 of awscli-exe-linux-x86_64-<awscli_version>.zip. Change together with awscli_version."
  type        = string
  default     = "ff2631c32c5db291b099600f404bc493454ec66c125ff4604625da90480c1f47"

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.awscli_sha256))
    error_message = "awscli_sha256 must be 64 lowercase hex characters."
  }
}

# ------------------------------------------------------------------ data sources
variable "raw_bucket_name" {
  description = "Raw event bucket Quickwit reads from."
  type        = string
}

variable "index_bucket_name" {
  description = "Bucket holding the Quickwit index and metastore."
  type        = string
}

variable "artifacts_bucket_name" {
  description = "Bucket holding the mgmt bundle under mgmt/."
  type        = string
}

variable "queue_urls" {
  description = "Ingest queue URLs keyed by log type (cowrie, decoy, suricata)."
  type        = map(string)

  validation {
    condition     = toset(keys(var.queue_urls)) == toset(["cowrie", "decoy", "suricata"])
    error_message = "queue_urls must have exactly the keys cowrie, decoy and suricata."
  }
}

variable "queue_arns" {
  description = "Ingest queue ARNs keyed by log type (cowrie, decoy, suricata)."
  type        = map(string)

  validation {
    condition     = toset(keys(var.queue_arns)) == toset(["cowrie", "decoy", "suricata"])
    error_message = "queue_arns must have exactly the keys cowrie, decoy and suricata."
  }
}

# ---------------------------------------------------------------- mgmt.env values
# These are written verbatim into /etc/deckhead/mgmt.env, which is both
# sourced by shell and usable as a Docker env file, so every value is limited
# to characters that need no quoting in either.
variable "console_host" {
  description = "Public hostname of the console (CONSOLE_HOST)."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.console_host))
    error_message = "console_host must be a lowercase fully qualified hostname."
  }
}

variable "grafana_host" {
  description = "Public hostname of Grafana (GRAFANA_HOST)."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.grafana_host))
    error_message = "grafana_host must be a lowercase fully qualified hostname."
  }
}

variable "id_host" {
  description = "Hostname of the existing Pocket ID issuer (ID_HOST). Not hosted on this node; no DNS record is produced for it."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.id_host))
    error_message = "id_host must be a lowercase fully qualified hostname."
  }
}

variable "letsencrypt_email" {
  description = "Contact address for the Let's Encrypt account (LETSENCRYPT_EMAIL)."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$", var.letsencrypt_email))
    error_message = "letsencrypt_email must be an email address."
  }
}

variable "console_group" {
  description = "Pocket ID group allowed into the console (CONSOLE_GROUP)."
  type        = string
  default     = "deckhead-console"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]{1,64}$", var.console_group))
    error_message = "console_group may contain letters, digits, dot, underscore and hyphen."
  }
}

variable "grafana_group" {
  description = "Pocket ID group allowed into Grafana (GRAFANA_GROUP)."
  type        = string
  default     = "deckhead-grafana"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]{1,64}$", var.grafana_group))
    error_message = "grafana_group may contain letters, digits, dot, underscore and hyphen."
  }
}

variable "sensor_ids" {
  description = "Ids of the sensors in the fleet (SENSOR_IDS, comma-separated). The console needs them to resolve bait tokens."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for s in var.sensor_ids : can(regex("^[a-z0-9][a-z0-9-]{0,31}$", s))])
    error_message = "Each sensor id must be lowercase [a-z0-9-], at most 32 chars."
  }

  validation {
    condition     = length(distinct(var.sensor_ids)) == length(var.sensor_ids)
    error_message = "sensor_ids must be unique."
  }
}
