variable "region" {
  description = "AWS region for Roles Anywhere and the bundle upload."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "region must be an AWS region name."
  }
}

variable "core_state_bucket" {
  description = "S3 bucket holding the core stack's state."
  type        = string
}

variable "core_state_key" {
  description = "Object key of the core stack's state."
  type        = string
  default     = "core/terraform.tfstate"
}

variable "core_state_region" {
  description = "Region of the state bucket."
  type        = string
  default     = "us-east-1"
}

variable "sensors" {
  description = "Sensors keyed by sensor id (<provider>-<region>-<nn>). provider is digitalocean or linode. size is the droplet size slug or Linode type. Leave it out for a DigitalOcean sensor to get the cheapest size with about 2 GB that its region offers when the droplet is created; a running sensor keeps the size it has. Linode sensors must set it."
  type = map(object({
    provider    = string
    region      = string
    size        = optional(string)
    persona     = optional(string, "default")
    reserved_ip = optional(bool, false)
  }))
  default = {}

  validation {
    condition     = alltrue([for id, s in var.sensors : s.provider != "linode" || s.size != null])
    error_message = "Linode sensors must set size (a Linode type such as g6-standard-1)."
  }

  validation {
    condition     = alltrue([for id, s in var.sensors : can(regex("^[a-z0-9]+-[a-z0-9]+(-[a-z0-9]+)*-[0-9]{2}$", id)) && length(id) <= 32])
    error_message = "Sensor ids must be <provider>-<region>-<nn>: lowercase [a-z0-9-], ending in two digits, at most 32 characters."
  }

  validation {
    condition     = alltrue([for id, s in var.sensors : contains(["digitalocean", "linode"], s.provider)])
    error_message = "sensors[*].provider must be digitalocean or linode."
  }

  validation {
    condition = alltrue([for id, s in var.sensors :
      startswith(id, s.provider == "digitalocean" ? "do-" : "li-")
    ])
    error_message = "Sensor ids start with do- for digitalocean and li- for linode."
  }
}

variable "admin_cidrs" {
  description = "IPv4 CIDRs allowed to reach the real sshd. Empty (the default) means sensors have no admin ingress and sshd is masked."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.admin_cidrs : can(cidrhost(c, 0)) && !strcontains(c, ":") && tonumber(split("/", c)[1]) >= 8])
    error_message = "admin_cidrs must be IPv4 CIDRs no wider than /8."
  }
}

variable "admin_ssh_port" {
  description = "Port for the real sshd when admin_cidrs is non-empty."
  type        = number
  default     = 22222

  validation {
    condition     = var.admin_ssh_port >= 1024 && var.admin_ssh_port <= 65535 && !contains([2375, 3000, 8000, 8080, 8787, 8888, 11434], var.admin_ssh_port)
    error_message = "admin_ssh_port must be an unprivileged port that is not a honeypot port."
  }
}

variable "admin_ssh_public_keys" {
  description = "OpenSSH public keys for the deckadmin user. Required when admin_cidrs is non-empty."
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.admin_cidrs) == 0 || length(var.admin_ssh_public_keys) > 0
    error_message = "admin_cidrs is set but admin_ssh_public_keys is empty: sshd would be reachable with no way to log in."
  }
}

variable "sensor_cn_pattern" {
  description = "StringLike pattern a certificate CN must match to assume the sensor role."
  type        = string
  default     = "*-*-*"
}

variable "cert_validity_hours" {
  description = "Lifetime of sensor certificates. Apply at least once inside every (validity - early renewal) window or sensors lose S3 access."
  type        = number
  default     = 2160
}

variable "cert_early_renewal_hours" {
  description = "Certificates this close to expiry are reissued on apply, replacing their sensors."
  type        = number
  default     = 720
}

variable "signing_helper_version" {
  description = "aws_signing_helper release installed on sensors. Null keeps the module default."
  type        = string
  default     = null
}

variable "signing_helper_sha256" {
  description = "sha256 of that release's X86_64 Linux binary. Null keeps the module default."
  type        = string
  default     = null
}

variable "digitalocean_ssh_key_ids" {
  description = "DigitalOcean SSH key ids to register on droplets, which stops DigitalOcean emailing a root password. They grant no access: sshd is masked unless admin SSH is configured."
  type        = list(string)
  default     = []
}

variable "bundle_python" {
  description = "Python 3 interpreter used to build the sensor bundle."
  type        = string
  default     = "python3"
}
