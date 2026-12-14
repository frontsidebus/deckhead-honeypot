variable "region" {
  description = "AWS region for Roles Anywhere and the bundle upload. It does not decide where AWS sensors run: each names its own region in sensors."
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
  description = "Sensors keyed by sensor id (<provider>-<region>-<nn>). provider is digitalocean, linode or aws, and the id starts with do-, li- or aws-. region is that provider's own name for it (nyc3, us-east, us-east-1); AWS sensors may be in any regions enabled for the account, and the CI role must have been given each one (sensor_regions in terraform/bootstrap). size is the droplet size slug, Linode plan or EC2 instance type and may be left out: a DigitalOcean sensor then gets the cheapest size with about 2 GB that its region offers when the droplet is created, a Linode sensor the smallest shared plan with 2 GB (g6-standard-1), an AWS sensor t3.small. An EC2 instance type has to be x86-64. Either way a running sensor keeps the size it has. reserved_ip keeps the sensor's address across rebuilds (on AWS an Elastic IP); on Linode and AWS that costs a few dark minutes per rebuild, because the old instance has to release the address before the new one can be created with it."
  type = map(object({
    provider    = string
    region      = string
    size        = optional(string)
    persona     = optional(string, "default")
    reserved_ip = optional(bool, false)
  }))
  default = {}

  validation {
    condition     = alltrue([for id, s in var.sensors : can(regex("^[a-z0-9]+-[a-z0-9]+(-[a-z0-9]+)*-[0-9]{2}$", id)) && length(id) <= 32])
    error_message = "Sensor ids must be <provider>-<region>-<nn>: lowercase [a-z0-9-], ending in two digits, at most 32 characters."
  }

  validation {
    condition     = alltrue([for id, s in var.sensors : s.provider != "linode" || length(id) <= 23])
    error_message = "A Linode sensor id can be at most 23 characters: its firewall is labelled deckhead-<sensor id>, and Linode limits that label to 32."
  }

  validation {
    condition     = alltrue([for id, s in var.sensors : contains(["digitalocean", "linode", "aws"], s.provider)])
    error_message = "sensors[*].provider must be digitalocean, linode or aws."
  }

  validation {
    condition = alltrue([for id, s in var.sensors :
      startswith(id, lookup({ digitalocean = "do-", linode = "li-", aws = "aws-" }, s.provider, "?"))
    ])
    error_message = "Sensor ids start with do- for digitalocean, li- for linode and aws- for aws."
  }

  # Said here as well as in the module, because here the message can name the
  # variable the operator edits.
  validation {
    condition     = alltrue([for id, s in var.sensors : s.provider != "aws" || can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", s.region))])
    error_message = "The region of an aws sensor must be an AWS region name such as us-east-1 (not an availability zone)."
  }

  validation {
    condition     = alltrue([for id, s in var.sensors : s.provider != "aws" || s.size == null || !can(regex("^([a-z]+[0-9]+[a-z]*g[a-z]*|a1)\\.", s.size))])
    error_message = "The size of an aws sensor must be an x86-64 instance type. Arm (Graviton) types such as t4g.small cannot run the sensor's x86-64 binaries."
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
  description = "Lifetime of sensor certificates. Apply at least once every cert_early_renewal_hours (30 days by default) or a certificate can expire and its sensor loses S3 access."
  type        = number
  default     = 2160
}

variable "cert_early_renewal_hours" {
  description = "Certificates this close to expiry are reissued on apply, replacing their sensors."
  type        = number
  default     = 720
}

variable "rebuild_every_days" {
  description = "Replace every sensor with a fresh one when its last scheduled rebuild is about this many days old. The apply has to run for that to happen: the deploy workflow's weekly run does it. 0 turns the schedule off (and, the first time, rebuilds once more)."
  type        = number
  default     = 7

  validation {
    condition     = var.rebuild_every_days == 0 || (var.rebuild_every_days >= 1 && var.rebuild_every_days == floor(var.rebuild_every_days))
    error_message = "rebuild_every_days must be 0 or a whole number of days."
  }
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

variable "sensor_first_sign_in_after_seconds" {
  description = "How long a new sensor has to have been up before it signs in to AWS for the first time. It gives the apply time to add the sensor's address to the origin tripwire, which it can only do once the instance exists; a sign-in before that is reported as a stolen certificate. Raise it if a rebuild still sets the alarm off (a fleet large enough that Terraform creates it in several rounds). Changing it changes user data and replaces every sensor."
  type        = number
  default     = 120

  validation {
    condition     = var.sensor_first_sign_in_after_seconds >= 0 && var.sensor_first_sign_in_after_seconds <= 900 && var.sensor_first_sign_in_after_seconds == floor(var.sensor_first_sign_in_after_seconds)
    error_message = "sensor_first_sign_in_after_seconds must be a whole number of seconds from 0 to 900."
  }
}

variable "digitalocean_ssh_key_ids" {
  description = "DigitalOcean SSH key ids to register on droplets, which stops DigitalOcean emailing a root password. They grant no access: sshd is masked unless admin SSH is configured."
  type        = list(string)
  default     = []
}

variable "aws_sensor_vpc_cidr" {
  description = "IPv4 range of the VPC that AWS sensors are put in, one VPC per region that has a sensor. It is separate from the mgmt node's VPC and routed nowhere, so the same range serves every region. Must be inside 10.0.0.0/8. Changing it replaces the VPC and every AWS sensor."
  type        = string
  default     = "10.90.0.0/24"
}

variable "bundle_python" {
  description = "Python 3 interpreter used to build the sensor bundle."
  type        = string
  default     = "python3"
}
