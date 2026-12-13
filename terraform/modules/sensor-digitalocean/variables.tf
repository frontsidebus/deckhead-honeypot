variable "sensor_id" {
  description = "Sensor id (<provider>-<region>-<nn>). Used as the instance name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]+(-[a-z0-9]+)+$", var.sensor_id)) && length(var.sensor_id) <= 32
    error_message = "sensor_id must be lowercase [a-z0-9-], at most 32 characters."
  }
}

variable "user_data" {
  description = "cloud-config from the sensor-cloudinit module."
  type        = string
  sensitive   = true
}

variable "honeypot_tcp_ports" {
  description = "TCP ports open to the internet. Contract section 7; change both together."
  type        = list(number)
  default     = [22, 23, 80, 443, 2375, 3000, 8000, 8080, 8787, 8888, 11434]

  validation {
    condition     = length(var.honeypot_tcp_ports) > 0 && alltrue([for p in var.honeypot_tcp_ports : p >= 1 && p <= 65535 && floor(p) == p])
    error_message = "honeypot_tcp_ports must be a non-empty list of TCP port numbers."
  }
}

variable "admin_cidrs" {
  description = "IPv4 CIDRs allowed to reach the real sshd on admin_ssh_port. Empty (the default) means no admin ingress rule exists."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.admin_cidrs : can(cidrhost(c, 0)) && !strcontains(c, ":") && tonumber(split("/", c)[1]) >= 8])
    error_message = "admin_cidrs must be IPv4 CIDRs no wider than /8. 0.0.0.0/0 is refused."
  }
}

variable "admin_ssh_port" {
  description = "Port of the real sshd. Only opened when admin_cidrs is non-empty."
  type        = number
  default     = 22222

  validation {
    condition     = var.admin_ssh_port >= 1024 && var.admin_ssh_port <= 65535
    error_message = "admin_ssh_port must be an unprivileged port."
  }
}

variable "allow_metadata_egress" {
  description = "Allow TCP 80 to 169.254.169.254/32 so cloud-init can read user data when the provider applies the firewall to link-local traffic. The host firewall limits this to root."
  type        = bool
  default     = true
}

variable "region" {
  description = "DigitalOcean region slug, e.g. nyc3."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{3}[0-9]$", var.region))
    error_message = "region must be a DigitalOcean region slug."
  }
}

variable "size" {
  description = "Droplet size slug. Null picks the cheapest size the region offers right now that has min_memory_mb and costs at most max_price_monthly. Either way the size only takes effect when a droplet is created: a running sensor is never resized."
  type        = string
  default     = null
}

variable "min_memory_mb" {
  description = "Least memory an automatically chosen size may have. The stack needs about 2 GB."
  type        = number
  default     = 2048
}

variable "max_price_monthly" {
  description = "Most an automatically chosen size may cost per month, in USD. Stops the choice drifting to a large size when the small ones are sold out."
  type        = number
  default     = 30
}

variable "fallback_size" {
  description = "Size used when nothing in the region fits. DigitalOcean then refuses the create with its own message; a running sensor is unaffected."
  type        = string
  default     = "s-1vcpu-2gb"
}

variable "image" {
  description = "Droplet image slug. bootstrap.sh targets Ubuntu 24.04."
  type        = string
  default     = "ubuntu-24-04-x64"
}

variable "reserved_ip" {
  description = "Attach a reserved IP so the address survives a rebuild."
  type        = bool
  default     = false
}

variable "ipv6" {
  description = "Enable IPv6 on the droplet. The firewalls here only describe IPv4 intent, so leave this off."
  type        = bool
  default     = false
}

variable "ssh_key_ids" {
  description = "DigitalOcean SSH key ids or fingerprints to register on the droplet. With none, DigitalOcean emails a one-time root password to the account owner; bootstrap.sh locks root and masks sshd either way."
  type        = list(string)
  default     = []
}

variable "extra_tags" {
  description = "Extra droplet tags. They must not select any other firewall."
  type        = list(string)
  default     = []
}

variable "rebuild_token" {
  description = "Any string. The sensor is replaced when it changes; the fleet stack changes it on a schedule."
  type        = string
  default     = ""
}
