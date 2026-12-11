variable "sensor_id" {
  description = "Sensor id (<provider>-<region>-<nn>). Used as the instance name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]+(-[a-z0-9]+)+$", var.sensor_id)) && length(var.sensor_id) <= 32
    error_message = "sensor_id must be lowercase [a-z0-9-], at most 32 characters."
  }

  # The firewall is labelled deckhead-<sensor id> and Linode allows a firewall
  # label 32 characters. Without this the plan fails on the label, which does
  # not say what to change.
  validation {
    condition     = length(var.sensor_id) <= 23
    error_message = "A Linode sensor id can be at most 23 characters: its firewall is labelled deckhead-<sensor id>, and Linode limits that label to 32."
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
  description = "Linode region id, e.g. us-east."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z0-9]+)+$", var.region))
    error_message = "region must be a Linode region id."
  }
}

variable "type" {
  description = "Linode plan. Null keeps the default, the smallest shared plan with the 2 GB the stack needs. Linode offers its shared plans in every region, so there is nothing to choose per region as there is for droplets. Either way the plan only takes effect when an instance is created: a running sensor is never resized."
  type        = string
  nullable    = false
  default     = "g6-standard-1"

  validation {
    condition     = can(regex("^g[0-9]+-[a-z0-9]+(-[a-z0-9]+)*$", var.type))
    error_message = "type must be a Linode plan id such as g6-standard-1."
  }
}

variable "image" {
  description = "Linode image. bootstrap.sh targets Ubuntu 24.04. The image must support the Metadata service."
  type        = string
  default     = "linode/ubuntu24.04"
}

variable "reserved_ip" {
  description = "Reserve an IPv4 address so the address survives a rebuild. It is the instance's primary address, so a rebuild destroys the old instance before creating the new one and the sensor is dark for a few minutes. IP reservation is not enabled for every Linode account."
  type        = bool
  default     = false
}

variable "disk_encryption" {
  description = "Local disk encryption. Not every region supports it."
  type        = bool
  default     = true
}

variable "extra_tags" {
  description = "Extra instance tags."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for t in var.extra_tags : !startswith(t, "deckhead-sensor-")])
    error_message = "extra_tags must not start with deckhead-sensor-: that prefix names the sensor an instance belongs to."
  }
}

variable "rebuild_token" {
  description = "Any string. The sensor is replaced when it changes; the fleet stack changes it on a schedule."
  type        = string
  default     = ""
}
