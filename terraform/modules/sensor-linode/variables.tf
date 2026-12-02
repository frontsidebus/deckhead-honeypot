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
  description = "Linode region id, e.g. us-east."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z0-9]+)+$", var.region))
    error_message = "region must be a Linode region id."
  }
}

variable "type" {
  description = "Linode plan. The stack needs about 2 GB of memory."
  type        = string
  default     = "g6-standard-1"
}

variable "image" {
  description = "Linode image. bootstrap.sh targets Ubuntu 24.04. The image must support the Metadata service."
  type        = string
  default     = "linode/ubuntu24.04"
}

variable "reserved_ip" {
  description = "Reserve an IPv4 address and assign it at creation. IP reservation is not enabled for every Linode account."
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
}
