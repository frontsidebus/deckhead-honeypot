variable "sensor_id" {
  description = "Sensor id (<provider>-<region>-<nn>). Used as the instance name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]+(-[a-z0-9]+)+$", var.sensor_id)) && length(var.sensor_id) <= 32
    error_message = "sensor_id must be lowercase [a-z0-9-], at most 32 characters."
  }
}

variable "user_data" {
  description = "cloud-config from the sensor-cloudinit module, rendered with sensor_provider = \"aws\"."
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

variable "region" {
  description = "AWS region, e.g. us-east-1. Every resource here is created in it, whatever region the provider is configured for."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "region must be an AWS region name."
  }
}

variable "vpc_id" {
  description = "Id of the sensor VPC in that region (modules/sensor-aws-network). Never the mgmt node's VPC."
  type        = string
}

variable "subnet_id" {
  description = "Id of the public subnet in that VPC."
  type        = string
}

variable "instance_type" {
  description = "EC2 instance type. Null keeps the default, the smallest current type with the 2 GB the stack needs. It has to be an x86-64 type: the image and the pinned aws_signing_helper are x86-64 builds. Either way the type only takes effect when an instance is created: a running sensor is never resized."
  type        = string
  nullable    = false
  default     = "t3.small"

  validation {
    condition     = can(regex("^[a-z]+[0-9]+[a-z]*(-[a-z0-9]+)*\\.[a-z0-9]+$", var.instance_type))
    error_message = "instance_type must be an EC2 instance type such as t3.small."
  }

  # Graviton families carry a g after the generation digit (t4g, m7g, c7gn);
  # a1 was the first of them.
  validation {
    condition     = !can(regex("^([a-z]+[0-9]+[a-z]*g[a-z]*|a1)\\.", var.instance_type))
    error_message = "instance_type must be an x86-64 type. Arm (Graviton) types such as t4g.small cannot run the sensor's x86-64 binaries."
  }
}

variable "ami_id" {
  description = "AMI to launch. Null (the default) takes Canonical's newest Ubuntu 24.04 x86-64 image in the region when an instance is created. Set it to hold a sensor on one exact image."
  type        = string
  default     = null

  validation {
    condition     = var.ami_id == null ? true : can(regex("^ami-[0-9a-f]{8,17}$", var.ami_id))
    error_message = "ami_id must be an AMI id."
  }
}

variable "ami_owner" {
  description = "Account that must own the image found when ami_id is null. The default is Canonical's publishing account, the same in every commercial region."
  type        = string
  default     = "099720109477"

  validation {
    condition     = can(regex("^[0-9]{12}$", var.ami_owner))
    error_message = "ami_owner must be a 12-digit account id. Aliases such as amazon are refused: Canonical has none."
  }
}

variable "ami_name_pattern" {
  description = "Name the image must match when ami_id is null. bootstrap.sh targets Ubuntu 24.04, as on the other providers."
  type        = string
  default     = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"
}

variable "root_volume_gb" {
  description = "Size of the encrypted root volume. The image's own 8 GB is too small for the container images."
  type        = number
  default     = 30

  validation {
    condition     = var.root_volume_gb >= 20 && var.root_volume_gb <= 200 && floor(var.root_volume_gb) == var.root_volume_gb
    error_message = "root_volume_gb must be a whole number from 20 to 200."
  }
}

variable "reserved_ip" {
  description = "Give the sensor an Elastic IP so the address survives a rebuild. It is the instance's only public address, from its first packet, so a rebuild destroys the old instance before creating the new one and the sensor is dark for a few minutes."
  type        = bool
  default     = false
}

variable "extra_tags" {
  description = "Extra tags for the instance."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for k in keys(var.extra_tags) : !contains(["Name", "Project", "ManagedBy", "Stack", "deckhead-sensor"], k)])
    error_message = "extra_tags must not set Name, Project, ManagedBy, Stack or deckhead-sensor: the fleet audit and the CI role's permissions read those."
  }
}

variable "rebuild_token" {
  description = "Any string. The sensor is replaced when it changes; the fleet stack changes it on a schedule."
  type        = string
  default     = ""
}
