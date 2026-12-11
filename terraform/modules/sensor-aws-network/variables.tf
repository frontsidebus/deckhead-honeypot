variable "region" {
  description = "AWS region this network is in. Every resource here is created in it, whatever region the provider is configured for."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "region must be an AWS region name."
  }
}

variable "name" {
  description = "Name tag of the VPC and its parts."
  type        = string
  default     = "deckhead-sensors"
}

variable "vpc_cidr" {
  description = "IPv4 range of the sensor VPC and of its one subnet. It is never routed anywhere, so the same range can be used in every region. It has to be in 10.0.0.0/8: Docker on the sensor uses 172.17.0.0/16, and bootstrap.sh tells the sensor's public address from its private one by these ranges."
  type        = string
  default     = "10.90.0.0/24"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && startswith(var.vpc_cidr, "10.") && tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 28
    error_message = "vpc_cidr must be an IPv4 range inside 10.0.0.0/8, from /16 to /28."
  }
}

variable "instance_types" {
  description = "Instance types the sensors in this region use. The subnet is placed in a zone that offers all of them, because not every zone has every type."
  type        = list(string)
  default     = []
}

variable "availability_zone" {
  description = "Zone for the subnet. Null picks the first zone that offers every type in instance_types. Either way the zone is fixed when the subnet is created: moving a subnet means replacing every sensor in it."
  type        = string
  default     = null
}
