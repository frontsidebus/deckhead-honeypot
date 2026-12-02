variable "cloudflare_account_id" {
  description = "Cloudflare account id that owns the zone."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.cloudflare_account_id))
    error_message = "cloudflare_account_id must be the 32-character hex account id."
  }
}

variable "zone" {
  description = "The registered domain, e.g. example.test. Never commit the real value."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}$", var.zone))
    error_message = "zone must be a lower-case domain name without a trailing dot."
  }
}

variable "records" {
  description = <<-EOT
    Every record in the zone that Deckhead's own stacks do not manage, keyed by
    any stable label. Names are fully qualified. Deckhead's console and grafana
    records belong to the core stack; do not repeat them here.
  EOT
  type = map(object({
    name     = string
    type     = string
    content  = string
    ttl      = optional(number, 300)
    priority = optional(number)
  }))
  default = {}

  validation {
    condition = alltrue([
      for r in values(var.records) : r.name == var.zone || endswith(r.name, ".${var.zone}")
    ])
    error_message = "Every record name must be the zone itself or end in .<zone>."
  }
}
