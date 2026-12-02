variable "zone_id" {
  description = "Cloudflare zone id the records belong to."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.zone_id))
    error_message = "zone_id must be the 32-character hex zone id, not the zone name."
  }
}

variable "records" {
  description = "Records to manage, keyed by any stable label. Names are fully qualified."
  type = map(object({
    name     = string
    type     = string
    content  = string
    ttl      = optional(number, 300)
    priority = optional(number)
  }))

  validation {
    condition = alltrue([
      for r in values(var.records) : contains(["A", "AAAA", "CNAME", "TXT", "MX", "CAA", "NS", "SRV"], r.type)
    ])
    error_message = "Record type must be one of A, AAAA, CNAME, TXT, MX, CAA, NS, SRV."
  }

  validation {
    condition     = alltrue([for r in values(var.records) : r.ttl >= 60 && r.ttl <= 86400])
    error_message = "ttl must be between 60 and 86400 seconds. Automatic TTL (1) is only for proxied records, which this module never creates."
  }
}

variable "comment" {
  description = "Comment stored on every record, so hand-made records are easy to tell apart in the dashboard."
  type        = string
  default     = "managed by terraform (deckhead)"
}
