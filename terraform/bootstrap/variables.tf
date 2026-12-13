variable "region" {
  description = "AWS region for the state bucket and the region the CI roles are scoped to."
  type        = string
  default     = "us-east-1"
}

variable "sensor_regions" {
  description = "AWS regions, besides `region`, in which the apply role may create AWS sensors (the fleet stack's sensors with provider = \"aws\"). Empty (the default) means AWS sensors can only be created in `region`. Add a region here and apply this stack before adding a sensor there, or the deploy is denied."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for r in var.sensor_regions : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", r))])
    error_message = "sensor_regions must be AWS region names such as eu-central-1, without wildcards."
  }
}

variable "github_sub_claim_prefix" {
  description = <<-EOT
    Prefix of the GitHub Actions OIDC `sub` claim for this repository, in the
    immutable-subject format `repo:OWNER@OWNER_ID/REPO@REPO_ID`. Fetch it with:
      gh api repos/OWNER/REPO/actions/oidc/customization/sub --jq .sub_claim_prefix
    The numeric ids pin the trust to this exact repository, so a deleted and
    re-registered owner or repo name cannot assume the roles.
  EOT
  type        = string

  validation {
    condition     = can(regex("^repo:[A-Za-z0-9_.@-]+/[A-Za-z0-9_.@-]+$", var.github_sub_claim_prefix))
    error_message = "github_sub_claim_prefix must look like repo:OWNER@OWNER_ID/REPO@REPO_ID with no wildcards, colons or trailing separator."
  }
}

variable "github_environment" {
  description = "GitHub environment whose jobs may assume the apply role. Protect it with required reviewers."
  type        = string
  default     = "production"

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.github_environment))
    error_message = "github_environment must be a plain environment name without wildcards."
  }
}

variable "create_oidc_provider" {
  description = "Create the account's GitHub Actions OIDC provider. Set false if the account already has one; it is then looked up by URL."
  type        = bool
  default     = true
}

variable "state_noncurrent_version_days" {
  description = "Days to keep superseded state versions before they are deleted."
  type        = number
  default     = 90

  validation {
    condition     = var.state_noncurrent_version_days >= 7
    error_message = "Keep at least 7 days of state history."
  }
}

variable "state_kms_deletion_window_days" {
  description = "Waiting period before a scheduled deletion of the state key takes effect."
  type        = number
  default     = 30

  validation {
    condition     = var.state_kms_deletion_window_days >= 7 && var.state_kms_deletion_window_days <= 30
    error_message = "KMS allows a deletion window of 7 to 30 days."
  }
}

variable "mgmt_instance_name" {
  description = "Name tag of the mgmt instance (core stack). The apply role may send SSM commands only to instances carrying it."
  type        = string
  default     = "deckhead-mgmt"
}
