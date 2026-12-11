provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "deckhead"
      ManagedBy = "terraform"
      Stack     = "fleet"
    }
  }
}

# AWS sensors use the provider above too, each resource naming its own region
# (modules/sensor-aws). There is no second configuration to keep in step.

# Tokens come from the environment: DIGITALOCEAN_TOKEN and LINODE_TOKEN.
# A provider with no sensors makes no API call, so its token may be unset or
# empty (CI passes an unset secret as ""). Checked with linode 4.10.0 and
# digitalocean 2.109.0: both configure without error and plan no changes.
provider "digitalocean" {}

provider "linode" {}
