terraform {
  required_version = ">= 1.9"

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.29"
    }
  }
}

# Reads CLOUDFLARE_API_TOKEN. The token needs Zone:Edit and DNS:Edit, and to
# create the zone in the first place, account-level Zone:Edit.
provider "cloudflare" {}
