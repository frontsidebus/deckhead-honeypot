terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.29"
    }
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "deckhead"
      ManagedBy = "terraform"
      Stack     = "core"
    }
  }
}

# Reads CLOUDFLARE_API_TOKEN. Not needed unless cloudflare_zone_id is set.
provider "cloudflare" {}

data "aws_region" "current" {}

locals {
  region = data.aws_region.current.region
}
