terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source = "hashicorp/aws"
      # 6.0 is the first release in which a resource takes its own `region`.
      version = "~> 6.0"
    }
  }
}
