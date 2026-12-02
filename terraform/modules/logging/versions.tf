terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region

  # ARCHITECTURE.md section 4. Adding a log type here adds its queue, DLQ,
  # notification and alarms.
  log_types = ["cowrie", "decoy", "suricata"]

  bucket_names = {
    for purpose in ["raw", "index", "artifacts", "access-logs"] :
    purpose => "${var.name_prefix}-${purpose}-${local.account_id}"
  }
  # Built from the names rather than read back from the bucket resources so
  # policies are known at plan time and do not create dependency cycles.
  bucket_arns = {
    for purpose, name in local.bucket_names :
    purpose => "arn:${local.partition}:s3:::${name}"
  }
}
