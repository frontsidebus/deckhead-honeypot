# Remote state for every Deckhead stack.
#
# Encryption choice: SSE-KMS with a dedicated key rather than SSE-S3. The
# state holds real secrets (the bait seed, sensor private keys in the fleet
# stack). A dedicated key means reading state needs kms:Decrypt on this key
# as well as s3:GetObject, so a broad S3 read grant elsewhere in the account
# does not expose it, and every read shows up in CloudTrail as a KMS event.
# The key policy is left at the default (account root, i.e. IAM policies
# decide), which is what lets the plan/apply role policies below grant use.

locals {
  state_bucket_name = "deckhead-tfstate-${local.account_id}"
  state_bucket_arn  = "arn:${local.partition}:s3:::${local.state_bucket_name}"
}

resource "aws_kms_key" "state" {
  description             = "Deckhead Terraform state"
  enable_key_rotation     = true
  deletion_window_in_days = var.state_kms_deletion_window_days
}

resource "aws_kms_alias" "state" {
  name          = "alias/deckhead-tfstate"
  target_key_id = aws_kms_key.state.key_id
}

resource "aws_s3_bucket" "state" {
  bucket = local.state_bucket_name

  # Losing this bucket orphans every stack. Destroying it must be a
  # deliberate, manual act (see README.md).
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket = aws_s3_bucket.state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "expire-noncurrent-state"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.state_noncurrent_version_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}

locals {
  state_bucket_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.state_bucket_arn, "${local.state_bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # The S3 backend with `encrypt = true` and no `kms_key_id` asks for
        # AES256 explicitly, which would silently bypass the bucket default.
        # Refuse such writes so a misconfigured backend fails loudly.
        Sid       = "DenyWritesNotUsingTheStateKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.state_bucket_arn}/*"
        Condition = {
          StringNotEqualsIfExists = {
            "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.state.arn
          }
          StringEquals = {
            "s3:x-amz-server-side-encryption" = ["AES256", "aws:kms", "aws:kms:dsse"]
          }
        }
      },
    ]
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode(local.state_bucket_policy)

  depends_on = [aws_s3_bucket_public_access_block.state]
}
