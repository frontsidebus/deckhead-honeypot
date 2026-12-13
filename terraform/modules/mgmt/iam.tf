# Instance role. Reads: raw events, its own bundle, /deckhead/* parameters.
# Writes: the Quickwit index bucket and nothing else. It cannot write or
# delete raw data, publish bundles or change parameters, so a compromise of
# the node cannot rewrite the evidence or what the node itself runs.

locals {
  raw_bucket_arn       = "arn:${local.partition}:s3:::${var.raw_bucket_name}"
  index_bucket_arn     = "arn:${local.partition}:s3:::${var.index_bucket_name}"
  artifacts_bucket_arn = "arn:${local.partition}:s3:::${var.artifacts_bucket_name}"

  instance_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "QuickwitIndexList"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = local.index_bucket_arn
      },
      {
        Sid    = "QuickwitIndexObjects"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:DeleteObject",
          "s3:ListMultipartUploadParts",
          "s3:AbortMultipartUpload",
        ]
        Resource = "${local.index_bucket_arn}/*"
      },
      {
        Sid      = "ReadRawEvents"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${local.raw_bucket_arn}/raw/*"
      },
      {
        Sid    = "ConsumeIngestQueues"
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:ChangeMessageVisibility",
          "sqs:GetQueueAttributes",
        ]
        Resource = [for t in sort(keys(var.queue_arns)) : var.queue_arns[t]]
      },
      {
        Sid      = "ReadMgmtBundle"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${local.artifacts_bucket_arn}/mgmt/*"
      },
      {
        # For the console's Health view: mgmt/scripts/health.py asks for the
        # alarms by name. Read-only, and only alarms named deckhead-*.
        Sid      = "ReadDeckheadAlarms"
        Effect   = "Allow"
        Action   = "cloudwatch:DescribeAlarms"
        Resource = "arn:${local.partition}:cloudwatch:${local.region}:${local.account_id}:alarm:deckhead-*"
      },
      {
        Sid      = "ReadDeckheadParameters"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"]
        Resource = "arn:${local.partition}:ssm:${local.region}:${local.account_id}:parameter/deckhead/*"
      },
      {
        # SecureString parameters use the account's AWS managed SSM key. Its
        # ARN is not knowable before first use, so the grant is pinned by
        # alias and by requiring the call to come through SSM.
        Sid      = "DecryptDeckheadParameters"
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = "arn:${local.partition}:kms:${local.region}:${local.account_id}:key/*"
        Condition = {
          StringEquals               = { "kms:ViaService" = "ssm.${local.region}.amazonaws.com" }
          "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/aws/ssm" }
        }
      },
    ]
  }
}

resource "aws_iam_role" "instance" {
  name        = var.name
  description = "Deckhead mgmt node instance role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "instance" {
  name   = "deckhead-mgmt"
  role   = aws_iam_role.instance.id
  policy = jsonencode(local.instance_policy)
}

# Session Manager and Run Command; this is the only administrative path.
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = var.name
  role = aws_iam_role.instance.name
}
