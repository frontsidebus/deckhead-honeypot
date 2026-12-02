# Sensor identity: a private CA, one client certificate per sensor, and the
# IAM Roles Anywhere objects that turn such a certificate into short-lived
# credentials for a single write-mostly role.
#
# Key custody: the CA private key and every sensor private key are generated
# by the tls provider and therefore live in this stack's Terraform state.
# That state is in the encrypted S3 backend, so:
#   - anyone who can read the fleet state can mint a certificate for any
#     sensor id and write under raw/*/<that id>/ (and read sensor bundles).
#     They gain nothing else: the role cannot read, list or delete.
#   - state access must stay limited to the plan/apply roles, and
#     `terraform output` of the sensitive values should not be captured in CI
#     logs.
#   - there is no CRL. A sensor removed from var.sensor_ids loses access at
#     once (the trust policy names the allowed CNs). A rebuilt sensor keeps
#     its id, so the certificate of the destroyed instance stays usable until
#     it expires (cert_validity_hours). To cut that short, taint the CA.

data "aws_partition" "current" {}

locals {
  partition     = data.aws_partition.current.partition
  raw_arn       = "arn:${local.partition}:s3:::${var.raw_bucket_name}"
  artifacts_arn = "arn:${local.partition}:s3:::${var.artifacts_bucket_name}"

  # IAM policy variable, kept literal. Roles Anywhere sets this session tag
  # from the certificate subject.
  cn_tag = "aws:PrincipalTag/x509Subject/CN"

  put_resource = "${local.raw_arn}/raw/*/$${${local.cn_tag}}/*"
  get_resource = "${local.artifacts_arn}/sensor/*"
}

# --- Private CA -------------------------------------------------------------

resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem = tls_private_key.ca.private_key_pem

  subject {
    common_name  = "${var.name_prefix} sensor CA"
    organization = var.name_prefix
  }

  is_ca_certificate     = true
  set_subject_key_id    = true
  validity_period_hours = var.ca_validity_hours
  early_renewal_hours   = 8760

  allowed_uses = [
    "cert_signing",
    "crl_signing",
  ]
}

# --- Sensor certificates ----------------------------------------------------

resource "tls_private_key" "sensor" {
  for_each = var.sensor_ids

  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "sensor" {
  for_each = var.sensor_ids

  private_key_pem = tls_private_key.sensor[each.key].private_key_pem

  subject {
    common_name  = each.key
    organization = var.name_prefix
  }
}

resource "tls_locally_signed_cert" "sensor" {
  for_each = var.sensor_ids

  cert_request_pem   = tls_cert_request.sensor[each.key].cert_request_pem
  ca_private_key_pem = tls_private_key.ca.private_key_pem
  ca_cert_pem        = tls_self_signed_cert.ca.cert_pem

  is_ca_certificate     = false
  set_subject_key_id    = true
  validity_period_hours = var.cert_validity_hours
  early_renewal_hours   = var.cert_early_renewal_hours

  allowed_uses = [
    "digital_signature",
    "client_auth",
  ]

  lifecycle {
    precondition {
      condition     = var.cert_early_renewal_hours < var.cert_validity_hours
      error_message = "cert_early_renewal_hours must be shorter than cert_validity_hours."
    }
  }
}

# --- Roles Anywhere ---------------------------------------------------------

resource "aws_rolesanywhere_trust_anchor" "this" {
  name    = "${var.name_prefix}-sensors"
  enabled = true

  source {
    source_type = "CERTIFICATE_BUNDLE"

    source_data {
      x509_certificate_data = tls_self_signed_cert.ca.cert_pem
    }
  }
}

# Policies are written with jsonencode rather than aws_iam_policy_document so
# that `terraform test` on mock providers sees the real documents.
locals {
  trust_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "RolesAnywhereSensors"
        Effect    = "Allow"
        Principal = { Service = "rolesanywhere.amazonaws.com" }
        Action = [
          "sts:AssumeRole",
          "sts:SetSourceIdentity",
          "sts:TagSession",
        ]
        Condition = {
          ArnEquals = {
            "aws:SourceArn" = aws_rolesanywhere_trust_anchor.this.arn
          }
          StringLike = {
            (local.cn_tag) = var.sensor_cn_pattern
          }
          # Only CNs that are sensors right now. With no sensors the
          # placeholder matches nothing: a sensor id cannot contain ":".
          StringEquals = {
            (local.cn_tag) = length(var.sensor_ids) > 0 ? sort(tolist(var.sensor_ids)) : ["none:none"]
          }
        }
      },
    ]
  }

  # Exactly two statements. Do not add List, Delete or any read of the raw
  # bucket: a sensor is attacker-facing and must not be able to read evidence.
  sensor_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "PutOwnRawLogs"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = local.put_resource
      },
      {
        Sid      = "GetSensorBundle"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = local.get_resource
      },
    ]
  }

  # Second fence, intersected with the role policy for every session. It has
  # no policy variables, so it holds even if session tags were ever absent.
  session_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${local.raw_arn}/raw/*"
      },
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = local.get_resource
      },
    ]
  }
}

resource "aws_iam_role" "sensor" {
  name                 = "${var.name_prefix}-sensor"
  description          = "Assumed by honeypot sensors through IAM Roles Anywhere. Write-only to their own raw prefix."
  assume_role_policy   = jsonencode(local.trust_policy)
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "sensor" {
  name   = "${var.name_prefix}-sensor"
  role   = aws_iam_role.sensor.id
  policy = jsonencode(local.sensor_policy)
}

resource "aws_rolesanywhere_profile" "this" {
  name             = "${var.name_prefix}-sensors"
  enabled          = true
  role_arns        = [aws_iam_role.sensor.arn]
  duration_seconds = var.session_duration_seconds
  session_policy   = jsonencode(local.session_policy)
}
