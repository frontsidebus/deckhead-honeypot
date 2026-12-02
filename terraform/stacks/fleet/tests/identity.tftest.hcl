# sensor-identity: the role can do two things and nothing else, and only a
# certificate from our trust anchor with a current sensor CN can assume it.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }

  mock_resource "aws_rolesanywhere_trust_anchor" {
    defaults = {
      arn = "arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/11111111-1111-1111-1111-111111111111"
    }
  }

  mock_resource "aws_rolesanywhere_profile" {
    defaults = {
      arn = "arn:aws:rolesanywhere:us-east-1:000000000000:profile/22222222-2222-2222-2222-222222222222"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::000000000000:role/deckhead-sensor"
    }
  }
}

variables {
  sensor_ids            = ["do-nyc3-01", "li-us-east-01"]
  raw_bucket_name       = "deckhead-raw-000000000000"
  artifacts_bucket_name = "deckhead-artifacts-000000000000"
}

run "role_policy_is_put_and_get_only" {
  command = apply

  module {
    source = "../../modules/sensor-identity"
  }

  assert {
    condition     = length(jsondecode(output.role_policy_json).Statement) == 2
    error_message = "The sensor role policy must have exactly two statements."
  }

  assert {
    condition     = toset([for s in jsondecode(output.role_policy_json).Statement : s.Action]) == toset(["s3:PutObject", "s3:GetObject"])
    error_message = "The sensor role may only PutObject and GetObject."
  }

  assert {
    condition     = alltrue([for s in jsondecode(output.role_policy_json).Statement : s.Effect == "Allow" && !can(s.NotAction) && !can(s.NotResource)])
    error_message = "No NotAction or NotResource in the sensor role policy."
  }

  assert {
    condition     = one([for s in jsondecode(output.role_policy_json).Statement : s.Resource if s.Action == "s3:PutObject"]) == "arn:aws:s3:::deckhead-raw-000000000000/raw/*/$${aws:PrincipalTag/x509Subject/CN}/*"
    error_message = "PutObject must be limited to the sensor's own prefix by certificate CN."
  }

  assert {
    condition     = one([for s in jsondecode(output.role_policy_json).Statement : s.Resource if s.Action == "s3:GetObject"]) == "arn:aws:s3:::deckhead-artifacts-000000000000/sensor/*"
    error_message = "GetObject must be limited to sensor bundles in the artifacts bucket."
  }

  assert {
    condition     = !can(regex("s3:(List|Delete|\\*)|\"\\*\"", output.role_policy_json))
    error_message = "No List, Delete or wildcard actions or resources."
  }

  assert {
    condition     = !can(regex("s3:(List|Delete|\\*)|\"\\*\"", output.session_policy_json)) && length(jsondecode(output.session_policy_json).Statement) == 2
    error_message = "The session policy must not widen anything."
  }

  assert {
    condition     = aws_iam_role.sensor.name == "deckhead-sensor"
    error_message = "The role name is part of the contract (and of the CI role's permissions)."
  }

  assert {
    condition     = aws_rolesanywhere_profile.this.duration_seconds == 3600
    error_message = "Sessions last one hour."
  }
}

run "trust_policy_conditions" {
  command = apply

  module {
    source = "../../modules/sensor-identity"
  }

  assert {
    condition     = length(jsondecode(output.trust_policy_json).Statement) == 1
    error_message = "One trust statement."
  }

  assert {
    condition     = jsondecode(output.trust_policy_json).Statement[0].Principal == { Service = "rolesanywhere.amazonaws.com" }
    error_message = "Only Roles Anywhere may assume the role."
  }

  assert {
    condition     = jsondecode(output.trust_policy_json).Statement[0].Condition.ArnEquals["aws:SourceArn"] == output.trust_anchor_arn
    error_message = "aws:SourceArn must pin our trust anchor."
  }

  assert {
    condition     = jsondecode(output.trust_policy_json).Statement[0].Condition.StringLike["aws:PrincipalTag/x509Subject/CN"] == "*-*-*"
    error_message = "The CN must match sensor_cn_pattern."
  }

  assert {
    condition     = toset(jsondecode(output.trust_policy_json).Statement[0].Condition.StringEquals["aws:PrincipalTag/x509Subject/CN"]) == toset(["do-nyc3-01", "li-us-east-01"])
    error_message = "Only current sensor ids may assume the role."
  }
}

run "certificates" {
  command = apply

  module {
    source = "../../modules/sensor-identity"
  }

  assert {
    condition     = tls_private_key.ca.algorithm == "ECDSA" && tls_private_key.ca.ecdsa_curve == "P384"
    error_message = "CA key is ECDSA P-384."
  }

  assert {
    condition     = tls_self_signed_cert.ca.is_ca_certificate && toset(tls_self_signed_cert.ca.allowed_uses) == toset(["cert_signing", "crl_signing"])
    error_message = "The CA certificate is a CA and can only sign."
  }

  assert {
    condition     = alltrue([for k in tls_private_key.sensor : k.algorithm == "ECDSA" && k.ecdsa_curve == "P256"])
    error_message = "Sensor keys are ECDSA P-256."
  }

  assert {
    condition     = alltrue([for id, c in tls_cert_request.sensor : c.subject[0].common_name == id])
    error_message = "Certificate CN is the sensor id."
  }

  assert {
    condition = alltrue([for c in tls_locally_signed_cert.sensor :
      !c.is_ca_certificate && toset(c.allowed_uses) == toset(["digital_signature", "client_auth"]) &&
      c.validity_period_hours == 2160 && c.early_renewal_hours == 720
    ])
    error_message = "Sensor certificates are client-auth leaves, 2160h with 720h early renewal."
  }

  assert {
    condition     = aws_rolesanywhere_trust_anchor.this.source[0].source_type == "CERTIFICATE_BUNDLE"
    error_message = "The trust anchor is our own CA bundle."
  }

  assert {
    condition     = alltrue([for id, c in output.sensor_certs : startswith(c.certificate_pem, "-----BEGIN CERTIFICATE-----") && startswith(c.private_key_pem, "-----BEGIN PRIVATE KEY-----")]) # sanitize: allow private-key
    error_message = "Each sensor gets a PEM certificate and a PKCS#8 key."
  }
}

run "no_sensors_means_nobody_can_assume" {
  command = apply

  module {
    source = "../../modules/sensor-identity"
  }

  variables {
    sensor_ids = []
  }

  assert {
    condition     = jsondecode(output.trust_policy_json).Statement[0].Condition.StringEquals["aws:PrincipalTag/x509Subject/CN"] == ["none:none"]
    error_message = "With no sensors the CN allow-list must match nothing."
  }
}

run "bare_wildcard_cn_pattern_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-identity"
  }

  variables {
    sensor_cn_pattern = "*"
  }

  expect_failures = [var.sensor_cn_pattern]
}

run "bad_sensor_id_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-identity"
  }

  variables {
    sensor_ids = ["DO_NYC3/../x"]
  }

  expect_failures = [var.sensor_ids]
}
