# Security invariants for the bootstrap stack. Runs entirely against a mock
# provider: nothing is created and no credentials are needed.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
    }
  }
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "us-east-1"
    }
  }
  mock_data "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  }
  # The provider still validates ARN-typed arguments under mocking, so the
  # generated attributes that feed them need ARN-shaped values.
  mock_resource "aws_iam_policy" {
    defaults = {
      arn = "arn:aws:iam::123456789012:policy/deckhead-gha-mock"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn = "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000"
    }
  }
}

variables {
  github_sub_claim_prefix = "repo:example@1/deckhead@2"
}

run "state_bucket_is_locked_down" {
  command = apply

  assert {
    condition     = aws_s3_bucket.state.bucket == "deckhead-tfstate-123456789012"
    error_message = "State bucket must be named deckhead-tfstate-<account_id>."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.state.block_public_acls,
      aws_s3_bucket_public_access_block.state.block_public_policy,
      aws_s3_bucket_public_access_block.state.ignore_public_acls,
      aws_s3_bucket_public_access_block.state.restrict_public_buckets,
    ])
    error_message = "All four public access block settings must be on for the state bucket."
  }

  assert {
    condition     = aws_s3_bucket_versioning.state.versioning_configuration[0].status == "Enabled"
    error_message = "State bucket must be versioned."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.state.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
    error_message = "State bucket must default to SSE-KMS."
  }

  assert {
    condition     = aws_kms_key.state.enable_key_rotation
    error_message = "State key must rotate."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.state.policy).Statement :
      s.Effect == "Deny" && s.Principal == "*" && s.Action == "s3:*" && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"
    ])
    error_message = "State bucket policy must deny non-TLS access."
  }

  assert {
    condition     = one(aws_s3_bucket_lifecycle_configuration.state.rule[0].noncurrent_version_expiration).noncurrent_days == 90
    error_message = "Noncurrent state versions must expire."
  }
}

run "role_trust_is_exact" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_iam_role.apply.assume_role_policy).Statement) == 1
    error_message = "Apply role must have exactly one trust statement."
  }

  assert {
    condition     = jsondecode(aws_iam_role.apply.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == ["repo:example@1/deckhead@2:environment:production"]
    error_message = "Apply role must be assumable only from environment:production."
  }

  assert {
    condition     = keys(jsondecode(aws_iam_role.apply.assume_role_policy).Statement[0].Condition) == ["StringEquals"]
    error_message = "Apply role trust must use exact matches only (no StringLike)."
  }

  assert {
    condition = alltrue([
      for r in [aws_iam_role.apply, aws_iam_role.plan] :
      jsondecode(r.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    ])
    error_message = "Both roles must require aud = sts.amazonaws.com."
  }

  assert {
    condition = alltrue([
      for r in [aws_iam_role.apply, aws_iam_role.plan] :
      jsondecode(r.assume_role_policy).Statement[0].Action == "sts:AssumeRoleWithWebIdentity" &&
      keys(jsondecode(r.assume_role_policy).Statement[0].Principal) == ["Federated"]
    ])
    error_message = "Both roles must be assumable only through the OIDC provider."
  }

  assert {
    condition = toset(jsondecode(aws_iam_role.plan.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]) == toset([
      "repo:example@1/deckhead@2:pull_request",
      "repo:example@1/deckhead@2:ref:refs/heads/main",
    ])
    error_message = "Plan role must be assumable only from pull requests and main."
  }

  assert {
    condition     = !strcontains(aws_iam_role.apply.assume_role_policy, "*") && !strcontains(aws_iam_role.plan.assume_role_policy, "*")
    error_message = "Trust policies must not contain wildcards."
  }
}

run "plan_role_is_read_only" {
  command = apply

  # The only writes the read policy may contain are taking and releasing the
  # state lock.
  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_policy.read.policy).Statement : [
        for a in flatten([s.Action]) :
        can(regex("^[a-z0-9-]+:(Get|List|Describe)", a)) || contains(["kms:Decrypt", "kms:GenerateDataKey"], a) || s.Sid == "StateLock"
      ]
    ]))
    error_message = "Read policy contains a mutating action outside the state lock statement."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.read.policy).Statement :
      alltrue([for r in flatten([s.Resource]) : endswith(r, ".tflock")]) if s.Sid == "StateLock"
    ])
    error_message = "State lock writes must be limited to *.tflock keys."
  }

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_policy.read.policy).Statement : [
        for r in flatten([s.Resource]) : !strcontains(r, "deckhead-raw-") && !strcontains(r, "deckhead-index-")
      ] if contains(flatten([s.Action]), "s3:GetObject")
    ]))
    error_message = "The CI roles must not read objects in the raw or index buckets."
  }

  assert {
    condition     = length(aws_iam_role_policy_attachment.apply) == 4 && aws_iam_role_policy_attachment.plan_read.role == "deckhead-gha-plan"
    error_message = "Unexpected policy attachments."
  }
}

run "apply_role_is_contained" {
  command = apply

  assert {
    condition = alltrue([
      for k, p in aws_iam_policy.apply : length(p.policy) < 6144
    ]) && length(aws_iam_policy.read.policy) < 6144
    error_message = "A managed policy exceeds the 6,144 character IAM limit."
  }

  assert {
    condition = alltrue(flatten([
      for k, p in aws_iam_policy.apply : [
        for s in jsondecode(p.policy).Statement : [
          for a in flatten([s.Action]) : !endswith(a, ":*") && a != "*"
        ]
      ]
    ]))
    error_message = "Apply policies must not use service-wide action wildcards."
  }

  # Every Allow on Resource "*" must carry a condition, except the one
  # statement that only decodes authorization messages.
  assert {
    condition = alltrue(flatten([
      for k, p in aws_iam_policy.apply : [
        for s in jsondecode(p.policy).Statement :
        can(s.Condition) || s.Sid == "DecodeDenials"
        if s.Effect == "Allow" && contains(flatten([s.Resource]), "*")
      ]
    ]))
    error_message = "An apply statement allows Resource * without a condition."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_policy.apply["iam"].policy).Statement :
      s.Effect == "Deny" && contains(s.Action, "iam:PutRolePolicy") && contains(s.Action, "iam:UpdateAssumeRolePolicy") && contains(s.Action, "iam:AttachRolePolicy") && contains(s.Action, "iam:CreatePolicyVersion") && contains(s.Resource, "arn:aws:iam::123456789012:role/deckhead-gha-*")
    ])
    error_message = "Apply role must be denied from changing the CI roles."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.apply["iam"].policy).Statement :
      can(s.Condition.StringEquals["iam:PassedToService"])
      if s.Effect == "Allow" && contains(flatten([s.Action]), "iam:PassRole")
    ])
    error_message = "iam:PassRole must be limited by iam:PassedToService."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.apply["ec2"].policy).Statement :
      try(s.Condition.StringEquals["ssm:resourceTag/Name"], "") == "deckhead-mgmt" || s.Resource == "arn:aws:ssm:us-east-1::document/AWS-RunShellScript"
      if contains(flatten([s.Action]), "ssm:SendCommand")
    ])
    error_message = "ssm:SendCommand must be limited to the mgmt instance by tag."
  }

  assert {
    condition = alltrue(flatten([
      for k, p in aws_iam_policy.apply : [
        for s in jsondecode(p.policy).Statement : [
          for r in flatten([s.Resource]) : !strcontains(r, "deckhead-raw-") && !strcontains(r, "deckhead-tfstate-123456789012/bootstrap")
        ] if length(setintersection(flatten([s.Action]), ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"])) > 0
      ]
    ]))
    error_message = "Apply role must have no object access on the raw bucket or the bootstrap state."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.apply["ec2"].policy).Statement :
      can(s.Condition.StringEquals["ec2:CreateAction"]) || can(s.Condition.StringEquals["aws:ResourceTag/Project"])
      if contains(flatten([s.Action]), "ec2:CreateTags")
    ])
    error_message = "ec2:CreateTags must be limited to tag-on-create or already-tagged resources."
  }
}

run "existing_oidc_provider_is_reused" {
  command = apply

  variables {
    create_oidc_provider = false
  }

  assert {
    condition     = length(aws_iam_openid_connect_provider.github) == 0
    error_message = "No OIDC provider should be created when create_oidc_provider is false."
  }

  assert {
    condition     = jsondecode(aws_iam_role.apply.assume_role_policy).Statement[0].Principal.Federated == "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    error_message = "Roles must trust the looked-up provider."
  }
}

run "rejects_wildcard_subject_prefix" {
  command = plan

  variables {
    github_sub_claim_prefix = "repo:example/*"
  }

  expect_failures = [var.github_sub_claim_prefix]
}

run "rejects_wildcard_environment" {
  command = plan

  variables {
    github_environment = "*"
  }

  expect_failures = [var.github_environment]
}
