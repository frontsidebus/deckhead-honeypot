# GitHub Actions OIDC provider and the two CI roles.
#
# The trust conditions use exact matches on the immutable subject format
# (`repo:OWNER@OWNER_ID/REPO@REPO_ID:<context>`). No wildcards: a job gets the
# plan role only from a pull request or from main, and the apply role only
# when it runs in the protected GitHub environment.

locals {
  github_oidc_host = "token.actions.githubusercontent.com"
  github_oidc_url  = "https://${local.github_oidc_host}"

  oidc_provider_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : data.aws_iam_openid_connect_provider.github[0].arn

  plan_subjects = [
    "${var.github_sub_claim_prefix}:pull_request",
    "${var.github_sub_claim_prefix}:ref:refs/heads/main",
  ]
  apply_subjects = [
    "${var.github_sub_claim_prefix}:environment:${var.github_environment}",
  ]

  plan_trust_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActionsPlan"
      Effect    = "Allow"
      Principal = { Federated = local.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.github_oidc_host}:aud" = "sts.amazonaws.com"
          "${local.github_oidc_host}:sub" = local.plan_subjects
        }
      }
    }]
  }

  apply_trust_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActionsApply"
      Effect    = "Allow"
      Principal = { Federated = local.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.github_oidc_host}:aud" = "sts.amazonaws.com"
          "${local.github_oidc_host}:sub" = local.apply_subjects
        }
      }
    }]
  }
}

resource "aws_iam_openid_connect_provider" "github" {
  count = var.create_oidc_provider ? 1 : 0

  url            = local.github_oidc_url
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_openid_connect_provider" "github" {
  count = var.create_oidc_provider ? 0 : 1

  url = local.github_oidc_url
}

resource "aws_iam_role" "plan" {
  name                 = "deckhead-gha-plan"
  description          = "Deckhead CI: terraform plan from pull requests and main. Read-only."
  assume_role_policy   = jsonencode(local.plan_trust_policy)
  max_session_duration = 3600
}

resource "aws_iam_role" "apply" {
  name                 = "deckhead-gha-apply"
  description          = "Deckhead CI: terraform apply and mgmt deploy, from the protected GitHub environment only."
  assume_role_policy   = jsonencode(local.apply_trust_policy)
  max_session_duration = 3600
}
