# Permissions for the CI roles.
#
# Layout: one read policy shared by both roles, and apply-only policies split
# by area because a managed policy is capped at 6,144 characters. `sensors`
# is what AWS sensors need beyond `ec2`, which was written for the mgmt node. Resources
# are pinned to exact names where the name is known here (buckets), to the
# `deckhead` name prefix where the service has names in ARNs (IAM, SQS, SNS,
# alarms, log groups, parameters), and to the `Project = deckhead` tag where
# it does not (EC2, Roles Anywhere).
#
# Known limit: the apply role can create `deckhead*` roles with arbitrary
# inline policies and pass them to EC2, so it is only as contained as the
# GitHub environment protecting it. It cannot change the two CI roles, their
# policies, the OIDC provider or the state bucket configuration; those are
# managed by this stack, by hand.

locals {
  ec2_arn  = "arn:${local.partition}:ec2:${local.region}:${local.account_id}"
  iam_arn  = "arn:${local.partition}:iam::${local.account_id}"
  ssm_arn  = "arn:${local.partition}:ssm:${local.region}:${local.account_id}"
  sqs_arn  = "arn:${local.partition}:sqs:${local.region}:${local.account_id}:deckhead-*"
  sns_arn  = "arn:${local.partition}:sns:${local.region}:${local.account_id}:deckhead-*"
  cw_arn   = "arn:${local.partition}:cloudwatch:${local.region}:${local.account_id}:alarm:deckhead-*"
  logs_arn = "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:/deckhead/*"
  rule_arn = "arn:${local.partition}:events:${local.region}:${local.account_id}:rule/deckhead-*"
  ra_arn   = "arn:${local.partition}:rolesanywhere:${local.region}:${local.account_id}"

  managed_bucket_arns = [
    for purpose in ["raw", "index", "artifacts", "access-logs"] :
    "arn:${local.partition}:s3:::deckhead-${purpose}-${local.account_id}"
  ]
  artifacts_bucket_arn = "arn:${local.partition}:s3:::deckhead-artifacts-${local.account_id}"

  # State keys the CI roles may touch. The bootstrap state (this stack) is
  # deliberately not included.
  ci_state_object_arns = [
    "${local.state_bucket_arn}/core/*",
    "${local.state_bucket_arn}/fleet/*",
  ]
  ci_state_lock_arns = [
    "${local.state_bucket_arn}/core/*.tflock",
    "${local.state_bucket_arn}/fleet/*.tflock",
  ]

  iam_named_arns = [
    "${local.iam_arn}:role/deckhead*",
    "${local.iam_arn}:instance-profile/deckhead*",
    "${local.iam_arn}:policy/deckhead*",
  ]

  # SecureString parameters use the account's AWS managed SSM key. Its ARN is
  # not knowable before first use, so the grant is pinned by alias and by
  # requiring the call to come through SSM.
  ssm_kms_condition = {
    StringEquals               = { "kms:ViaService" = "ssm.${local.region}.amazonaws.com" }
    "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/aws/ssm" }
  }
  ssm_kms_resource = "arn:${local.partition}:kms:${local.region}:${local.account_id}:key/*"

  project_request_tag  = { StringEquals = { "aws:RequestTag/Project" = "deckhead" } }
  project_resource_tag = { StringEquals = { "aws:ResourceTag/Project" = "deckhead" } }

  # ------------------------------------------------------------------ read
  read_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StateList"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucketLocation"]
        Resource = local.state_bucket_arn
      },
      {
        Sid      = "StateRead"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = local.ci_state_object_arns
      },
      {
        # `use_lockfile` takes the lock by writing an object, even for plan.
        Sid      = "StateLock"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:DeleteObject"]
        Resource = local.ci_state_lock_arns
      },
      {
        Sid      = "StateKey"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource = aws_kms_key.state.arn
      },
      {
        Sid    = "BucketConfigRead"
        Effect = "Allow"
        Action = [
          "s3:ListBucket",
          "s3:ListBucketVersions",
          "s3:GetBucketLocation",
          "s3:GetBucketPolicy",
          "s3:GetBucketAcl",
          "s3:GetBucketCORS",
          "s3:GetBucketWebsite",
          "s3:GetBucketVersioning",
          "s3:GetBucketLogging",
          "s3:GetBucketNotification",
          "s3:GetBucketObjectLockConfiguration",
          "s3:GetBucketOwnershipControls",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetBucketRequestPayment",
          "s3:GetBucketTagging",
          "s3:GetAccelerateConfiguration",
          "s3:GetEncryptionConfiguration",
          "s3:GetLifecycleConfiguration",
          "s3:GetReplicationConfiguration",
        ]
        Resource = local.managed_bucket_arns
      },
      {
        # Bundles only. No object read on the raw or index buckets.
        Sid      = "ArtifactObjectRead"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:GetObjectAttributes"]
        Resource = "${local.artifacts_bucket_arn}/*"
      },
      {
        # EC2 Describe calls do not support resource-level permissions.
        Sid      = "Ec2Describe"
        Effect   = "Allow"
        Action   = "ec2:Describe*"
        Resource = "*"
      },
      {
        Sid    = "IamRead"
        Effect = "Allow"
        Action = [
          "iam:GetRole",
          "iam:GetRolePolicy",
          "iam:ListRolePolicies",
          "iam:ListAttachedRolePolicies",
          "iam:ListInstanceProfilesForRole",
          "iam:GetInstanceProfile",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "iam:ListPolicyVersions",
        ]
        Resource = local.iam_named_arns
      },
      {
        Sid      = "SqsRead"
        Effect   = "Allow"
        Action   = ["sqs:GetQueueAttributes", "sqs:GetQueueUrl", "sqs:ListQueueTags"]
        Resource = local.sqs_arn
      },
      {
        Sid      = "SnsRead"
        Effect   = "Allow"
        Action   = ["sns:GetTopicAttributes", "sns:GetSubscriptionAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
        Resource = local.sns_arn
      },
      {
        Sid      = "AlarmRead"
        Effect   = "Allow"
        Action   = ["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]
        Resource = local.cw_arn
      },
      {
        Sid      = "EventRuleRead"
        Effect   = "Allow"
        Action   = ["events:DescribeRule", "events:ListTargetsByRule", "events:ListTagsForResource"]
        Resource = local.rule_arn
      },
      {
        Sid      = "LogGroupRead"
        Effect   = "Allow"
        Action   = "logs:ListTagsForResource"
        Resource = [local.logs_arn, "${local.logs_arn}:*"]
      },
      {
        Sid      = "ParameterRead"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:ListTagsForResource"]
        Resource = "${local.ssm_arn}:parameter/deckhead/*"
      },
      {
        # Canonical's public parameter holding the current Ubuntu AMI id.
        Sid      = "PublicAmiParameterRead"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = "arn:${local.partition}:ssm:${local.region}::parameter/aws/service/canonical/*"
      },
      {
        Sid       = "ParameterDecrypt"
        Effect    = "Allow"
        Action    = "kms:Decrypt"
        Resource  = local.ssm_kms_resource
        Condition = local.ssm_kms_condition
      },
      {
        # List/describe calls with no resource-level support, and Roles
        # Anywhere metadata (no secrets: trust anchors hold public certs).
        Sid    = "UnscopedDescribe"
        Effect = "Allow"
        Action = [
          "logs:DescribeLogGroups",
          "ssm:DescribeParameters",
          "ssm:ListCommands",
          "ssm:ListCommandInvocations",
          "ssm:GetCommandInvocation",
          "rolesanywhere:GetTrustAnchor",
          "rolesanywhere:GetProfile",
          "rolesanywhere:GetCrl",
          "rolesanywhere:ListTrustAnchors",
          "rolesanywhere:ListProfiles",
          "rolesanywhere:ListCrls",
          "rolesanywhere:ListTagsForResource",
        ]
        Resource = "*"
      },
    ]
  }

  # ----------------------------------------------------------- apply: state
  apply_state_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StateWrite"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = local.ci_state_object_arns
      },
      {
        # Lets the workflow turn an "encoded authorization failure" into
        # something readable when a permission below turns out too narrow.
        Sid      = "DecodeDenials"
        Effect   = "Allow"
        Action   = "sts:DecodeAuthorizationMessage"
        Resource = "*"
      },
    ]
  }

  # ------------------------------------------------------------- apply: ec2
  ec2_change_actions = [
    "ec2:CreateVpc",
    "ec2:DeleteVpc",
    "ec2:ModifyVpcAttribute",
    "ec2:CreateSubnet",
    "ec2:DeleteSubnet",
    "ec2:ModifySubnetAttribute",
    "ec2:CreateInternetGateway",
    "ec2:DeleteInternetGateway",
    "ec2:AttachInternetGateway",
    "ec2:DetachInternetGateway",
    "ec2:CreateRouteTable",
    "ec2:DeleteRouteTable",
    "ec2:CreateRoute",
    "ec2:ReplaceRoute",
    "ec2:DeleteRoute",
    "ec2:AssociateRouteTable",
    "ec2:DisassociateRouteTable",
    "ec2:CreateSecurityGroup",
    "ec2:DeleteSecurityGroup",
    "ec2:AuthorizeSecurityGroupIngress",
    "ec2:AuthorizeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupIngress",
    "ec2:RevokeSecurityGroupEgress",
    "ec2:ModifySecurityGroupRules",
    "ec2:CreateFlowLogs",
    "ec2:DeleteFlowLogs",
    "ec2:RunInstances",
    "ec2:TerminateInstances",
    "ec2:StopInstances",
    "ec2:StartInstances",
    "ec2:ModifyInstanceAttribute",
    "ec2:ModifyInstanceMetadataOptions",
    "ec2:MonitorInstances",
    "ec2:UnmonitorInstances",
    "ec2:AllocateAddress",
    "ec2:ReleaseAddress",
    "ec2:AssociateAddress",
    "ec2:DisassociateAddress",
    "ec2:CreateVolume",
    "ec2:DeleteVolume",
    "ec2:ModifyVolume",
    "ec2:AttachVolume",
    "ec2:DetachVolume",
    "ec2:CreateSnapshot",
  ]

  # Most EC2 calls authorise several resources at once (CreateSubnet: the new
  # subnet and its VPC). Each must be allowed by some statement: the one
  # being created matches on its request tag, the existing ones on their
  # resource tag, and the few that Terraform cannot tag at launch are listed
  # by type in the last statement.
  apply_ec2_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CreateTaggedDeckhead"
        Effect    = "Allow"
        Action    = local.ec2_change_actions
        Resource  = "*"
        Condition = local.project_request_tag
      },
      {
        Sid       = "ChangeTaggedDeckhead"
        Effect    = "Allow"
        Action    = concat(local.ec2_change_actions, ["ec2:CreateTags", "ec2:DeleteTags"])
        Resource  = "*"
        Condition = local.project_resource_tag
      },
      {
        # Tagging is allowed only as part of creating a resource. Without the
        # CreateAction condition the role could tag any resource in the
        # account as deckhead and then manage it.
        Sid      = "TagOnCreate"
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = "arn:${local.partition}:ec2:${local.region}:*:*/*"
        Condition = {
          StringEquals = {
            "aws:RequestTag/Project" = "deckhead"
            "ec2:CreateAction" = [
              "CreateVpc",
              "CreateSubnet",
              "CreateInternetGateway",
              "CreateRouteTable",
              "CreateSecurityGroup",
              "AuthorizeSecurityGroupIngress",
              "AuthorizeSecurityGroupEgress",
              "CreateFlowLogs",
              "RunInstances",
              "AllocateAddress",
              "CreateVolume",
              "CreateSnapshot",
            ]
          }
        }
      },
      {
        Sid    = "LaunchUntaggedParts"
        Effect = "Allow"
        Action = "ec2:RunInstances"
        Resource = [
          "arn:${local.partition}:ec2:${local.region}::image/*",
          "${local.ec2_arn}:network-interface/*",
          "${local.ec2_arn}:volume/*",
        ]
      },
      {
        Sid      = "AddressOnInstanceInterface"
        Effect   = "Allow"
        Action   = ["ec2:AssociateAddress", "ec2:DisassociateAddress"]
        Resource = "${local.ec2_arn}:network-interface/*"
      },
      {
        Sid      = "FinalSnapshotOfDataVolume"
        Effect   = "Allow"
        Action   = "ec2:CreateSnapshot"
        Resource = "arn:${local.partition}:ec2:${local.region}::snapshot/*"
      },
      {
        # CD path: run deckhead-sync on the mgmt node. AWS-RunShellScript is
        # no broader than what this role already has, since it also publishes
        # the bundle that the node runs as root.
        Sid      = "RunCommandDocument"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = "arn:${local.partition}:ssm:${local.region}::document/AWS-RunShellScript"
      },
      {
        Sid      = "RunCommandOnMgmtOnly"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = "${local.ec2_arn}:instance/*"
        Condition = {
          StringEquals = {
            "ssm:resourceTag/Project" = "deckhead"
            "ssm:resourceTag/Name"    = var.mgmt_instance_name
          }
        }
      },
    ]
  }

  # ------------------------------------------------------------- apply: iam
  iam_role_change_actions = [
    "iam:CreateRole",
    "iam:DeleteRole",
    "iam:UpdateRole",
    "iam:UpdateRoleDescription",
    "iam:UpdateAssumeRolePolicy",
    "iam:TagRole",
    "iam:UntagRole",
    "iam:PutRolePolicy",
    "iam:DeleteRolePolicy",
  ]
  iam_profile_change_actions = [
    "iam:CreateInstanceProfile",
    "iam:DeleteInstanceProfile",
    "iam:AddRoleToInstanceProfile",
    "iam:RemoveRoleFromInstanceProfile",
    "iam:TagInstanceProfile",
    "iam:UntagInstanceProfile",
  ]
  iam_policy_change_actions = [
    "iam:CreatePolicy",
    "iam:DeletePolicy",
    "iam:CreatePolicyVersion",
    "iam:DeletePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:TagPolicy",
    "iam:UntagPolicy",
  ]
  iam_attach_actions = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]

  apply_iam_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ManageDeckheadRoles"
        Effect   = "Allow"
        Action   = local.iam_role_change_actions
        Resource = "${local.iam_arn}:role/deckhead*"
      },
      {
        Sid      = "AttachOnlyKnownPolicies"
        Effect   = "Allow"
        Action   = local.iam_attach_actions
        Resource = "${local.iam_arn}:role/deckhead*"
        Condition = {
          ArnLike = {
            "iam:PolicyARN" = [
              "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore",
              "${local.iam_arn}:policy/deckhead*",
            ]
          }
        }
      },
      {
        Sid      = "ManageDeckheadInstanceProfiles"
        Effect   = "Allow"
        Action   = local.iam_profile_change_actions
        Resource = "${local.iam_arn}:instance-profile/deckhead*"
      },
      {
        Sid      = "ManageDeckheadPolicies"
        Effect   = "Allow"
        Action   = local.iam_policy_change_actions
        Resource = "${local.iam_arn}:policy/deckhead*"
      },
      {
        Sid      = "PassDeckheadRolesToKnownServices"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "${local.iam_arn}:role/deckhead*"
        Condition = {
          StringEquals = {
            "iam:PassedToService" = [
              "ec2.amazonaws.com",
              "vpc-flow-logs.amazonaws.com",
              "rolesanywhere.amazonaws.com",
            ]
          }
        }
      },
      {
        # The CI roles and their policies match `deckhead*` too. Without this
        # the apply role could rewrite its own trust or permissions.
        Sid    = "NeverChangeTheCiRoles"
        Effect = "Deny"
        Action = concat(
          local.iam_role_change_actions,
          local.iam_policy_change_actions,
          local.iam_attach_actions,
          ["iam:PassRole", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"],
        )
        Resource = [
          "${local.iam_arn}:role/deckhead-gha-*",
          "${local.iam_arn}:policy/deckhead-gha-*",
        ]
      },
    ]
  }

  # -------------------------------------------------------- apply: services
  apply_services_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # Bucket configuration only. Object access is granted separately and
        # only on the artifacts bucket: this role cannot read or delete
        # captured data.
        Sid    = "ManageBuckets"
        Effect = "Allow"
        Action = [
          "s3:CreateBucket",
          "s3:DeleteBucket",
          "s3:PutBucketPolicy",
          "s3:DeleteBucketPolicy",
          "s3:PutBucketVersioning",
          "s3:PutBucketPublicAccessBlock",
          "s3:PutBucketOwnershipControls",
          "s3:PutBucketLogging",
          "s3:PutBucketNotification",
          "s3:PutBucketObjectLockConfiguration",
          "s3:PutBucketTagging",
          "s3:PutEncryptionConfiguration",
          "s3:PutLifecycleConfiguration",
        ]
        Resource = local.managed_bucket_arns
      },
      {
        Sid      = "PublishBundles"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:PutObjectTagging", "s3:DeleteObject", "s3:DeleteObjectVersion"]
        Resource = "${local.artifacts_bucket_arn}/*"
      },
      {
        Sid    = "ManageQueues"
        Effect = "Allow"
        Action = [
          "sqs:CreateQueue",
          "sqs:DeleteQueue",
          "sqs:SetQueueAttributes",
          "sqs:TagQueue",
          "sqs:UntagQueue",
          "sqs:ListDeadLetterSourceQueues",
        ]
        Resource = local.sqs_arn
      },
      {
        Sid    = "ManageTopics"
        Effect = "Allow"
        Action = [
          "sns:CreateTopic",
          "sns:DeleteTopic",
          "sns:SetTopicAttributes",
          "sns:Subscribe",
          "sns:Unsubscribe",
          "sns:SetSubscriptionAttributes",
          "sns:TagResource",
          "sns:UntagResource",
        ]
        Resource = local.sns_arn
      },
      {
        Sid      = "ManageAlarms"
        Effect   = "Allow"
        Action   = ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:TagResource", "cloudwatch:UntagResource"]
        Resource = local.cw_arn
      },
      {
        # The sensor tripwire: EventBridge rules on the default bus that watch
        # CloudTrail for the sensor role doing anything it should not.
        Sid    = "ManageEventRules"
        Effect = "Allow"
        Action = [
          "events:PutRule",
          "events:DeleteRule",
          "events:PutTargets",
          "events:RemoveTargets",
          "events:TagResource",
          "events:UntagResource",
        ]
        Resource = local.rule_arn
      },
      {
        Sid    = "ManageLogGroups"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:DeleteLogGroup",
          "logs:PutRetentionPolicy",
          "logs:DeleteRetentionPolicy",
          "logs:TagResource",
          "logs:UntagResource",
        ]
        Resource = [local.logs_arn, "${local.logs_arn}:*"]
      },
      {
        Sid    = "ManageParameters"
        Effect = "Allow"
        Action = [
          "ssm:PutParameter",
          "ssm:DeleteParameter",
          "ssm:AddTagsToResource",
          "ssm:RemoveTagsFromResource",
        ]
        Resource = "${local.ssm_arn}:parameter/deckhead/*"
      },
      {
        Sid       = "EncryptParameters"
        Effect    = "Allow"
        Action    = ["kms:Encrypt", "kms:GenerateDataKey"]
        Resource  = local.ssm_kms_resource
        Condition = local.ssm_kms_condition
      },
      {
        Sid       = "CreateTaggedRolesAnywhere"
        Effect    = "Allow"
        Action    = ["rolesanywhere:CreateTrustAnchor", "rolesanywhere:CreateProfile", "rolesanywhere:ImportCrl", "rolesanywhere:TagResource"]
        Resource  = "*"
        Condition = local.project_request_tag
      },
      {
        Sid    = "ChangeTaggedRolesAnywhere"
        Effect = "Allow"
        Action = [
          "rolesanywhere:UpdateTrustAnchor",
          "rolesanywhere:DeleteTrustAnchor",
          "rolesanywhere:EnableTrustAnchor",
          "rolesanywhere:DisableTrustAnchor",
          "rolesanywhere:UpdateProfile",
          "rolesanywhere:DeleteProfile",
          "rolesanywhere:EnableProfile",
          "rolesanywhere:DisableProfile",
          "rolesanywhere:UpdateCrl",
          "rolesanywhere:DeleteCrl",
          "rolesanywhere:EnableCrl",
          "rolesanywhere:DisableCrl",
          "rolesanywhere:TagResource",
          "rolesanywhere:UntagResource",
        ]
        Resource = [
          "${local.ra_arn}:trust-anchor/*",
          "${local.ra_arn}:profile/*",
          "${local.ra_arn}:crl/*",
        ]
        Condition = local.project_resource_tag
      },
    ]
  }

  # --------------------------------------------------------- apply: sensors
  #
  # AWS sensors (fleet stack, modules/sensor-aws and sensor-aws-network) are
  # plain EC2: a VPC, a security group, an instance and sometimes an Elastic
  # IP on a network interface of its own. The `ec2` policy above already
  # allows all of that on resources tagged Project = deckhead, except for two
  # things added here:
  #   - network interfaces as resources in their own right (the mgmt node has
  #     none), and
  #   - regions. The statements that cannot be scoped by tag name resources by
  #     ARN, and an ARN names a region. They are repeated for every region
  #     sensors may be in: `region`, and those in var.sensor_regions.
  # Nothing here touches IAM: a sensor instance has no instance profile, so
  # creating one needs no iam:PassRole.
  sensor_regions = sort(distinct(concat([local.region], var.sensor_regions)))

  in_sensor_regions = { "aws:RequestedRegion" = local.sensor_regions }

  sensor_interface_actions = [
    "ec2:CreateNetworkInterface",
    "ec2:DeleteNetworkInterface",
    "ec2:ModifyNetworkInterfaceAttribute",
  ]

  apply_sensors_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "CreateTaggedSensorInterface"
        Effect   = "Allow"
        Action   = "ec2:CreateNetworkInterface"
        Resource = "*"
        Condition = {
          StringEquals = merge(local.project_request_tag.StringEquals, local.in_sensor_regions)
        }
      },
      {
        # The interface once it exists, and the subnet and security group it
        # is created in. ModifyInstanceCreditSpecification keeps a burstable
        # sensor out of "unlimited" mode if that ever drifts.
        Sid      = "ChangeTaggedSensorInterface"
        Effect   = "Allow"
        Action   = concat(local.sensor_interface_actions, ["ec2:ModifyInstanceCreditSpecification"])
        Resource = "*"
        Condition = {
          StringEquals = merge(local.project_resource_tag.StringEquals, local.in_sensor_regions)
        }
      },
      {
        # As TagOnCreate in the ec2 policy, for every sensor region and with
        # network interfaces added.
        Sid      = "TagSensorPartsOnCreate"
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = [for r in local.sensor_regions : "arn:${local.partition}:ec2:${r}:*:*/*"]
        Condition = {
          StringEquals = {
            "aws:RequestTag/Project" = "deckhead"
            "ec2:CreateAction" = [
              "CreateVpc",
              "CreateSubnet",
              "CreateInternetGateway",
              "CreateRouteTable",
              "CreateSecurityGroup",
              "AuthorizeSecurityGroupIngress",
              "AuthorizeSecurityGroupEgress",
              "CreateNetworkInterface",
              "RunInstances",
              "AllocateAddress",
            ]
          }
        }
      },
      {
        # What RunInstances touches that carries no tag at launch: the public
        # image, the root volume, and the interface EC2 makes for an instance
        # that brings none.
        Sid    = "LaunchUntaggedSensorParts"
        Effect = "Allow"
        Action = "ec2:RunInstances"
        Resource = flatten([for r in local.sensor_regions : [
          "arn:${local.partition}:ec2:${r}::image/*",
          "arn:${local.partition}:ec2:${r}:${local.account_id}:network-interface/*",
          "arn:${local.partition}:ec2:${r}:${local.account_id}:volume/*",
        ]])
      },
      # There is no statement for associating an Elastic IP. A sensor's
      # address goes on an interface Terraform creates with the Project tag,
      # so ChangeTaggedDeckhead in the ec2 policy covers the address and the
      # interface in every region. A statement on network-interface/* would
      # let the role point a deckhead address at any interface in the account.
    ]
  }

  apply_policies = {
    state    = local.apply_state_policy
    ec2      = local.apply_ec2_policy
    iam      = local.apply_iam_policy
    services = local.apply_services_policy
    sensors  = local.apply_sensors_policy
  }
}

resource "aws_iam_policy" "read" {
  name        = "deckhead-gha-read"
  description = "Deckhead CI: read what terraform plan needs for the core and fleet stacks."
  policy      = jsonencode(local.read_policy)
}

resource "aws_iam_policy" "apply" {
  for_each = local.apply_policies

  name        = "deckhead-gha-apply-${each.key}"
  description = "Deckhead CI: apply permissions (${each.key})."
  policy      = jsonencode(each.value)
}

resource "aws_iam_role_policy_attachment" "plan_read" {
  role       = aws_iam_role.plan.name
  policy_arn = aws_iam_policy.read.arn
}

resource "aws_iam_role_policy_attachment" "apply_read" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.read.arn
}

resource "aws_iam_role_policy_attachment" "apply" {
  for_each = aws_iam_policy.apply

  role       = aws_iam_role.apply.name
  policy_arn = each.value.arn
}
