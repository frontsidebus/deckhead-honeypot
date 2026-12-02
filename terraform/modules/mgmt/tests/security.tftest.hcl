# Security invariants for the mgmt module, against a mock provider.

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
  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-1a", "us-east-1b"]
    }
  }
  mock_data "aws_ssm_parameter" {
    defaults = {
      value = "ami-0123456789abcdef0"
    }
  }
  # The provider still validates ARN-typed arguments under mocking.
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/deckhead-mgmt"
    }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-east-1:123456789012:log-group:/deckhead/mgmt/vpc-flow"
    }
  }
  mock_resource "aws_ebs_volume" {
    defaults = {
      id = "vol-0123456789abcdef0"
    }
  }
  mock_resource "aws_eip" {
    defaults = {
      public_ip = "203.0.113.10"
    }
  }
}

variables {
  raw_bucket_name       = "deckhead-raw-123456789012"
  index_bucket_name     = "deckhead-index-123456789012"
  artifacts_bucket_name = "deckhead-artifacts-123456789012"
  queue_urls = {
    cowrie   = "https://sqs.us-east-1.amazonaws.com/123456789012/deckhead-raw-cowrie"
    decoy    = "https://sqs.us-east-1.amazonaws.com/123456789012/deckhead-raw-decoy"
    suricata = "https://sqs.us-east-1.amazonaws.com/123456789012/deckhead-raw-suricata"
  }
  queue_arns = {
    cowrie   = "arn:aws:sqs:us-east-1:123456789012:deckhead-raw-cowrie"
    decoy    = "arn:aws:sqs:us-east-1:123456789012:deckhead-raw-decoy"
    suricata = "arn:aws:sqs:us-east-1:123456789012:deckhead-raw-suricata"
  }
  console_host      = "deckhead.example.test"
  grafana_host      = "deckhead-grafana.example.test"
  id_host           = "id.example.test"
  letsencrypt_email = "ops@example.test"
  sensor_ids        = ["do-nyc3-01", "li-us-east-01"]
}

run "instance_is_hardened" {
  command = apply

  assert {
    condition = (
      aws_instance.mgmt.metadata_options[0].http_tokens == "required" &&
      aws_instance.mgmt.metadata_options[0].http_put_response_hop_limit == 1
    )
    error_message = "IMDSv2 must be required with a hop limit of 1."
  }

  # key_name is optional+computed, so a mock provider invents a value for it
  # and the planned attribute cannot be asserted on. Check the source instead.
  assert {
    condition     = !can(regex("(?m)^\\s*key_name\\s*=", file("${path.module}/instance.tf")))
    error_message = "The mgmt node must not have an SSH key pair."
  }

  assert {
    condition     = aws_instance.mgmt.root_block_device[0].encrypted && aws_ebs_volume.data.encrypted
    error_message = "Root and data volumes must be encrypted."
  }

  assert {
    condition     = aws_instance.mgmt.monitoring && aws_instance.mgmt.ebs_optimized && aws_instance.mgmt.user_data_replace_on_change == false
    error_message = "Instance must have detailed monitoring, EBS optimisation and no replace-on-user_data-change."
  }

  assert {
    condition     = aws_instance.mgmt.vpc_security_group_ids == toset([aws_security_group.mgmt.id])
    error_message = "The instance must use only the dedicated security group."
  }

  assert {
    condition     = aws_ebs_volume.data.size == 40 && aws_volume_attachment.data.volume_id == aws_ebs_volume.data.id
    error_message = "The 40 GiB data volume must be attached."
  }
}

run "network_is_restricted" {
  command = apply

  assert {
    condition = length(aws_vpc_security_group_ingress_rule.web) == 2 && alltrue([
      for r in aws_vpc_security_group_ingress_rule.web :
      r.ip_protocol == "tcp" && contains([80, 443], r.from_port) && r.from_port == r.to_port
    ])
    error_message = "Ingress must be exactly tcp/80 and tcp/443 (never 22)."
  }

  assert {
    condition = length(aws_vpc_security_group_egress_rule.mgmt) == 5 && alltrue([
      for r in aws_vpc_security_group_egress_rule.mgmt :
      r.ip_protocol != "-1" && r.from_port == r.to_port && contains([80, 443, 53, 123], r.from_port)
    ])
    error_message = "Egress must be limited to 80, 443, DNS and NTP."
  }

  assert {
    condition = alltrue([
      for r in aws_vpc_security_group_egress_rule.mgmt :
      r.cidr_ipv4 == "10.87.0.2/32" if r.from_port == 53
    ])
    error_message = "DNS egress must go to the VPC resolver only."
  }

  assert {
    condition     = length(aws_flow_log.mgmt) == 1
    error_message = "Flow logs should be on by default."
  }
}

run "instance_role_is_least_privilege" {
  command = apply

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : [
        for a in flatten([s.Action]) : !strcontains(a, "*")
      ]
    ]))
    error_message = "Instance policy must not use action wildcards."
  }

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : [
        for a in flatten([s.Action]) : !startswith(a, "ssm:Put") && !startswith(a, "ssm:Delete") && !startswith(a, "ssm:Send")
      ]
    ]))
    error_message = "Instance role must not be able to write SSM parameters or send commands."
  }

  # Anything touching the raw bucket may only be s3:GetObject under raw/.
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement :
      flatten([s.Action]) == ["s3:GetObject"] && flatten([s.Resource]) == ["arn:aws:s3:::deckhead-raw-123456789012/raw/*"]
      if anytrue([for r in flatten([s.Resource]) : strcontains(r, "deckhead-raw-123456789012")])
    ])
    error_message = "Instance role must have read-only object access to the raw bucket (no Put, no Delete, no List)."
  }

  # Writes of any kind are confined to the index bucket.
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement :
      flatten([s.Resource]) == ["arn:aws:s3:::deckhead-index-123456789012/*"]
      if length(setintersection(flatten([s.Action]), ["s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"])) > 0
    ])
    error_message = "S3 writes and deletes must be limited to the index bucket."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement :
      flatten([s.Resource]) == ["arn:aws:s3:::deckhead-artifacts-123456789012/mgmt/*"] && flatten([s.Action]) == ["s3:GetObject"]
      if anytrue([for r in flatten([s.Resource]) : strcontains(r, "deckhead-artifacts-")])
    ])
    error_message = "Artifacts access must be s3:GetObject on mgmt/* only."
  }

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : [
        for r in flatten([s.Resource]) : r != "*"
      ]
    ]))
    error_message = "Instance policy must not use Resource *."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement :
      s.Condition.StringEquals["kms:ViaService"] == "ssm.us-east-1.amazonaws.com"
      if contains(flatten([s.Action]), "kms:Decrypt")
    ])
    error_message = "kms:Decrypt must be limited to use through SSM."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.ssm_core.policy_arn == "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    error_message = "The only managed policy should be AmazonSSMManagedInstanceCore."
  }
}

run "user_data_matches_the_host_contract" {
  command = apply

  assert {
    condition = [for line in split("\n", aws_ssm_parameter.env.value) : split("=", line)[0]] == [
      "AWS_REGION", "RAW_BUCKET", "INDEX_BUCKET", "ARTIFACTS_BUCKET",
      "SQS_URL_COWRIE", "SQS_URL_DECOY", "SQS_URL_SURICATA",
      "CONSOLE_HOST", "GRAFANA_HOST", "ID_HOST", "LETSENCRYPT_EMAIL",
      "CONSOLE_GROUP", "GRAFANA_GROUP", "SENSOR_IDS",
    ]
    error_message = "mgmt.env must contain exactly the keys in ARCHITECTURE.md section 7."
  }

  assert {
    condition     = strcontains(aws_ssm_parameter.env.value, "SENSOR_IDS=do-nyc3-01,li-us-east-01") && aws_ssm_parameter.env.type == "String"
    error_message = "SENSOR_IDS must be comma-separated and the env parameter a plain String."
  }

  assert {
    condition     = strcontains(aws_instance.mgmt.user_data, aws_ssm_parameter.env.value)
    error_message = "user_data must write the same mgmt.env as the SSM parameter."
  }

  assert {
    condition = (
      startswith(aws_instance.mgmt.user_data, "#!/bin/bash\n") &&
      strcontains(aws_instance.mgmt.user_data, "\nset -euo pipefail\n") &&
      strcontains(aws_instance.mgmt.user_data, "nvme-Amazon_Elastic_Block_Store_$vol_serial") &&
      strcontains(aws_instance.mgmt.user_data, "vol_serial=\"vol0123456789abcdef0\"") &&
      strcontains(aws_instance.mgmt.user_data, "cat > /usr/local/sbin/deckhead-sync <<") &&
      strcontains(aws_instance.mgmt.user_data, "cat > /etc/systemd/system/deckhead-sync.service <<") &&
      strcontains(aws_instance.mgmt.user_data, "sha256sum --check")
    )
    error_message = "user_data is missing a required part (strict mode, volume lookup, sync script, unit, checksum verification)."
  }

  assert {
    condition     = !can(regex("(?i)(client[-_]secret|BAIT_SEED|cookie[-_]secret|AWS_SECRET_ACCESS_KEY|BEGIN [A-Z ]*PRIVATE KEY)", aws_instance.mgmt.user_data))
    error_message = "user_data must not carry secrets."
  }

  assert {
    condition     = length(aws_instance.mgmt.user_data) <= 16384
    error_message = "user_data must fit the 16 KiB EC2 limit."
  }

  assert {
    condition = output.dns_records == [
      { name = "deckhead.example.test", type = "A", value = "203.0.113.10" },
      { name = "deckhead-grafana.example.test", type = "A", value = "203.0.113.10" },
    ]
    error_message = "dns_records must list an A record per public hostname pointing at the Elastic IP."
  }
}

run "flow_logs_can_be_disabled" {
  command = apply

  variables {
    enable_flow_logs = false
  }

  assert {
    condition     = length(aws_flow_log.mgmt) == 0 && length(aws_iam_role.flow) == 0 && length(aws_cloudwatch_log_group.flow) == 0
    error_message = "enable_flow_logs = false must remove the flow log, its role and its log group."
  }
}

run "rejects_values_unsafe_for_an_env_file" {
  command = plan

  variables {
    console_host  = "deckhead.example.test; reboot"
    console_group = "a b"
    sensor_ids    = ["DO-NYC3-01"]
  }

  expect_failures = [var.console_host, var.console_group, var.sensor_ids]
}
