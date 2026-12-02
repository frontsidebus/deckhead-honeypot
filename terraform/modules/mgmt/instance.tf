data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

locals {
  # Exactly the keys in ARCHITECTURE.md section 7, in that order.
  mgmt_env = join("\n", [
    "AWS_REGION=${local.region}",
    "RAW_BUCKET=${var.raw_bucket_name}",
    "INDEX_BUCKET=${var.index_bucket_name}",
    "ARTIFACTS_BUCKET=${var.artifacts_bucket_name}",
    "SQS_URL_COWRIE=${var.queue_urls["cowrie"]}",
    "SQS_URL_DECOY=${var.queue_urls["decoy"]}",
    "SQS_URL_SURICATA=${var.queue_urls["suricata"]}",
    "CONSOLE_HOST=${var.console_host}",
    "GRAFANA_HOST=${var.grafana_host}",
    "ID_HOST=${var.id_host}",
    "LETSENCRYPT_EMAIL=${var.letsencrypt_email}",
    "CONSOLE_GROUP=${var.console_group}",
    "GRAFANA_GROUP=${var.grafana_group}",
    "SENSOR_IDS=${join(",", var.sensor_ids)}",
  ])

  user_data = templatefile("${path.module}/templates/user_data.sh.tftpl", {
    awscli_version = var.awscli_version
    awscli_sha256  = var.awscli_sha256
    data_volume_id = aws_ebs_volume.data.id
    mgmt_env       = local.mgmt_env
    sync_script    = trimspace(file("${path.module}/files/deckhead-sync.sh"))
    sync_unit      = trimspace(file("${path.module}/files/deckhead-sync.service"))
  })
}

# user_data runs once, at first boot. This parameter carries the same
# settings afterwards: deckhead-sync rewrites /etc/deckhead/mgmt.env from it
# on every run, so a new sensor id or hostname reaches the node with the next
# deploy instead of needing a new instance.
resource "aws_ssm_parameter" "env" {
  name        = "/deckhead/mgmt/env"
  description = "Contents of /etc/deckhead/mgmt.env on the mgmt node (non-secret)."
  type        = "String"
  tier        = "Intelligent-Tiering"
  value       = local.mgmt_env
}

# Persistent state: letsencrypt account and certificates, Grafana, Quickwit
# cache. It outlives the instance. Destroying or replacing this volume (for
# example by changing availability_zone) loses that state and re-issues every
# certificate, which can run into Let's Encrypt rate limits; a final snapshot
# is taken as a last line of defence.
resource "aws_ebs_volume" "data" {
  availability_zone = local.az
  type              = "gp3"
  size              = var.data_volume_gb
  encrypted         = true
  final_snapshot    = true

  tags = { Name = "${var.name}-data" }
}

resource "aws_instance" "mgmt" {
  ami                         = data.aws_ssm_parameter.ubuntu.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.mgmt.id]
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  associate_public_ip_address = true
  monitoring                  = true
  ebs_optimized               = true

  # No key pair and no port 22: administration is through SSM only.

  user_data                   = local.user_data
  user_data_replace_on_change = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  tags = { Name = var.name }

  lifecycle {
    # ami: do not replace the node whenever Canonical publishes an image.
    # associate_public_ip_address: reads back false while the node is
    #   stopped, which would otherwise force a replacement.
    # user_data: it only runs at first boot, and applying a change in place
    #   stops and starts the instance for no effect. Settings reach the node
    #   through the SSM env parameter and the bundle instead. To roll out a
    #   change to user_data itself, replace the instance on purpose:
    #   terraform apply -replace='module.mgmt.aws_instance.mgmt'
    ignore_changes = [ami, associate_public_ip_address, user_data]

    precondition {
      condition     = length(local.user_data) <= 16384
      error_message = "Rendered user_data exceeds the 16 KiB EC2 limit."
    }
  }

  depends_on = [
    aws_iam_role_policy.instance,
    aws_iam_role_policy_attachment.ssm_core,
    aws_route_table_association.public,
  ]
}

resource "aws_volume_attachment" "data" {
  # The device name is only a hint on Nitro instances; user_data finds the
  # volume by its id.
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.mgmt.id

  # Detach cleanly when the instance is replaced rather than yanking a
  # mounted filesystem.
  stop_instance_before_detaching = true
}

resource "aws_eip" "mgmt" {
  domain = "vpc"

  tags = { Name = var.name }

  depends_on = [aws_internet_gateway.mgmt]
}

resource "aws_eip_association" "mgmt" {
  allocation_id = aws_eip.mgmt.id
  instance_id   = aws_instance.mgmt.id
}
