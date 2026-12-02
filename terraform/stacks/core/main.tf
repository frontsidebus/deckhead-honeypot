locals {
  console_host = "${var.console_label}.${var.zone}"
  grafana_host = "${var.grafana_label}.${var.zone}"
}

module "logging" {
  source = "../../modules/logging"

  raw_lock_days      = var.raw_lock_days
  raw_retention_days = var.raw_retention_days
  raw_size_alarm_gb  = var.raw_size_alarm_gb
  alarm_email        = var.alarm_email

  # A null argument keeps the module's default.
  silence_alarm_hours = var.silence_alarm_hours
}

module "mgmt" {
  source = "../../modules/mgmt"

  instance_type     = var.instance_type
  data_volume_gb    = var.data_volume_gb
  web_ingress_cidrs = var.web_ingress_cidrs
  enable_flow_logs  = var.enable_flow_logs

  raw_bucket_name       = module.logging.raw_bucket_name
  index_bucket_name     = module.logging.index_bucket_name
  artifacts_bucket_name = module.logging.artifacts_bucket_name
  queue_urls            = module.logging.queue_urls
  queue_arns            = module.logging.queue_arns

  console_host      = local.console_host
  grafana_host      = local.grafana_host
  id_host           = var.id_host
  letsencrypt_email = var.letsencrypt_email
  console_group     = var.console_group
  grafana_group     = var.grafana_group
  sensor_ids        = var.sensor_ids
}

# The fleet-wide bait seed (ARCHITECTURE.md section 6). Generated here, so it
# is stored in this stack's Terraform state as well as in SSM; the fleet
# stack reads it from the `bait_seed` output. That is why the state bucket is
# KMS-encrypted and readable only by the CI roles. Changing the seed changes
# every bait token, which breaks attribution of tokens already handed out:
# do not rotate it casually.
resource "random_password" "bait_seed" {
  length  = 48
  special = false
}

resource "aws_ssm_parameter" "bait_seed" {
  name        = "/deckhead/bait-seed"
  description = "Fleet-wide seed for bait token derivation (lib/deckhead_bait)."
  type        = "SecureString"
  value       = random_password.bait_seed.result
}

locals {
  # An unset CI secret arrives as an empty string, not null.
  manage_dns = try(length(var.cloudflare_zone_id), 0) > 0
}

# DNS for the mgmt node, when the zone is on Cloudflare. The zone itself and
# every record that is not Deckhead's live in terraform/stacks/zone.
module "dns" {
  source = "../../modules/dns-cloudflare"
  count  = local.manage_dns ? 1 : 0

  zone_id = var.cloudflare_zone_id
  records = {
    for r in module.mgmt.dns_records :
    "${r.type}/${r.name}" => { name = r.name, type = r.type, content = r.value }
  }
}
