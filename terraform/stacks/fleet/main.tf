data "terraform_remote_state" "core" {
  backend = "s3"

  config = {
    bucket = var.core_state_bucket
    key    = var.core_state_key
    region = var.core_state_region
  }
}

locals {
  core = data.terraform_remote_state.core.outputs

  repo_root = abspath("${path.module}/../../..")

  sensor_ids  = sort(keys(var.sensors))
  do_sensors  = { for id, s in var.sensors : id => s if s.provider == "digitalocean" }
  li_sensors  = { for id, s in var.sensors : id => s if s.provider == "linode" }
  aws_sensors = { for id, s in var.sensors : id => s if s.provider == "aws" }

  # One sensor network per AWS region that has a sensor. The types are passed
  # so that the subnet lands in a zone that offers them; the default is named
  # here because a sensor with no size gets it (modules/sensor-aws).
  aws_default_instance_type = "t3.small"
  aws_sensor_regions = {
    for region in distinct([for id, s in local.aws_sensors : s.region]) : region => sort(distinct([
      for id, s in local.aws_sensors : coalesce(s.size, local.aws_default_instance_type) if s.region == region
    ]))
  }

  admin_enabled  = length(var.admin_cidrs) > 0
  admin_ssh_port = local.admin_enabled ? var.admin_ssh_port : null

  bundle_dirs   = ["sensor", "apps/decoy", "lib"]
  bundle_output = "${path.module}/.build/sensor-bundle.zip"
  bundle_script = "${path.module}/scripts/build_bundle.py"
  bundle_sha256 = data.external.sensor_bundle.result.sha256
  bundle_key    = "sensor/bundle-${local.bundle_sha256}.zip"
}

# --- Sensor bundle ----------------------------------------------------------
#
# archive_file cannot be used here (ARCHITECTURE.md section 4): with `source`
# blocks it only takes text through file(), and with source_dir it takes one
# directory, cannot keep three top-level names and writes host-dependent
# metadata. scripts/build_bundle.py (same behaviour as the core stack's copy)
# writes a zip with sorted entries, fixed timestamps, normalised modes and no
# compression, so one commit gives one sha256 on a laptop and in CI.
#
# Two steps, because plan and apply may run on different machines:
#   plan   - the `external` data source builds the zip and returns its
#            sha256, which fixes the object key and every sensor's user_data.
#   apply  - terraform_data rebuilds the zip (a saved plan does not re-run
#            data sources) and fails if it does not match the planned sha256.
#            Only then is it uploaded.
# Requires python3 wherever terraform runs.

data "external" "sensor_bundle" {
  program = [var.bundle_python, local.bundle_script, "--external"]

  query = {
    root   = local.repo_root
    output = local.bundle_output
    dirs   = join(",", local.bundle_dirs)
  }
}

resource "terraform_data" "sensor_bundle" {
  triggers_replace = local.bundle_sha256

  provisioner "local-exec" {
    command = "\"$BUNDLE_PYTHON\" \"$BUNDLE_SCRIPT\" --root \"$BUNDLE_ROOT\" --output \"$BUNDLE_OUTPUT\" --dirs \"$BUNDLE_DIRS\" --expect-sha256 \"$BUNDLE_SHA256\""

    environment = {
      BUNDLE_PYTHON = var.bundle_python
      BUNDLE_SCRIPT = local.bundle_script
      BUNDLE_ROOT   = local.repo_root
      BUNDLE_OUTPUT = local.bundle_output
      BUNDLE_DIRS   = join(",", local.bundle_dirs)
      BUNDLE_SHA256 = local.bundle_sha256
    }
  }
}

resource "aws_s3_object" "sensor_bundle" {
  bucket             = local.core.artifacts_bucket_name
  key                = local.bundle_key
  source             = local.bundle_output
  content_type       = "application/zip"
  checksum_algorithm = "SHA256"

  depends_on = [terraform_data.sensor_bundle]

  lifecycle {
    precondition {
      condition     = can(regex("^[0-9a-f]{64}$", local.bundle_sha256))
      error_message = "build_bundle.py did not return a sha256."
    }
  }
}

# --- Identity ---------------------------------------------------------------

module "identity" {
  source = "../../modules/sensor-identity"

  sensor_ids               = toset(local.sensor_ids)
  sensor_cn_pattern        = var.sensor_cn_pattern
  raw_bucket_name          = local.core.raw_bucket_name
  artifacts_bucket_name    = local.core.artifacts_bucket_name
  cert_validity_hours      = var.cert_validity_hours
  cert_early_renewal_hours = var.cert_early_renewal_hours
}

# --- Per-sensor user data ---------------------------------------------------

module "cloudinit" {
  source   = "../../modules/sensor-cloudinit"
  for_each = var.sensors

  sensor_id        = each.key
  sensor_provider  = each.value.provider
  aws_region       = local.core.region
  raw_bucket       = local.core.raw_bucket_name
  artifacts_bucket = local.core.artifacts_bucket_name
  bundle_key       = aws_s3_object.sensor_bundle.key
  bundle_sha256    = local.bundle_sha256
  trust_anchor_arn = module.identity.trust_anchor_arn
  profile_arn      = module.identity.profile_arn
  role_arn         = module.identity.role_arn
  bait_seed        = local.core.bait_seed
  persona          = each.value.persona

  admin_ssh_port        = local.admin_ssh_port
  admin_ssh_public_keys = local.admin_enabled ? var.admin_ssh_public_keys : []

  certificate_pem = module.identity.sensor_certs[each.key].certificate_pem
  private_key_pem = module.identity.sensor_certs[each.key].private_key_pem

  # A null argument keeps the module's pinned default.
  signing_helper_version = var.signing_helper_version
  signing_helper_sha256  = var.signing_helper_sha256

  first_sign_in_after_seconds = var.sensor_first_sign_in_after_seconds
}

# --- Scheduled rebuild ------------------------------------------------------
#
# A sensor is attacker-facing and nobody can log in to it, so the cheapest
# answer to "is it still clean?" is to throw it away regularly. time_rotating
# is recreated by the first plan after its rotation time has passed; its new
# id is the rebuild token, and each sensor module replaces its instance when
# the token changes. The new instance is created before the old one is
# destroyed, so the sensor id is never dark. The exceptions are a Linode or
# AWS sensor with a reserved IP, which is dark for a few minutes
# (modules/sensor-linode and modules/sensor-aws say why).
#
# Half a day is taken off the period: the workflow runs at the same time every
# week, and a token created during last week's run would otherwise be a few
# minutes short of expiring and wait a whole further week.
#
# Adding this to a running fleet replaces nothing: the first token is only
# recorded. Raw logs are in S3 and the index is on the mgmt node, so a rebuild
# loses at most what Vector had not shipped yet (its batches close after 60 s).

resource "time_rotating" "rebuild" {
  count = var.rebuild_every_days > 0 ? 1 : 0

  rotation_hours = var.rebuild_every_days * 24 - 12
}

locals {
  rebuild_token = var.rebuild_every_days > 0 ? time_rotating.rebuild[0].id : "off"
}

# --- Sensors ----------------------------------------------------------------

module "sensor_digitalocean" {
  source   = "../../modules/sensor-digitalocean"
  for_each = local.do_sensors

  sensor_id      = each.key
  region         = each.value.region
  size           = each.value.size
  reserved_ip    = each.value.reserved_ip
  user_data      = module.cloudinit[each.key].user_data
  rebuild_token  = local.rebuild_token
  admin_cidrs    = var.admin_cidrs
  admin_ssh_port = var.admin_ssh_port
  ssh_key_ids    = var.digitalocean_ssh_key_ids
}

module "sensor_linode" {
  source   = "../../modules/sensor-linode"
  for_each = local.li_sensors

  sensor_id      = each.key
  region         = each.value.region
  type           = each.value.size
  reserved_ip    = each.value.reserved_ip
  user_data      = module.cloudinit[each.key].user_data
  rebuild_token  = local.rebuild_token
  admin_cidrs    = var.admin_cidrs
  admin_ssh_port = var.admin_ssh_port
}

# AWS sensors need no second provider configuration: since version 6 of the
# AWS provider every resource takes its own region, so each sensor is created
# in the region its entry names, with the credentials and default tags of the
# one `aws` provider in providers.tf. Terraform records the region with each
# resource, so removing a region's last sensor destroys it where it is.
#
# The network is not the mgmt node's: see modules/sensor-aws-network. The
# module is not called sensor_*, which is the name scripts/sensor-targets.sh
# looks for when it finishes a failed replacement; the network is never what
# is left over.
module "aws_sensor_network" {
  source   = "../../modules/sensor-aws-network"
  for_each = local.aws_sensor_regions

  region         = each.key
  vpc_cidr       = var.aws_sensor_vpc_cidr
  instance_types = each.value
}

module "sensor_aws" {
  source   = "../../modules/sensor-aws"
  for_each = local.aws_sensors

  sensor_id      = each.key
  region         = each.value.region
  instance_type  = each.value.size
  reserved_ip    = each.value.reserved_ip
  vpc_id         = module.aws_sensor_network[each.value.region].vpc_id
  subnet_id      = module.aws_sensor_network[each.value.region].subnet_id
  user_data      = module.cloudinit[each.key].user_data
  rebuild_token  = local.rebuild_token
  admin_cidrs    = var.admin_cidrs
  admin_ssh_port = var.admin_ssh_port
}

# --- Tripwires --------------------------------------------------------------
#
# Watches CloudTrail, from outside the sensors, for the sensor role doing
# anything a sensor never does. See modules/sensor-tripwire.

module "tripwire" {
  source = "../../modules/sensor-tripwire"

  role_arn         = module.identity.role_arn
  alerts_topic_arn = local.core.alerts_topic_arn

  watch_origin = length(var.sensors) > 0
  sensor_addresses = concat(
    [for id, m in module.sensor_digitalocean : m.own_ipv4_address],
    [for id, m in module.sensor_linode : m.own_ipv4_address],
    [for id, m in module.sensor_aws : m.own_ipv4_address],
  )
}
