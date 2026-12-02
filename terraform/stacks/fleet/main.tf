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

  sensor_ids = sort(keys(var.sensors))
  do_sensors = { for id, s in var.sensors : id => s if s.provider == "digitalocean" }
  li_sensors = { for id, s in var.sensors : id => s if s.provider == "linode" }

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
# ARCHITECTURE.md says archive_file. That cannot be used here: with `source`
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
  admin_cidrs    = var.admin_cidrs
  admin_ssh_port = var.admin_ssh_port
}
