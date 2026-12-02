# The mgmt bundle: mgmt/, apps/console/, lib/ and detections/ zipped with
# their repo-relative paths, uploaded as mgmt/bundle-<sha256>.zip and
# announced in /deckhead/mgmt/bundle for deckhead-sync to pick up.
#
# Why not archive_file: its `source { content = file(...) }` form cannot carry
# binary files (the console ships .woff2 fonts), and its `source_dir` form
# takes a single directory, records file modes as they happen to be on disk
# (so the hash moves with the umask of whoever checked the repo out) and has
# no way to select four directories without a staging copy. A small script
# (scripts/build_bundle.py, standard library only) builds the zip instead,
# with sorted entries, fixed timestamps, normalised modes and no compression,
# so the same commit gives the same sha256 on a laptop and in CI.
#
# Two steps, because plan and apply may run on different machines:
#   plan   - the `external` data source builds the zip and returns its sha256,
#            which fixes the object key and the SSM pointer in the plan.
#   apply  - if the sha256 is new, terraform_data rebuilds the zip (a saved
#            plan does not re-run data sources, so the file from the plan step
#            may not exist here) and fails if the result does not match the
#            planned sha256. Only then is it uploaded.
# Requires python3 wherever terraform runs.

locals {
  bundle_root   = coalesce(var.bundle_source_root, "${path.module}/../../..")
  bundle_dirs   = ["mgmt", "apps/console", "lib", "detections"]
  bundle_output = "${path.module}/.build/mgmt-bundle.zip"
  bundle_script = "${path.module}/scripts/build_bundle.py"

  mgmt_bundle_sha256 = data.external.mgmt_bundle.result.sha256
  mgmt_bundle_key    = "mgmt/bundle-${local.mgmt_bundle_sha256}.zip"
}

data "external" "mgmt_bundle" {
  program = ["python3", local.bundle_script, "--external"]

  query = {
    root   = local.bundle_root
    output = local.bundle_output
    dirs   = join(",", local.bundle_dirs)
  }
}

resource "terraform_data" "mgmt_bundle" {
  triggers_replace = local.mgmt_bundle_sha256

  provisioner "local-exec" {
    command = "python3 \"$BUNDLE_SCRIPT\" --root \"$BUNDLE_ROOT\" --output \"$BUNDLE_OUTPUT\" --dirs \"$BUNDLE_DIRS\" --expect-sha256 \"$BUNDLE_SHA256\""

    environment = {
      BUNDLE_SCRIPT = local.bundle_script
      BUNDLE_ROOT   = local.bundle_root
      BUNDLE_OUTPUT = local.bundle_output
      BUNDLE_DIRS   = join(",", local.bundle_dirs)
      BUNDLE_SHA256 = local.mgmt_bundle_sha256
    }
  }
}

resource "aws_s3_object" "mgmt_bundle" {
  bucket             = module.logging.artifacts_bucket_name
  key                = local.mgmt_bundle_key
  source             = local.bundle_output
  content_type       = "application/zip"
  checksum_algorithm = "SHA256"

  depends_on = [terraform_data.mgmt_bundle]
}

# Publishing this pointer is what makes a new bundle current. The node picks
# it up on its next deckhead-sync run (boot, or SSM Run Command from CI).
resource "aws_ssm_parameter" "mgmt_bundle" {
  name        = "/deckhead/mgmt/bundle"
  description = "Current mgmt bundle: artifacts bucket key and sha256."
  type        = "String"

  value = jsonencode({
    key    = aws_s3_object.mgmt_bundle.key
    sha256 = local.mgmt_bundle_sha256
  })
}
