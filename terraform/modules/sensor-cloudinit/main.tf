# Renders the cloud-config for one sensor. The DigitalOcean, Linode and AWS
# modules take the result as an opaque string. It is the same for every
# provider except for one wrapper script on EC2 (local.aws below).
#
# The output carries the sensor's private key and the bait seed. It is
# therefore sensitive in Terraform, readable from the instance metadata
# service on the sensor (the host firewall keeps containers away from it),
# and visible to anyone with API access to the cloud account.

locals {
  # Contract section 7. Values are validated to be safe unquoted, because the
  # file is read by bash, by systemd EnvironmentFile and by docker env_file.
  sensor_env = {
    SENSOR_ID        = var.sensor_id
    SENSOR_PROVIDER  = var.sensor_provider
    AWS_REGION       = var.aws_region
    RAW_BUCKET       = var.raw_bucket
    ARTIFACTS_BUCKET = var.artifacts_bucket
    BUNDLE_KEY       = var.bundle_key
    BUNDLE_SHA256    = var.bundle_sha256
    TRUST_ANCHOR_ARN = var.trust_anchor_arn
    PROFILE_ARN      = var.profile_arn
    ROLE_ARN         = var.role_arn
    BAIT_SEED        = var.bait_seed
    PERSONA          = var.persona
    ADMIN_SSH_PORT   = var.admin_ssh_port == null ? "" : tostring(var.admin_ssh_port)
  }

  sensor_env_order = [
    "SENSOR_ID", "SENSOR_PROVIDER", "AWS_REGION", "RAW_BUCKET", "ARTIFACTS_BUCKET",
    "BUNDLE_KEY", "BUNDLE_SHA256", "TRUST_ANCHOR_ARN", "PROFILE_ARN", "ROLE_ARN",
    "BAIT_SEED", "PERSONA", "ADMIN_SSH_PORT",
  ]

  sensor_env_file = join("", [for k in local.sensor_env_order : "${k}=${local.sensor_env[k]}\n"])

  fetch_script = templatefile("${path.module}/templates/deckhead-fetch.sh", {
    helper_version = var.signing_helper_version
    helper_sha256  = var.signing_helper_sha256

    sign_in_after_seconds = var.first_sign_in_after_seconds
  })

  admin_enabled = var.admin_ssh_port != null

  # EC2 needs two things done before the shared first-boot script; the wrapper
  # says what and why. It is added for AWS sensors only, so the user data of
  # every other sensor is byte for byte what it was (new user data replaces a
  # sensor).
  aws = var.sensor_provider == "aws"

  first_boot = local.aws ? "/usr/local/sbin/deckhead-aws-first-boot" : "/usr/local/sbin/deckhead-fetch"

  cloud_config = merge(
    {
      ssh_pwauth      = false
      disable_root    = true
      package_update  = false
      package_upgrade = false
      write_files = concat([
        {
          path        = "/etc/deckhead/sensor.env"
          owner       = "root:root"
          permissions = "0600"
          content     = local.sensor_env_file
        },
        {
          path        = "/etc/deckhead/pki/sensor.crt"
          owner       = "root:root"
          permissions = "0600"
          content     = var.certificate_pem
        },
        {
          path        = "/etc/deckhead/pki/sensor.key"
          owner       = "root:root"
          permissions = "0600"
          content     = var.private_key_pem
        },
        {
          path        = "/usr/local/sbin/deckhead-fetch"
          owner       = "root:root"
          permissions = "0700"
          content     = local.fetch_script
        },
        ], local.aws ? [
        {
          path        = "/usr/local/sbin/deckhead-aws-first-boot"
          owner       = "root:root"
          permissions = "0700"
          content     = file("${path.module}/templates/deckhead-aws-first-boot.sh")
        },
      ] : [])
      runcmd = [
        ["chmod", "0700", "/etc/deckhead/pki"],
        [local.first_boot],
      ]
    },
    local.admin_enabled ? {
      users = [
        {
          name                = "deckadmin"
          groups              = "sudo"
          shell               = "/bin/bash"
          lock_passwd         = true
          sudo                = "ALL=(ALL) NOPASSWD:ALL"
          ssh_authorized_keys = var.admin_ssh_public_keys
        },
      ]
    } : {}
  )

  user_data = "#cloud-config\n${yamlencode(local.cloud_config)}"
}
