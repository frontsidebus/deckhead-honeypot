# sensor-cloudinit: small, complete, fail-closed, and free of AWS keys.

variables {
  sensor_id        = "li-us-east-01"
  sensor_provider  = "linode"
  aws_region       = "us-east-1"
  raw_bucket       = "deckhead-raw-000000000000"
  artifacts_bucket = "deckhead-artifacts-000000000000"
  bundle_key       = "sensor/bundle-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.zip"
  bundle_sha256    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  trust_anchor_arn = "arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/11111111-1111-1111-1111-111111111111"
  profile_arn      = "arn:aws:rolesanywhere:us-east-1:000000000000:profile/22222222-2222-2222-2222-222222222222"
  role_arn         = "arn:aws:iam::000000000000:role/deckhead-sensor"
  bait_seed        = "testseedtestseedtestseedtestseedtestseedtestseed"
  # Sized like a real P-256 leaf and PKCS#8 key; placeholders, not key material.
  certificate_pem = "-----BEGIN CERTIFICATE-----\nMIICTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTT\nESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTE\nSTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTES\nTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST\nTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTT\nESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTE\nSTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTES\nTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST\nTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTT\nESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTE\n-----END CERTIFICATE-----\n"
  private_key_pem = "TEST-PLACEHOLDER-NOT-A-KEY\n${join("\n", [for i in range(3) : "TESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST"])}\nTEST-PLACEHOLDER-END\n"
}

run "user_data_is_small_and_complete" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  assert {
    condition     = output.user_data_bytes < 12000
    error_message = "user_data must stay under 12 kB (Linode's limit is 16 KiB)."
  }

  assert {
    condition     = startswith(nonsensitive(output.user_data), "#cloud-config\n")
    error_message = "user_data must be cloud-config."
  }

  assert {
    condition = output.sensor_env_keys == [
      "SENSOR_ID", "SENSOR_PROVIDER", "AWS_REGION", "RAW_BUCKET", "ARTIFACTS_BUCKET",
      "BUNDLE_KEY", "BUNDLE_SHA256", "TRUST_ANCHOR_ARN", "PROFILE_ARN", "ROLE_ARN",
      "BAIT_SEED", "PERSONA", "ADMIN_SSH_PORT",
    ]
    error_message = "sensor.env keys must match ARCHITECTURE.md section 7."
  }

  assert {
    condition = alltrue([for f in yamldecode(nonsensitive(output.user_data)).write_files :
      f.owner == "root:root" && contains(["0600", "0700"], f.permissions)
    ])
    error_message = "Every file cloud-init writes is root-only."
  }

  assert {
    condition = toset([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.path]) == toset([
      "/etc/deckhead/sensor.env", "/etc/deckhead/pki/sensor.crt", "/etc/deckhead/pki/sensor.key", "/usr/local/sbin/deckhead-fetch",
    ])
    error_message = "cloud-init writes exactly the four contract files."
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), "ADMIN_SSH_PORT=\n")
    error_message = "ADMIN_SSH_PORT is empty by default."
  }

  assert {
    condition     = !can(yamldecode(nonsensitive(output.user_data)).users) && yamldecode(nonsensitive(output.user_data)).ssh_pwauth == false
    error_message = "No admin user and no password logins by default."
  }
}

run "no_aws_keys_in_user_data" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  assert {
    condition     = !can(regex("(AKIA|ASIA)[0-9A-Z]{16}", nonsensitive(output.user_data)))
    error_message = "user_data must not contain an AWS access key id."
  }

  assert {
    condition     = !can(regex("(?i)aws_secret_access_key|aws_access_key_id|aws_session_token", nonsensitive(output.user_data)))
    error_message = "user_data must not carry static AWS credentials."
  }
}

run "fetch_script_fails_closed_and_is_pinned" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]), "\nset -euo pipefail\n")
    error_message = "The fetch script must stop at the first error."
  }

  assert {
    condition = alltrue([
      for needle in [
        "https://rolesanywhere.amazonaws.com/releases/1.8.6/X86_64/Linux/Amzn2023/aws_signing_helper",
        "echo \"3553fdc515e5682541a9ebdd37031ec7f461169aa13ccbb6fbd5b7259644113d  $work/helper\" | sha256sum -c --quiet -",
      ] : strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]), needle)
    ])
    error_message = "The signing helper is pinned by version and sha256."
  }

  assert {
    # Order in the script: verify the bundle, then unpack, then run.
    condition     = length(regexall("(?s)echo \"\\$BUNDLE_SHA256  \\$work/bundle\\.zip\" \\| sha256sum -c --quiet -\n.*zipfile -e .*exec /bin/bash /opt/deckhead/sensor/bootstrap\\.sh\n$", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]))) == 1
    error_message = "The bundle must be verified against BUNDLE_SHA256 before it is unpacked and run."
  }

  assert {
    condition     = !can(regex("curl[^\n|]*\\|\\s*(ba)?sh|--insecure|\\s-k\\s|http://", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"])))
    error_message = "No pipe-to-shell, no TLS bypass, no plain HTTP."
  }

  assert {
    condition     = yamldecode(nonsensitive(output.user_data)).runcmd[length(yamldecode(nonsensitive(output.user_data)).runcmd) - 1] == ["/usr/local/sbin/deckhead-fetch"]
    error_message = "cloud-init runs the fetch script and nothing after it."
  }
}

run "admin_ssh_needs_keys" {
  command = plan

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    admin_ssh_port = 22222
  }

  expect_failures = [output.user_data]
}

run "admin_ssh_with_keys" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    admin_ssh_port        = 22222
    admin_ssh_public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST operator"]
  }

  assert {
    condition     = yamldecode(nonsensitive(output.user_data)).users[0].name == "deckadmin" && yamldecode(nonsensitive(output.user_data)).users[0].lock_passwd == true
    error_message = "Admin access is one key-only user."
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), "ADMIN_SSH_PORT=22222\n")
    error_message = "ADMIN_SSH_PORT reaches sensor.env."
  }
}

run "admin_port_cannot_be_a_honeypot_port" {
  command = plan

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    admin_ssh_port        = 8080
    admin_ssh_public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST operator"]
  }

  expect_failures = [var.admin_ssh_port]
}

run "oversize_user_data_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    max_user_data_bytes = 2000
  }

  expect_failures = [output.user_data]
}

run "unsafe_bait_seed_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    bait_seed = "seed with spaces and $(subshell) in it"
  }

  expect_failures = [var.bait_seed]
}
