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

# A new sensor that signed in at once would be ahead of the apply that adds
# its address to the origin tripwire, and would be reported as a stolen
# certificate (seen on the first rebuild after the tripwires existed).
run "the_first_sign_in_waits_until_the_sensor_has_been_up_a_while" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]), "\nwhile (( $(cut -d. -f1 /proc/uptime) < 120 )); do sleep 5; done\n")
    error_message = "The fetch script must wait for 120 s of uptime."
  }

  assert {
    # The script signs in in one place, and the wait is before it.
    condition     = !strcontains(split("/proc/uptime", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]))[0], "credential-process") && length(split("credential-process", split("/proc/uptime", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]))[1])) == 2
    error_message = "The wait must come before the only place the signing helper is run."
  }
}

run "the_wait_can_be_changed_and_turned_off" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    first_sign_in_after_seconds = 0
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]), "/proc/uptime) < 0 ));")
    error_message = "first_sign_in_after_seconds = 0 must render a wait that ends at once."
  }
}

run "a_wait_longer_than_a_quarter_of_an_hour_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    first_sign_in_after_seconds = 901
  }

  expect_failures = [var.first_sign_in_after_seconds]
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

# --- EC2 ---------------------------------------------------------------------
#
# An AWS sensor gets the same cloud-config plus one wrapper script. The other
# providers' user data must not change because AWS was added: new user data
# replaces a sensor.

run "an_aws_sensor_gets_the_same_files_and_one_wrapper" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    sensor_id       = "aws-us-east-1-01"
    sensor_provider = "aws"
  }

  assert {
    condition = toset([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.path]) == toset([
      "/etc/deckhead/sensor.env", "/etc/deckhead/pki/sensor.crt", "/etc/deckhead/pki/sensor.key", "/usr/local/sbin/deckhead-fetch",
      "/usr/local/sbin/deckhead-aws-first-boot",
    ])
    error_message = "An AWS sensor gets the four contract files and the EC2 wrapper."
  }

  assert {
    condition = alltrue([for f in yamldecode(nonsensitive(output.user_data)).write_files :
      f.owner == "root:root" && contains(["0600", "0700"], f.permissions)
    ])
    error_message = "Every file cloud-init writes is root-only."
  }

  assert {
    condition     = yamldecode(nonsensitive(output.user_data)).runcmd == [["chmod", "0700", "/etc/deckhead/pki"], ["/usr/local/sbin/deckhead-aws-first-boot"]]
    error_message = "cloud-init runs the wrapper and nothing after it."
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/etc/deckhead/sensor.env"]), "SENSOR_PROVIDER=aws\n")
    error_message = "The sensor is told which provider it is on."
  }

  assert {
    condition     = output.user_data_bytes < 12000
    error_message = "user_data must stay under 12 kB (EC2's limit is 16 KiB)."
  }

  assert {
    condition     = !can(regex("(AKIA|ASIA)[0-9A-Z]{16}|(?i)aws_secret_access_key|aws_access_key_id|aws_session_token", nonsensitive(output.user_data)))
    error_message = "An AWS sensor's user_data carries no AWS credentials either: it signs in with its certificate."
  }
}

run "the_ec2_wrapper_fails_closed_and_ends_in_the_shared_fetch" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    sensor_id       = "aws-us-east-1-01"
    sensor_provider = "aws"
  }

  assert {
    condition     = strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"]), "\nset -euo pipefail\n")
    error_message = "The wrapper must stop at the first error."
  }

  assert {
    condition     = endswith(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"]), "\n/usr/local/sbin/deckhead-fetch\n")
    error_message = "The wrapper ends by running the same fetch script every sensor runs."
  }

  assert {
    # A token from a PUT, then the address with that token: version 2 only.
    condition     = length(regexall("(?s)-X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: [0-9]+' \"\\$md/api/token\".*-H \"X-aws-ec2-metadata-token: \\$token\" \"\\$md/meta-data/public-ipv4\"", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"]))) == 1
    error_message = "The public address is asked of the metadata service with a session token (IMDSv2), which is all the instance allows."
  }

  assert {
    condition     = !can(regex("security-credentials|iam/|curl[^\n|]*\\|\\s*(ba)?sh|--insecure|\\s-k\\s", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"])))
    error_message = "The wrapper reads one address from the metadata service: no credentials, no pipe-to-shell."
  }

  assert {
    condition     = length(regexall("http://", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"]))) == 1 && strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"]), "md=http://169.254.169.254/latest\n")
    error_message = "The only plain-HTTP address in the wrapper is the link-local metadata service."
  }

  assert {
    # Disabled stops it now and at the next boot; masked stops anything else
    # from starting it. Both lines have to be there.
    condition = alltrue([
      for needle in [
        "systemctl disable --now snap.amazon-ssm-agent.amazon-ssm-agent.service",
        "systemctl mask snap.amazon-ssm-agent.amazon-ssm-agent.service",
      ] : strcontains(one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-aws-first-boot"]), needle)
    ])
    error_message = "The wrapper disables and masks the Systems Manager agent of Ubuntu's EC2 image, so the account cannot be given a shell on a sensor."
  }

  assert {
    # Every download goes through the one function that runs curl, so the
    # flags on that line are the flags of every download.
    condition     = length(regexall("curl -fsS --proto '=https' --tlsv1\\.2 ", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]))) == 1 && length(regexall("curl -", one([for f in yamldecode(nonsensitive(output.user_data)).write_files : f.content if f.path == "/usr/local/sbin/deckhead-fetch"]))) == 1
    error_message = "The fetch script runs curl in one place, and it accepts HTTPS with TLS 1.2 or later and nothing else."
  }
}

run "other_providers_do_not_get_the_ec2_wrapper" {
  command = apply

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    sensor_id       = "do-nyc3-01"
    sensor_provider = "digitalocean"
  }

  assert {
    condition     = length(yamldecode(nonsensitive(output.user_data)).write_files) == 4 && !strcontains(nonsensitive(output.user_data), "deckhead-aws-first-boot")
    error_message = "A DigitalOcean sensor's user_data has no trace of the EC2 wrapper."
  }

  # The whole document, written out as it was before AWS support existed. If
  # this fails, the change replaces every running DigitalOcean and Linode
  # sensor: mean it, and say so in the pull request.
  assert {
    condition = yamldecode(nonsensitive(output.user_data)) == {
      ssh_pwauth      = false
      disable_root    = true
      package_update  = false
      package_upgrade = false
      write_files     = yamldecode(nonsensitive(output.user_data)).write_files
      runcmd          = [["chmod", "0700", "/etc/deckhead/pki"], ["/usr/local/sbin/deckhead-fetch"]]
    }
    error_message = "The cloud-config of a non-AWS sensor has exactly the keys and commands it had before."
  }
}

run "an_unknown_provider_is_refused" {
  command = plan

  module {
    source = "../../modules/sensor-cloudinit"
  }

  variables {
    sensor_provider = "hetzner"
  }

  expect_failures = [var.sensor_provider]
}
