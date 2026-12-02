# Run from the repo root so this file is picked up for every directory:
#   tflint --init
#   tflint --recursive
# or per stack: tflint --chdir=terraform/stacks/core

config {
  # Follow the local modules a stack calls, so issues inside
  # terraform/modules/* are reported with the stack's real inputs.
  call_module_type = "local"
}

plugin "terraform" {
  enabled = true
  preset  = "recommended"
}

plugin "aws" {
  enabled = true
  version = "0.49.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}

# Beyond the recommended preset: every variable and output is documented,
# and names are snake_case.
rule "terraform_documented_variables" {
  enabled = true
}

rule "terraform_documented_outputs" {
  enabled = true
}

rule "terraform_naming_convention" {
  enabled = true
  format  = "snake_case"
}
