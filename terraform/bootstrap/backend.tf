# After the first (local-state) apply, copy this file to backend.tf, copy
# backend.hcl.example to backend.hcl and fill it in, then run:
#   terraform init -migrate-state -backend-config=backend.hcl
terraform {
  backend "s3" {}
}
