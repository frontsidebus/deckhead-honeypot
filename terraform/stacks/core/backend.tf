# Partial configuration: the bucket and key ARN are account-specific and come
# from backend.hcl (see backend.hcl.example).
#   terraform init -backend-config=backend.hcl
terraform {
  backend "s3" {}
}
