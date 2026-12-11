# bootstrap

One-time account setup for Deckhead. Applied by hand with admin credentials,
never by CI: it creates the things CI itself depends on.

## What it creates

| Resource | Name | Notes |
|---|---|---|
| S3 bucket | `deckhead-tfstate-<account_id>` | Versioned, SSE-KMS, public access blocked, TLS only, rejects writes not encrypted with the state key, noncurrent versions expire after 90 days. `prevent_destroy`. |
| KMS key | `alias/deckhead-tfstate` | Dedicated to state, rotation on. State holds secrets (bait seed, sensor keys), so reading it needs this key as well as S3 access. |
| IAM OIDC provider | `token.actions.githubusercontent.com` | Optional (`create_oidc_provider`); looked up if the account already has one. |
| IAM role | `deckhead-gha-plan` | Read-only. Assumable from this repo's pull requests and from `main`. |
| IAM role | `deckhead-gha-apply` | Manages the core and fleet stacks and runs `deckhead-sync` on the mgmt node. Assumable only from the `production` GitHub environment. |
| IAM policies | `deckhead-gha-read`, `deckhead-gha-apply-{state,ec2,iam,services,sensors}` | See `ci_policies.tf`. `sensors` is what AWS sensors need beyond `ec2`. |

How the CI roles are scoped:

- Trust uses exact matches on GitHub's immutable subject format,
  `repo:OWNER@OWNER_ID/REPO@REPO_ID:<context>`, and `aud = sts.amazonaws.com`.
- State access is limited to the `core/` and `fleet/` keys. Neither role can
  read or write this stack's own state.
- Neither role can read objects in the raw or index buckets. The apply role
  manages bucket configuration but has object access only on the artifacts
  bucket.
- EC2 and Roles Anywhere are limited to resources tagged `Project = deckhead`;
  IAM, SQS, SNS, alarms, log groups and parameters to `deckhead`-prefixed names.
- AWS sensors are plain EC2 and need nothing in IAM: a sensor instance has no
  instance profile. The statements for them that name resources by ARN are
  limited to `region` and `sensor_regions`.
- The apply role is denied any change to `deckhead-gha-*` roles and policies.
- Known limit: the apply role can create other `deckhead*` roles with any
  inline policy and pass them to EC2. It is only as safe as the GitHub
  environment that guards it, so give `production` required reviewers and
  restrict it to `main`.

## Variables

| Name | Default | |
|---|---|---|
| `github_sub_claim_prefix` | required | `repo:OWNER@OWNER_ID/REPO@REPO_ID`. Get it with `gh api repos/OWNER/REPO/actions/oidc/customization/sub --jq .sub_claim_prefix`. |
| `github_environment` | `production` | Environment allowed to assume the apply role. |
| `create_oidc_provider` | `true` | Set `false` if the account already has the GitHub provider. |
| `region` | `us-east-1` | Region of the state bucket, and the one the CI roles are scoped to: the core stack must be in it. |
| `sensor_regions` | `[]` | Regions besides `region` in which the apply role may create AWS sensors. Apply this stack again after changing it, before the deploy that adds a sensor there. |
| `mgmt_instance_name` | `deckhead-mgmt` | Name tag the apply role may send SSM commands to. |
| `state_noncurrent_version_days` | `90` | |
| `state_kms_deletion_window_days` | `30` | |

## Apply

`scripts/bootstrap.sh up` from the repo root does all of this section. By
hand:

```sh
cp terraform.tfvars.example terraform.tfvars   # set github_sub_claim_prefix
terraform init
terraform plan -out tfplan
terraform apply tfplan
```

Then move this stack's own state into the bucket it just made:

```sh
cp backend.tf.example backend.tf
cp backend.hcl.example backend.hcl             # fill in from `terraform output backend_config`
terraform init -migrate-state -backend-config=backend.hcl
rm terraform.tfstate terraform.tfstate.backup  # after checking `terraform plan` is clean
```

Commit `backend.tf`. `backend.hcl` and `terraform.tfvars` are git-ignored.

Afterwards create the `production` environment with required reviewers, and
hand the outputs to the workflows. `scripts/bootstrap.sh github` does the
second part: it sets the repository variables `AWS_PLAN_ROLE_ARN`,
`AWS_APPLY_ROLE_ARN`, `TF_STATE_BUCKET` and `DECKHEAD_AWS_REGION` (this
stack's `region`; the workflows use `us-east-1` when it is unset) and the
secret `TF_STATE_KMS_KEY_ARN`. Setting `AWS_PLAN_ROLE_ARN` is what switches
the deploy and fleet-audit workflows on, so do it last
(`docs/runbooks/first-deploy.md`).

## Verify

```sh
terraform test                                  # mock provider, no credentials needed
terraform plan                                  # expect no changes

aws s3api get-public-access-block --bucket "$(terraform output -raw state_bucket_name)"
aws s3api get-bucket-versioning   --bucket "$(terraform output -raw state_bucket_name)"
aws iam get-role --role-name deckhead-gha-apply --query Role.AssumeRolePolicyDocument
```

The apply role's trust policy must list exactly one subject ending in
`:environment:production`.

The CI permissions were written from the provider's documented API calls and
have not been exercised against a live account. If a CI run is denied, the
apply role can decode the message
(`aws sts decode-authorization-message --encoded-message ...`); add the
missing action to `ci_policies.tf` and re-apply this stack by hand.

## Rollback and destroy

- A bad change to roles or policies: revert the commit and apply again. Nothing
  here holds data except the state bucket.
- Do not destroy this stack while the core or fleet stacks exist: their state
  lives in the bucket.
- The bucket has `prevent_destroy` and S3 refuses to delete a non-empty
  versioned bucket. To really remove it: destroy fleet, then core, migrate this
  stack back to local state (`terraform init -migrate-state` after deleting
  `backend.tf`), empty every object version by hand, remove the
  `prevent_destroy` block, then `terraform destroy`.
- The KMS key is scheduled for deletion, not deleted, for
  `state_kms_deletion_window_days`. Until it is gone, old state versions can
  still be decrypted; once it is gone they cannot, ever.
