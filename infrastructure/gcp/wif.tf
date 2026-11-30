# Workload Identity Federation: AWS roles -> Google service accounts, no Google keys (DEC-015).
locals {
  role_arn_prefix   = "arn:aws:sts::${var.aws_account_id}:assumed-role/"
  replicator_member = "${local.role_arn_prefix}${var.aws_replicator_role_name}"
  auditor_member    = "${local.role_arn_prefix}${var.aws_auditor_role_name}"
  pool_principal    = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.aws.name}/attribute.aws_role"
}

resource "google_iam_workload_identity_pool" "aws" {
  workload_identity_pool_id = "sug-aws-pool"
  display_name              = "SUG AWS pool"
  description               = "Secure Upload Gateway: AWS roles of the SUG account only"
  depends_on                = [google_project_service.sug]
}

resource "google_iam_workload_identity_pool_provider" "aws" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.aws.workload_identity_pool_id
  workload_identity_pool_provider_id = "sug-aws"
  display_name                       = "SUG AWS account"

  aws {
    account_id = var.aws_account_id
  }

  # Google's documented default mapping for AWS: aws_role = the assumed-role ARN without session.
  attribute_mapping = {
    "google.subject"     = "assertion.arn"
    "attribute.aws_role" = "assertion.arn.contains('assumed-role') ? assertion.arn.extract('{account_arn}assumed-role/') + 'assumed-role/' + assertion.arn.extract('assumed-role/{role_name}/') : assertion.arn"
  }

  # Only these two roles of this one account can obtain any token from this pool.
  attribute_condition = "attribute.aws_role in ['${local.replicator_member}', '${local.auditor_member}']"
}

# Each AWS role may impersonate exactly one service account.
resource "google_service_account_iam_member" "replicator_wif" {
  service_account_id = google_service_account.replicator.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "${local.pool_principal}/${local.replicator_member}"
}

resource "google_service_account_iam_member" "auditor_wif" {
  service_account_id = google_service_account.replica_auditor.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "${local.pool_principal}/${local.auditor_member}"
}
