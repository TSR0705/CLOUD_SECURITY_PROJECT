# Identifiers only - no secrets exist in this configuration.
output "project_id" { value = var.project_id }
output "project_number" { value = data.google_project.this.number }
output "replica_bucket" { value = google_storage_bucket.replica.name }
output "contract_test_bucket" { value = try(google_storage_bucket.contract[0].name, "") }
output "replicator_service_account" { value = google_service_account.replicator.email }
output "replica_auditor_service_account" { value = google_service_account.replica_auditor.email }
output "wif_pool_id" { value = google_iam_workload_identity_pool.aws.workload_identity_pool_id }
output "wif_provider_id" { value = google_iam_workload_identity_pool_provider.aws.workload_identity_pool_provider_id }
output "wif_audience" {
  value = "//iam.googleapis.com/${google_iam_workload_identity_pool_provider.aws.name}"
}
