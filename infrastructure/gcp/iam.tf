# Two service accounts, both without keys and both bucket-scoped (no project-level roles):
#   sug-replicator     - create objects in the replica bucket; cannot read, list, replace or delete
#   sug-replica-audit  - read-only view of the replica bucket for verification
resource "google_service_account" "replicator" {
  account_id   = "sug-replicator"
  display_name = "SUG replicator (write-once to replica, WIF from AWS)"
  depends_on   = [google_project_service.sug]
}

resource "google_service_account" "replica_auditor" {
  account_id   = "sug-replica-audit"
  display_name = "SUG replica auditor (read-only, WIF from AWS)"
  depends_on   = [google_project_service.sug]
}

resource "google_storage_bucket_iam_member" "replicator_create_only" {
  bucket = google_storage_bucket.replica.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.replicator.email}"
}

resource "google_storage_bucket_iam_member" "auditor_read_only" {
  bucket = google_storage_bucket.replica.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.replica_auditor.email}"
}
