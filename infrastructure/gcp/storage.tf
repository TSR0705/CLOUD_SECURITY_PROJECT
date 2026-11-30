# Z7: cross-cloud replica of trusted ciphertext (ADR 0001 / 0010). Only SUG1 AES-256-GCM
# envelopes are written here; Google never holds the KEK.
resource "google_storage_bucket" "replica" {
  name                        = "sug-replica-${var.name_suffix}"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  # Objects cannot be deleted or overwritten while retained. Object Versioning cannot be combined
  # with a retention policy on GCS; write-once is enforced by ifGenerationMatch=0 plus the
  # create-only IAM role, and the generation number is recorded as the artifact version.
  retention_policy {
    retention_period = var.replica_retention_days * 86400
    is_locked        = false
  }

  dynamic "lifecycle_rule" {
    for_each = var.replica_max_age_days > 0 ? [1] : []
    content {
      condition { age = var.replica_max_age_days }
      action { type = "Delete" }
    }
  }

  depends_on = [google_project_service.sug]
}

# Scratch bucket for the GcsProvider contract tests (random keys, deleted after one day).
resource "google_storage_bucket" "contract" {
  count                       = var.enable_contract_test_bucket ? 1 : 0
  name                        = "sug-ci-${var.name_suffix}"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true

  lifecycle_rule {
    condition { age = 1 }
    action { type = "Delete" }
  }

  depends_on = [google_project_service.sug]
}
