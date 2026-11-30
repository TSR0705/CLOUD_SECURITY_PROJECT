# The Google project already exists and is NOT managed here (DEC-014). Terraform only adds
# sug-* resources to it. Authentication: your gcloud Application Default Credentials
# (gcloud auth application-default login) - no key files.
provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id

  default_labels = {
    project    = "secure-upload-gateway"
    managed-by = "terraform"
    track      = "4"
  }
}
