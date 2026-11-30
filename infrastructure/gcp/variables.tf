variable "project_id" {
  description = "Existing Google Cloud project that receives the SUG resources."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a Google Cloud project ID."
  }
}

variable "region" {
  description = "Bucket location. Default: Sydney, next to the AWS primary in ap-southeast-2."
  type        = string
  default     = "australia-southeast1"
}

variable "name_suffix" {
  description = "Suffix shared with the AWS buckets (e.g. 4ad427c8 from sug-clean-4ad427c8) so names line up across clouds."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{6,12}$", var.name_suffix))
    error_message = "name_suffix must be 6-12 lowercase letters or digits."
  }
}

variable "aws_account_id" {
  description = "AWS account whose roles may federate into this project."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "aws_account_id must be 12 digits."
  }
}

variable "aws_replicator_role_name" {
  description = "AWS IAM role (name, without path) of the replication worker."
  type        = string
  default     = "sug-replicator"
}

variable "aws_auditor_role_name" {
  description = "AWS IAM role (name, without path) of the read-only auditor."
  type        = string
  default     = "sug-auditor"
}

variable "replica_retention_days" {
  description = "Retention policy on the replica bucket: objects cannot be deleted or replaced for this many days. The policy is NOT locked, so it can be shortened or removed later."
  type        = number
  default     = 7
  validation {
    condition     = var.replica_retention_days >= 1 && var.replica_retention_days <= 30
    error_message = "replica_retention_days must be between 1 and 30 for this project."
  }
}

variable "replica_max_age_days" {
  description = "Lifecycle rule that deletes replicas older than this (cost guard for a student project). 0 disables it."
  type        = number
  default     = 90
}

variable "enable_contract_test_bucket" {
  description = "Create sug-ci-<suffix>, a scratch bucket (objects auto-deleted after 1 day) for the GcsProvider contract tests."
  type        = bool
  default     = true
}

variable "billing_account_id" {
  description = "Billing account ID (XXXXXX-XXXXXX-XXXXXX) for the budget alert. Empty = no budget is created (you need Billing Account Administrator or Costs Manager on that account)."
  type        = string
  default     = ""
}

variable "budget_amount" {
  description = "Monthly budget, in the billing account's currency."
  type        = number
  default     = 100
}

variable "budget_currency" {
  description = "Currency of the billing account (must match it exactly, e.g. INR or USD)."
  type        = string
  default     = "INR"
}
