variable "aws_region" {
  description = "Project Region. The account's SCPs allow regional services only here."
  type        = string
  default     = "ap-southeast-2"

  validation {
    condition     = var.aws_region == "ap-southeast-2"
    error_message = "This project account only allows regional services in ap-southeast-2 (see docs/track4/aws-region-scan.txt)."
  }
}

variable "alert_emails" {
  description = "E-mail addresses that receive budget and cost-anomaly alerts. Set in terraform.tfvars (gitignored)."
  type        = list(string)

  validation {
    condition     = length(var.alert_emails) > 0 && length(var.alert_emails) <= 10 && alltrue([for e in var.alert_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "Give between 1 and 10 valid e-mail addresses."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly cost budget in USD for the whole project account."
  type        = number
  default     = 5

  validation {
    condition     = var.monthly_budget_usd > 0 && var.monthly_budget_usd <= 20
    error_message = "Keep the student budget between 0 and 20 USD."
  }
}

variable "enable_anomaly_monitor" {
  description = "Create a Cost Anomaly Detection monitor. A member account can have only one AWS-services monitor; set false if one already exists."
  type        = bool
  default     = true
}

variable "anomaly_alert_threshold_usd" {
  description = "Send an anomaly alert when the anomaly's total cost impact reaches this many USD."
  type        = number
  default     = 1
}

variable "admin_role_name" {
  description = "IAM role used by the people administering the account (aws login). Bucket policies keep it able to manage objects."
  type        = string
  default     = "AccountFullAccessRole"
}

variable "audit_retention_days" {
  description = "Default Object Lock retention (GOVERNANCE mode) for audit checkpoints. GOVERNANCE lets the account owner remove objects; COMPLIANCE would not."
  type        = number
  default     = 7

  validation {
    condition     = var.audit_retention_days >= 1 && var.audit_retention_days <= 30
    error_message = "Keep audit retention between 1 and 30 days in this borrowed account."
  }
}
