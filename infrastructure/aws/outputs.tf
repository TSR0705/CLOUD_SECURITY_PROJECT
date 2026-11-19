output "budgets" {
  description = "Budgets created by P24."
  value       = [aws_budgets_budget.zero_spend.name, aws_budgets_budget.monthly.name]
}

output "anomaly_monitor_created" {
  description = "Whether this configuration manages a Cost Anomaly Detection monitor."
  value       = var.enable_anomaly_monitor
}

output "region" {
  value = var.aws_region
}

output "buckets_s3" {
  description = "P25 bucket names."
  value       = local.buckets
}

output "service_role_arns" {
  description = "Role each service assumes."
  value       = { for k, r in aws_iam_role.service : k => r.arn }
}

output "bootstrap_users" {
  description = "IAM users whose access keys are created by scripts\\aws-p25-keys.ps1."
  value       = { for k, u in aws_iam_user.bootstrap : k => u.name }
}
