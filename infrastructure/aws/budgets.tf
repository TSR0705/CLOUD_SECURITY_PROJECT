# P24 - cost guardrails, created before any other resource.
#
# Budgets are global (served from us-east-1); creating them from this provider works because the
# account's SCP allows budgets:* in us-east-1. E-mail notifications on budgets are free
# (https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/). These budgets have no actions.
#
# include_credit = false: by default a budget subtracts promotional credits, so while sign-up
# credits pay for usage the budget would stay at $0 and never alert. Excluding credits makes the
# alerts track the real (gross) cost.

locals {
  budget_cost_types = {
    include_credit             = false
    include_refund             = false
    include_discount           = true
    include_other_subscription = true
    include_recurring          = true
    include_subscription       = true
    include_support            = true
    include_tax                = true
    include_upfront            = true
    use_amortized              = false
    use_blended                = false
  }
}

# 1. Zero-spend guard: e-mail as soon as anything costs more than one cent.
resource "aws_budgets_budget" "zero_spend" {
  name         = "sug-zero-spend"
  budget_type  = "COST"
  limit_amount = "1.00"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_types {
    include_credit             = local.budget_cost_types.include_credit
    include_refund             = local.budget_cost_types.include_refund
    include_discount           = local.budget_cost_types.include_discount
    include_other_subscription = local.budget_cost_types.include_other_subscription
    include_recurring          = local.budget_cost_types.include_recurring
    include_subscription       = local.budget_cost_types.include_subscription
    include_support            = local.budget_cost_types.include_support
    include_tax                = local.budget_cost_types.include_tax
    include_upfront            = local.budget_cost_types.include_upfront
    use_amortized              = local.budget_cost_types.use_amortized
    use_blended                = local.budget_cost_types.use_blended
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 0.01
    threshold_type             = "ABSOLUTE_VALUE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = var.alert_emails
  }
}

# 2. Monthly cap: e-mail at 50 %, 80 % and 100 % of actual cost, and when the forecast passes 100 %.
resource "aws_budgets_budget" "monthly" {
  name         = "sug-monthly-${var.monthly_budget_usd}usd"
  budget_type  = "COST"
  limit_amount = format("%.2f", var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_types {
    include_credit             = local.budget_cost_types.include_credit
    include_refund             = local.budget_cost_types.include_refund
    include_discount           = local.budget_cost_types.include_discount
    include_other_subscription = local.budget_cost_types.include_other_subscription
    include_recurring          = local.budget_cost_types.include_recurring
    include_subscription       = local.budget_cost_types.include_subscription
    include_support            = local.budget_cost_types.include_support
    include_tax                = local.budget_cost_types.include_tax
    include_upfront            = local.budget_cost_types.include_upfront
    use_amortized              = local.budget_cost_types.use_amortized
    use_blended                = local.budget_cost_types.use_blended
  }

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = var.alert_emails
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = var.alert_emails
  }
}
