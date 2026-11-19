# P24 - Cost Anomaly Detection (optional).
#
# A member account can create only one AWS-services monitor
# (https://aws.amazon.com/aws-cost-management/aws-cost-anomaly-detection/faqs/). scripts\aws-p24-plan.ps1
# checks for an existing monitor first and sets enable_anomaly_monitor = false if one is found.
# Alerts go straight to e-mail (up to 10 recipients), so no SNS topic is needed.

resource "aws_ce_anomaly_monitor" "services" {
  count             = var.enable_anomaly_monitor ? 1 : 0
  name              = "sug-aws-services"
  monitor_type      = "DIMENSIONAL"
  monitor_dimension = "SERVICE"
}

resource "aws_ce_anomaly_subscription" "daily_email" {
  count            = var.enable_anomaly_monitor ? 1 : 0
  name             = "sug-anomaly-daily-email"
  frequency        = "DAILY"
  monitor_arn_list = [aws_ce_anomaly_monitor.services[0].arn]

  dynamic "subscriber" {
    for_each = var.alert_emails
    content {
      type    = "EMAIL"
      address = subscriber.value
    }
  }

  threshold_expression {
    dimension {
      key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
      match_options = ["GREATER_THAN_OR_EQUAL"]
      values        = [tostring(var.anomaly_alert_threshold_usd)]
    }
  }
}
