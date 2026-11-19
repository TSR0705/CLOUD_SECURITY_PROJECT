# Track 4 - AWS (Terraform)

Account: an AWS Settings *project* account inside an AWS Organization. Its service control policies
allow regional services (S3, SSM, SNS, KMS, CloudWatch) only in **ap-southeast-2** and global
services (IAM, Budgets, Cost Explorer) through us-east-1. Evidence, all read-only:

- `docs/track4/aws-preflight.txt`: identity, account hygiene
- `docs/track4/aws-region-scan.txt`: which Region allows regional services
- `docs/track4/aws-permission-check-ap-southeast-2.txt`: 36 actions, all allowed in ap-southeast-2

Credentials come from `aws login`; no keys are stored in this repository. State is local
(`terraform.tfstate`, gitignored).

## P24 - budgets and cost alerts (first, before any other resource)

| Resource | What it does | Cost |
|---|---|---|
| `aws_budgets_budget.zero_spend` | E-mail when actual cost passes $0.01 in a month | free (no budget actions) |
| `aws_budgets_budget.monthly` | E-mail at 50/80/100 % of the monthly budget (default $5) and at 100 % forecast | free (no budget actions) |
| `aws_ce_anomaly_monitor.services` + subscription | Daily e-mail if Cost Anomaly Detection sees an unusual cost of $1 or more | no charge stated by AWS |

Both budgets exclude credits (`include_credit = false`), so they alert on real usage even while
sign-up credits are paying for it.

```
copy infrastructure\aws\terraform.tfvars.example infrastructure\aws\terraform.tfvars
notepad infrastructure\aws\terraform.tfvars          # put your e-mail address
powershell -ExecutionPolicy Bypass -File scripts\aws-p24-plan.ps1
# review docs\track4\p24-plan.txt, then:
terraform -chdir=infrastructure/aws apply p24.tfplan
```

After apply, AWS sends nothing to confirm budget e-mails; check **Billing and Cost Management ->
Budgets** in the console (us-east-1) to see the two budgets.
