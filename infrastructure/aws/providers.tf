# Credentials come from `aws login` (default profile). No keys are written in this repository.
#
# The account is an AWS Settings "project" account inside an AWS Organization. Its service control
# policies allow regional services (S3, SSM, SNS, KMS, CloudWatch) only in the project Region,
# ap-southeast-2, and global services (IAM, Budgets, Cost Explorer) through us-east-1.
# Evidence: docs/track4/aws-region-scan.txt and docs/track4/aws-permission-check-ap-southeast-2.txt.
provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "secure-upload-gateway"
      ManagedBy = "terraform"
      Track     = "4"
    }
  }
}
