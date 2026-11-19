# Track 4 - AWS (P24 onward). Root module for the project's AWS resources.
#
# Versions: the AWS provider reads `aws login` credentials from 6.23.0 onward
# (hashicorp/terraform-provider-aws#45316). State is kept locally (terraform.tfstate, gitignored);
# a remote S3 backend is not used, so no Terraform 1.15 requirement applies.
terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.23.0, < 7.0.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6.0, < 4.0.0"
    }
  }
}
