# P25 - one IAM role per service, each reachable only from its own bootstrap user.
#
# A bootstrap user has exactly one permission: sts:AssumeRole on its own role. The services never
# hold the role's permissions in a long-lived key; the AWS SDK assumes the role and works with
# temporary credentials (1 hour, refreshed automatically). Access keys for the bootstrap users are
# created with the AWS CLI (scripts\aws-p25-keys.ps1), not Terraform, so no secret enters the state
# file (decision DEC-013).

locals {
  services = ["api", "scanner", "promoter", "auditor", "replicator"]

  q = aws_s3_bucket.this["quarantine"].arn
  c = aws_s3_bucket.this["clean"].arn
  a = aws_s3_bucket.this["audit"].arn

  # Least privilege, from what each service's code does.
  permissions = {
    # Upload into quarantine; health check (HeadBucket = ListBucket); integrity re-verification
    # and downloads of clean files; write and read audit checkpoints.
    api = [
      { actions = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.q}/*"] },
      { actions = ["s3:ListBucket"], resources = [local.q] },
      { actions = ["s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.c}/*"] },
      { actions = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.a}/*"] },
    ]
    # Read the exact quarantined version it was asked to scan. No write anywhere.
    scanner = [
      { actions = ["s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.q}/*"] },
    ]
    # Read the scanned version, write the encrypted copy to clean storage (the only writer).
    promoter = [
      { actions = ["s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.q}/*"] },
      { actions = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.c}/*"] },
    ]
    # P27: read the encrypted clean copy so it can be replicated to Google Cloud Storage.
    # No write anywhere in AWS; in Google Cloud it may only create objects (Workload Identity
    # Federation, see scripts/gcp-p26-setup.ps1).
    replicator = [
      { actions = ["s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.c}/*"] },
    ]
    # Read-only view of all three buckets for evidence and verification. No write anywhere.
    auditor = [
      { actions = ["s3:ListBucket", "s3:ListBucketVersions"], resources = [local.q, local.c, local.a] },
      { actions = ["s3:GetObject", "s3:GetObjectVersion"], resources = ["${local.q}/*", "${local.c}/*", "${local.a}/*"] },
    ]
  }
}

resource "aws_iam_user" "bootstrap" {
  for_each = toset(local.services)
  name     = "sug-${each.key}-bootstrap"
  path     = "/sug/"
}

data "aws_iam_policy_document" "trust" {
  for_each = toset(local.services)
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.bootstrap[each.key].arn]
    }
  }
}

resource "aws_iam_role" "service" {
  for_each             = toset(local.services)
  name                 = "sug-${each.key}"
  path                 = "/sug/"
  assume_role_policy   = data.aws_iam_policy_document.trust[each.key].json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "service" {
  for_each = local.permissions
  dynamic "statement" {
    for_each = each.value
    content {
      effect    = "Allow"
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_role_policy" "service" {
  for_each = local.permissions
  name     = "sug-${each.key}-storage"
  role     = aws_iam_role.service[each.key].id
  policy   = data.aws_iam_policy_document.service[each.key].json
}

data "aws_iam_policy_document" "bootstrap" {
  for_each = toset(local.services)
  statement {
    effect    = "Allow"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.service[each.key].arn]
  }
}

resource "aws_iam_user_policy" "bootstrap" {
  for_each = toset(local.services)
  name     = "assume-sug-${each.key}-only"
  user     = aws_iam_user.bootstrap[each.key].name
  policy   = data.aws_iam_policy_document.bootstrap[each.key].json
}
