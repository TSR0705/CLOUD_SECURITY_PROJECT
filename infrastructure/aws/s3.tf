# P25 - storage. Three private, versioned buckets in the project Region (ap-southeast-2).
#
#   quarantine : every upload lands here first (API writes, scanner and promoter read)
#   clean      : encrypted, promoted files (only the promoter writes)
#   audit      : signed audit checkpoints (API writes; Object Lock, GOVERNANCE mode)
#
# Every bucket: all four public-access blocks on, bucket-owner-enforced ownership (no ACLs),
# SSE-S3 default encryption, versioning, TLS-only bucket policy, abort of incomplete multipart
# uploads. Names get a random suffix because S3 bucket names are global.

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  suffix = random_id.suffix.hex
  buckets = {
    quarantine = "sug-quarantine-${local.suffix}"
    clean      = "sug-clean-${local.suffix}"
    audit      = "sug-audit-${local.suffix}"
  }
}

resource "aws_s3_bucket" "this" {
  for_each = local.buckets
  bucket   = each.value
  # Object Lock can only be switched on when the bucket is created.
  object_lock_enabled = each.key == "audit"
  # Lets `terraform destroy` empty the buckets when the project ends (the account is borrowed).
  force_destroy = true

  tags = {
    Name = each.value
    Role = each.key
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = aws_s3_bucket.this
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.this["audit"].id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.audit_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_lifecycle_configuration" "quarantine" {
  bucket = aws_s3_bucket.this["quarantine"].id
  rule {
    id     = "quarantine-retention"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
    expiration {
      days = 30
    }
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_lifecycle_configuration" "clean_and_audit" {
  for_each = { clean = aws_s3_bucket.this["clean"].id, audit = aws_s3_bucket.this["audit"].id }
  bucket   = each.value
  rule {
    id     = "${each.key}-housekeeping"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

# --- Bucket policies: explicit denies on top of the IAM role permissions -------------------------
# Writers allowed per bucket (role ARNs). The admin role stays allowed so the owner is never locked
# out of her own account.
locals {
  admin_role_arn = data.aws_iam_role.admin.arn
  writers = {
    quarantine = [aws_iam_role.service["api"].arn, local.admin_role_arn]
    clean      = [aws_iam_role.service["promoter"].arn, local.admin_role_arn]
    audit      = [aws_iam_role.service["api"].arn, local.admin_role_arn]
  }
}

data "aws_iam_role" "admin" {
  name = var.admin_role_name
}

data "aws_iam_policy_document" "bucket" {
  for_each = aws_s3_bucket.this

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [each.value.arn, "${each.value.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "DenyWritesExceptDesignatedWriter"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${each.value.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = local.writers[each.key]
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  for_each   = aws_s3_bucket.this
  bucket     = each.value.id
  policy     = data.aws_iam_policy_document.bucket[each.key].json
  depends_on = [aws_s3_bucket_public_access_block.this]
}
