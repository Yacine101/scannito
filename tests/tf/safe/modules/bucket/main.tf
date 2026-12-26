variable "name" {}

resource "aws_s3_bucket" "this" {
  for_each = toset([var.name])
  bucket   = each.value
}
resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = aws_s3_bucket.this
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this[var.name].id
  versioning_configuration {
    status = "Enabled"
  }
}
resource "aws_s3_bucket_logging" "this" {
  bucket        = var.name
  target_bucket = "elsewhere"
  target_prefix = "x/"
}
resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this[var.name].id
  policy = data.aws_iam_policy_document.tls.json
}
data "aws_iam_policy_document" "tls" {
  statement {
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = ["*"]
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
}
output "arn" {
  value = aws_s3_bucket.this[var.name].arn
}
