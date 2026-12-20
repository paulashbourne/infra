locals {
  rule_name = "feedback"
  rule_arn  = "arn:aws:ses:${local.region}:${local.account}:receipt-rule-set/${local.name}:receipt-rule/${local.rule_name}"
}

resource "aws_s3_bucket" "mail" {
  bucket_prefix = "duo-feedback-"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "mail" {
  bucket                  = aws_s3_bucket.mail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "mail" {
  bucket = aws_s3_bucket.mail.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "mail" {
  bucket = aws_s3_bucket.mail.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "mail" {
  bucket = aws_s3_bucket.mail.id
  rule {
    id     = "expire-unprocessed-mail"
    status = "Enabled"
    filter {}
    expiration {
      days = 1
    }
  }
}

resource "aws_s3_bucket_policy" "mail" {
  bucket = aws_s3_bucket.mail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ses.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.mail.arn}/incoming/*"
      Condition = {
        StringEquals = {
          "AWS:SourceAccount" = local.account
          "AWS:SourceArn"     = local.rule_arn
        }
      }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.mail, aws_s3_bucket_ownership_controls.mail]
}

resource "aws_ses_receipt_rule_set" "duo" {
  rule_set_name = local.name
}

resource "aws_ses_receipt_rule" "feedback" {
  name          = local.rule_name
  rule_set_name = aws_ses_receipt_rule_set.duo.rule_set_name
  enabled       = true
  recipients    = [local.address]
  scan_enabled  = true
  tls_policy    = "Require"
  s3_action {
    position          = 1
    bucket_name       = aws_s3_bucket.mail.id
    object_key_prefix = "incoming/"
  }
  lambda_action {
    position        = 2
    function_arn    = aws_lambda_function.forward.arn
    invocation_type = "Event"
  }
  depends_on = [
    aws_s3_bucket_policy.mail, aws_s3_bucket_server_side_encryption_configuration.mail,
    aws_s3_bucket_lifecycle_configuration.mail, aws_lambda_permission.receive
  ]
}

# SES has one active set per region. Refuse to displace any other service.
data "external" "active" {
  program = [
    "aws", "ses", "describe-active-receipt-rule-set", "--region", local.region,
    "--output", "json", "--query", "{name: Metadata.Name || `\"\"`}"
  ]
}

resource "aws_ses_active_receipt_rule_set" "duo" {
  rule_set_name = aws_ses_receipt_rule_set.duo.rule_set_name
  depends_on    = [aws_ses_receipt_rule.feedback]
  lifecycle {
    precondition {
      condition     = contains(["", local.name], data.external.active.result.name)
      error_message = "An unrelated SES rule set is active. Stop and reconcile first."
    }
  }
}

resource "aws_route53_record" "mx" {
  zone_id         = data.aws_route53_zone.public.zone_id
  name            = local.domain
  type            = "MX"
  records         = ["10 inbound-smtp.${local.region}.amazonaws.com"]
  ttl             = 300
  allow_overwrite = false
  depends_on      = [aws_ses_active_receipt_rule_set.duo, aws_route53_record.dkim]
}
