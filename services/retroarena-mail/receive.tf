resource "aws_s3_bucket" "mail" {
  bucket_prefix = "retroarena-inbound-"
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

resource "aws_ses_receipt_rule" "inbound" {
  name          = local.name
  rule_set_name = local.rule_set
  after         = local.previous
  enabled       = true
  recipients    = [local.domain]
  lifecycle {
    precondition {
      condition     = data.external.active.result.name == local.rule_set && data.external.active.result.first == local.previous
      error_message = "Check the active SES rule set and Duo feedback rule before proceeding."
    }
    precondition {
      condition     = data.external.identity.result.verified == "SUCCESS" && data.external.identity.result.dkim == "SUCCESS"
      error_message = "The existing RetroArena identity and DKIM must be verified."
    }
  }
  scan_enabled = true
  tls_policy   = "Require"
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

resource "aws_route53_record" "mx" {
  zone_id         = data.aws_route53_zone.public.zone_id
  name            = local.domain
  type            = "MX"
  records         = ["10 inbound-smtp.${local.region}.amazonaws.com"]
  ttl             = 300
  allow_overwrite = false
  depends_on      = [aws_ses_receipt_rule.inbound]
}
