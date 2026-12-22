variable "destination" {
  type        = string
  sensitive   = true
  description = "One private owner mailbox in private.auto.tfvars.json on Paulbase."
  validation {
    condition     = can(regex("^[a-zA-Z0-9_.+-]+@gmail[.]com$", var.destination))
    error_message = "Supply a single Gmail address."
  }
}

resource "aws_cloudwatch_log_group" "forward" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 7
}

resource "aws_iam_role" "forward" {
  name = local.name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "forward" {
  name = local.name
  role = aws_iam_role.forward.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.forward.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:DeleteObject"]
        Resource = "${aws_s3_bucket.mail.arn}/incoming/*"
      },
      {
        Effect = "Allow"
        # SES v2 SendEmail with MIME Content.Raw uses this IAM action.
        Action   = "ses:SendRawEmail"
        Resource = "arn:aws:ses:${local.region}:${local.account}:identity/${local.domain}"
        Condition = {
          StringEquals                = { "ses:FromAddress" = local.address }
          "ForAllValues:StringEquals" = { "ses:Recipients" = var.destination }
          Null                        = { "ses:Recipients" = "false" }
        }
      }
    ]
  })
}

data "archive_file" "forward" {
  type        = "zip"
  source_file = "${path.module}/forward.py"
  output_path = "${path.module}/forward.zip"
}

resource "aws_lambda_function" "forward" {
  function_name    = local.name
  role             = aws_iam_role.forward.arn
  runtime          = "python3.13"
  handler          = "forward.handler"
  filename         = data.archive_file.forward.output_path
  source_code_hash = data.archive_file.forward.output_base64sha256
  timeout          = 60
  memory_size      = 768
  environment {
    variables = {
      SOURCE      = local.address
      BUCKET      = aws_s3_bucket.mail.id
      DESTINATION = var.destination
    }
  }
  depends_on = [aws_iam_role_policy.forward, aws_cloudwatch_log_group.forward]
}

resource "aws_lambda_permission" "receive" {
  statement_id   = "ReceiveRetroArenaMail"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.forward.function_name
  principal      = "ses.amazonaws.com"
  source_account = local.account
  source_arn     = local.rule_arn
}
