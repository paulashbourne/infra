locals {
  name    = "retroarena-pilot"
  origin  = "origin.retroarena.live"
  account = data.aws_caller_identity.current.account_id
}

data "aws_caller_identity" "current" {}
data "aws_ssm_parameter" "ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}
data "aws_ec2_managed_prefix_list" "edge" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}
data "aws_route53_zone" "site" {
  name         = "retroarena.live."
  private_zone = false
}
data "aws_ssm_parameter" "turn" {
  name = "/retroarena/turn/channels"
}

# Dedicated network. No peering, VPN, NAT appliance or routes into the shared VPC.
resource "aws_vpc" "pilot" {
  cidr_block           = "10.84.32.0/24"
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}
resource "aws_default_security_group" "empty" {
  vpc_id = aws_vpc.pilot.id
}
resource "aws_subnet" "pilot" {
  vpc_id                  = aws_vpc.pilot.id
  cidr_block              = "10.84.32.0/26"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = false
}
resource "aws_internet_gateway" "edge" {
  vpc_id = aws_vpc.pilot.id
}
resource "aws_route_table" "pilot" {
  vpc_id = aws_vpc.pilot.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.edge.id
  }
}
resource "aws_route_table_association" "pilot" {
  subnet_id      = aws_subnet.pilot.id
  route_table_id = aws_route_table.pilot.id
}
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.pilot.id
  service_name      = "com.amazonaws.us-east-1.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.pilot.id]
}
resource "aws_security_group" "app" {
  vpc_id      = aws_vpc.pilot.id
  name        = local.name
  description = "Only TLS from the CloudFront origin fleet. SSM management without SSH."
  ingress {
    description     = "Authenticated CloudFront origin"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [data.aws_ec2_managed_prefix_list.edge.id]
  }
  egress {
    description = "AWS APIs, TLS packages and updates"
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_acm_certificate" "origin" {
  domain_name       = local.origin
  validation_method = "DNS"
  options {
    export                                      = "ENABLED"
    certificate_transparency_logging_preference = "ENABLED"
  }
  lifecycle { create_before_destroy = true }
}
resource "aws_route53_record" "validation" {
  zone_id = data.aws_route53_zone.site.zone_id
  name    = one(aws_acm_certificate.origin.domain_validation_options).resource_record_name
  type    = one(aws_acm_certificate.origin.domain_validation_options).resource_record_type
  records = [one(aws_acm_certificate.origin.domain_validation_options).resource_record_value]
  ttl     = 300
}
resource "aws_acm_certificate_validation" "origin" {
  certificate_arn         = aws_acm_certificate.origin.arn
  validation_record_fqdns = [aws_route53_record.validation.fqdn]
}

# SSM Agent needs messaging, not blanket parameter access. No personal hosted zones.
resource "aws_iam_role" "pilot" {
  name = local.name
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}
resource "aws_iam_role_policy" "pilot" {
  role = aws_iam_role.pilot.id
  name = local.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ManagedNode"
        Effect   = "Allow"
        Action   = ["ssm:UpdateInstanceInformation", "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel", "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel"]
        Resource = "*"
      },
      {
        Sid      = "ReadReleaseAndOriginKey"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.store.arn}/releases/*", "${aws_s3_bucket.store.arn}/config/origin"]
      },
      {
        Sid      = "AppendSnapshots"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.store.arn}/backup/*"]
      },
      {
        Sid      = "EncryptBackupOnly"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey"]
        Resource = aws_kms_key.pilot.arn
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.us-east-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${aws_s3_bucket.store.arn}/backup/*" }
        }
      },
      {
        Sid      = "DecryptReleaseAndOriginOnly"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = aws_kms_key.pilot.arn
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.us-east-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["${aws_s3_bucket.store.arn}/releases/*", "${aws_s3_bucket.store.arn}/config/origin"] }
        }
      },
      {
        Sid      = "RefreshTLS"
        Effect   = "Allow"
        Action   = ["acm:ExportCertificate", "acm:DescribeCertificate"]
        Resource = aws_acm_certificate.origin.arn
      },
      {
        Sid      = "VendShortLivedAppCredentials"
        Effect   = "Allow"
        Action   = ["sts:AssumeRole"]
        Resource = aws_iam_role.runtime.arn
      },
      {
        Sid       = "ReportHealth"
        Effect    = "Allow"
        Action    = ["cloudwatch:PutMetricData"]
        Resource  = "*"
        Condition = { StringEquals = { "cloudwatch:namespace" = "RetroArena/Pilot" } }
      }
    ]
  })
}

# Even a coordinator code-execution bug should not give access to snapshots,
# release history, certificate private keys, or SSM agent control channels.
resource "aws_iam_role" "runtime" {
  name = "${local.name}-runtime"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.pilot.arn } }]
  })
}
resource "aws_iam_role_policy" "runtime" {
  role = aws_iam_role.runtime.id
  name = local.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Channels"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = data.aws_ssm_parameter.turn.arn
      },
      {
        Sid      = "IssueTURN"
        Effect   = "Allow"
        Action   = ["kinesisvideo:GetSignalingChannelEndpoint", "kinesisvideo:GetIceServerConfig"]
        Resource = [for channel in jsondecode(nonsensitive(data.aws_ssm_parameter.turn.value)) : channel.arn]
      },
      {
        Sid       = "SendRecovery"
        Effect    = "Allow"
        Action    = ["ses:SendEmail"]
        Resource  = "arn:aws:ses:us-east-1:${local.account}:identity/retroarena.live"
        Condition = { StringEquals = { "ses:FromAddress" = "noreply@retroarena.live" } }
      }
    ]
  })
}
resource "aws_iam_instance_profile" "pilot" {
  name = local.name
  role = aws_iam_role.pilot.name
}

resource "aws_instance" "pilot" {
  ami                         = nonsensitive(data.aws_ssm_parameter.ami.value)
  instance_type               = "t4g.micro"
  subnet_id                   = aws_subnet.pilot.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = aws_iam_instance_profile.pilot.name
  disable_api_termination     = true
  credit_specification { cpu_credits = "standard" }
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_protocol_ipv6          = "disabled"
    instance_metadata_tags      = "disabled"
  }
  root_block_device {
    volume_size           = 10
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = false
  }
  tags       = { Name = local.name }
  depends_on = [aws_route_table_association.pilot, aws_iam_role_policy.pilot, aws_acm_certificate_validation.origin, aws_s3_bucket_policy.private]
  # Deploy and update software through SSM, never via a user-data replacement.
  lifecycle {
    ignore_changes  = [ami]
    prevent_destroy = true
  }
}
resource "aws_eip" "origin" {
  domain   = "vpc"
  instance = aws_instance.pilot.id
}
resource "aws_route53_record" "origin" {
  zone_id = data.aws_route53_zone.site.zone_id
  name    = local.origin
  type    = "A"
  records = [aws_eip.origin.public_ip]
  ttl     = 60
}
output "pilot" {
  value = {
    instance     = aws_instance.pilot.id
    origin       = aws_route53_record.origin.fqdn
    certificate  = aws_acm_certificate.origin.arn
    bucket       = aws_s3_bucket.store.id
    runtime_role = aws_iam_role.runtime.arn
    kms_key      = aws_kms_key.pilot.arn
    vpc          = aws_vpc.pilot.id
  }
}
