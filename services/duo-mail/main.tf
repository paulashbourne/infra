terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}

locals {
  account = "928352318751"
  region  = "us-east-1"
  domain  = "duo.paulashbourne.com"
  address = "feedback@${local.domain}"
  name    = "duo-control-feedback"
}

provider "aws" {
  region              = local.region
  allowed_account_ids = [local.account]
  default_tags {
    tags = { Project = "duo-control" }
  }
}

data "aws_route53_zone" "public" {
  name         = "paulashbourne.com."
  private_zone = false
}

resource "aws_sesv2_email_identity" "duo" {
  email_identity = local.domain
}

resource "aws_route53_record" "dkim" {
  count           = 3
  zone_id         = data.aws_route53_zone.public.zone_id
  name            = "${aws_sesv2_email_identity.duo.dkim_signing_attributes[0].tokens[count.index]}._domainkey.${local.domain}"
  type            = "CNAME"
  records         = ["${aws_sesv2_email_identity.duo.dkim_signing_attributes[0].tokens[count.index]}.dkim.amazonses.com"]
  ttl             = 300
  allow_overwrite = false
}
