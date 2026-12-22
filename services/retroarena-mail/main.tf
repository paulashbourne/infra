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
  domain  = "retroarena.live"
  address = "forwarder@${local.domain}"
  name    = "retroarena-inbound"
  # Duo owns the active set. Never activate or replace a set here.
  rule_set = "duo-control-feedback"
  previous = "feedback"
  rule_arn = "arn:aws:ses:${local.region}:${local.account}:receipt-rule-set/${local.rule_set}:receipt-rule/${local.name}"
}

provider "aws" {
  region              = local.region
  allowed_account_ids = [local.account]
  default_tags {
    tags = { Project = "retroarena-mail" }
  }
}

data "aws_route53_zone" "public" {
  name         = "${local.domain}."
  private_zone = false
}

# The edge stack already owns the SES identity, verification and DKIM records.
data "external" "active" {
  program = [
    "aws", "ses", "describe-active-receipt-rule-set", "--region", local.region,
    "--output", "json", "--query", "{name: Metadata.Name || 'none', first: Rules[0].Name || 'none'}"
  ]
}

data "external" "identity" {
  program = [
    "aws", "sesv2", "get-email-identity", "--region", local.region,
    "--email-identity", local.domain, "--output", "json",
    "--query", "{verified:VerificationStatus, dkim:DkimAttributes.Status}"
  ]
}
