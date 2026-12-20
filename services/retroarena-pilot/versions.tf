terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
# Deliberately separate state from the shared host, DNS apex, edge, SES and TURN.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["928352318751"]
  default_tags {
    tags = { Service = "retroarena-pilot", ManagedBy = "terraform" }
  }
}
