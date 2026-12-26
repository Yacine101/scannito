# Hardened equivalents: none of this may be reported.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
  backend "s3" {
    bucket       = "state"
    key          = "x"
    encrypt      = true
    use_lockfile = true
  }
}

/* resource "aws_ebs_volume" "commented" { encrypted = false } */

variable "db_password" {
  type      = string
  sensitive = true
}
variable "vpc_id" {}
variable "office" { default = ["203.0.113.0/24"] }
variable "secret_name" { default = "prod/db1" }

module "logs" {
  source = "./modules/bucket"
  name   = "logs"
}

resource "aws_security_group" "web" {
  vpc_id = var.vpc_id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.office
  }
}

resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}

resource "aws_instance" "web" {
  ami           = data.aws_ami.own.id
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
  user_data = <<-EOT
    #!/bin/bash
    echo "${var.db_password}" | systemd-creds encrypt - /etc/app.cred
    DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id x)
  EOT
}

data "aws_ami" "own" {
  most_recent = true
  owners      = ["self"]
}

data "aws_caller_identity" "me" {}

resource "aws_kms_key" "k" {
  enable_key_rotation = true
  policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "kms:*"
      Resource  = "*"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }
    }]
  })
}

data "aws_iam_policy_document" "github" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/app:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "deploy" {
  assume_role_policy = data.aws_iam_policy_document.github.json
}

resource "aws_iam_role_policy" "deploy" {
  role = aws_iam_role.deploy.id
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Action = ["s3:PutObject"], Resource = "${module.logs.arn}/*" },
      { Effect = "Allow", Action = "iam:PassRole", Resource = "*", Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } } },
      { Effect = "Deny", Action = "*", Resource = "*" },
    ]
  })
}

resource "aws_db_instance" "db" {
  engine                              = "postgres"
  storage_encrypted                   = true
  password                            = var.db_password
  backup_retention_period             = 14
  deletion_protection                 = true
  iam_database_authentication_enabled = true
  enabled_cloudwatch_logs_exports     = ["postgresql"]
}

resource "aws_lb_listener" "redirect" {
  load_balancer_arn = "arn"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_eks_cluster" "c" {
  enabled_cluster_log_types = ["api", "audit"]
  encryption_config {
    resources = ["secrets"]
  }
  vpc_config {
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}
