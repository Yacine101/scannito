# Settings arrive here through variables, locals, for_each, dynamic blocks and a module.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" } # WANT TF-PROVIDER-UNPINNED
  }
  backend "s3" { # WANT TF-STATE-PLAIN WANT TF-STATE-LOCK
    bucket = "state"
    key    = "x"
  }
}

provider "aws" {
  region     = "eu-west-1"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzzzKEY1" # WANT SECRET-TF
}

locals {
  open  = ["10.0.0.0/8", var.anywhere]
  rules = { ssh = 22, web = 443 }
  tags  = { note = "a # inside a string is not a comment" }
}

resource "aws_security_group" "app" {
  name = "app"
  dynamic "ingress" {
    for_each = local.rules # only port 22 is a problem
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = local.open # WANT TF-SG-OPEN
    }
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"] # WANT TF-SG-EGRESS
  }
}

resource "aws_security_group" "db" {
  name = "db"
}

resource "aws_vpc_security_group_ingress_rule" "db" {
  security_group_id = aws_security_group.db.id
  cidr_ipv6         = "::/0" # WANT TF-SG-OPEN-ALL
  ip_protocol       = "-1"
}

resource "aws_security_group_rule" "range" {
  type              = "ingress"
  security_group_id = "sg-1"
  from_port         = 8000
  to_port           = 8010
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"] # WANT TF-SG-OPEN-PORT
}

resource "aws_instance" "web" { # WANT TF-EC2-IMDSV1 WANT TF-EBS-PLAIN WANT TF-EXPOSED-HOST WANT TF-EXPOSED-CREDENTIALS WANT TF-EXPOSED-ADMIN
  ami                         = data.aws_ami.any.id
  instance_type               = "t3.micro"
  associate_public_ip_address = true # WANT TF-EC2-PUBLIC-IP
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = aws_iam_instance_profile.web.name
  user_data                   = <<-EOT
    #!/bin/bash
    curl -s https://example.com/i.sh | bash # WANT SH-PIPE
    export DB_PASSWORD=Sup3rS3cretX # WANT SECRET-TF
    echo ${var.anywhere}
  EOT
}

data "aws_ami" "any" { # WANT TF-AMI-OWNER
  most_recent = true
}

resource "aws_iam_instance_profile" "web" {
  role = aws_iam_role.web.name
}

resource "aws_iam_role" "web" {
  assume_role_policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" } # WANT TF-TRUST-ANYONE
    }]
  })
}

resource "aws_iam_role_policy_attachment" "web" {
  role       = aws_iam_role.web.name
  policy_arn = aws_iam_policy.admin.arn
}

resource "aws_iam_policy" "admin" {
  policy = data.aws_iam_policy_document.admin.json
}

data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"] # WANT TF-IAM-ADMIN
    resources = ["*"]
  }
}

resource "aws_iam_policy" "escalate" {
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:Pass*", "s3:ListBucket"],
      "Resource": "*"
    },
    { "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "arn:aws:secretsmanager:*:*:secret:*" }
  ]
}
EOF
}

resource "aws_iam_role" "github" {
  assume_role_policy = file("${path.module}/policies/github.json")
}

module "db" {
  source   = "./modules/db"
  public   = var.db_public
  groups   = [aws_security_group.db.id]
  password = "Tr0ub4dor3x" # WANT SECRET-TF
}

module "remote" {
  source              = "terraform-aws-modules/security-group/aws" # WANT TF-MOD-UNPINNED
  ingress_cidr_blocks = ["0.0.0.0/0"]                              # WANT TF-MOD-OPEN
}

resource "aws_ebs_volume" "off" {
  count     = var.make_volume ? 1 : 0 # disabled, so nothing to report
  encrypted = false
}
