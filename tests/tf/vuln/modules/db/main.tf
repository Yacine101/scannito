variable "public" {}
variable "groups" {}
variable "password" { sensitive = true }

resource "aws_db_instance" "this" { # WANT TF-RDS-PLAIN WANT TF-DB-DELETE WANT TF-DB-LOG WANT TF-RDS-IAM
  engine                  = "postgres"
  publicly_accessible     = var.public # WANT TF-DB-PUBLIC
  vpc_security_group_ids  = var.groups
  password                = var.password
  backup_retention_period = 0 # WANT TF-RDS-BACKUP
}

output "password" {
  value     = aws_db_instance.this.password
  sensitive = true
}
