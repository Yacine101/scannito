variable "anywhere" {
  default = "0.0.0.0/0"
}
variable "db_public" {
  type    = bool
  default = false # terraform.tfvars turns it on
}
variable "make_volume" {
  default = false
}
variable "api_token" {         # WANT TF-VAR-SENSITIVE
  default = "tok_9f8e7d6c5b4a" # WANT SECRET-TF
}
output "leak" {
  value = module.db.password # WANT TF-OUT-SENSITIVE
}
