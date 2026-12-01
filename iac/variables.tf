variable "app_cidr" {
  description = "Private CIDR of the Pulsefit app tier that may reach the database."
  type        = string
  default     = "10.0.0.0/16"
}

variable "admin_cidr" {
  description = "Restricted CIDR allowed to SSH (e.g. the bastion/VPN range)."
  type        = string
  default     = "10.0.10.0/24"
}

variable "db_password" {
  description = "Database master password. Supply at plan time (TF_VAR_db_password); never hardcode."
  type        = string
  sensitive   = true
}
