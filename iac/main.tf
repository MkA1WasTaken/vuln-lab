# Pulsefit demo infrastructure (AWS) — HARDENED.
#
# NOTE: This is NEVER applied — there is no cloud account and no state. It exists
# only to be scanned as code (`trivy config .`). Every HIGH and CRITICAL finding
# from the insecure baseline (see iac/trivy-before-full.txt) has been fixed here.

terraform {
  required_version = ">= 1.3.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

# --- Encryption key ---------------------------------------------------------

resource "aws_kms_key" "pulsefit" {
  description             = "CMK for Pulsefit storage and database encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# --- Storage: member data exports ------------------------------------------

resource "aws_s3_bucket" "exports" {
  bucket = "pulsefit-member-exports"
}

# Fix (AWS-0086/0087/0091/0093): block all public access.
resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Fix (AWS-0092): private ACL instead of public-read.
resource "aws_s3_bucket_acl" "exports" {
  bucket     = aws_s3_bucket.exports.id
  acl        = "private"
  depends_on = [aws_s3_bucket_ownership_controls.exports]
}

resource "aws_s3_bucket_ownership_controls" "exports" {
  bucket = aws_s3_bucket.exports.id
  rule { object_ownership = "BucketOwnerPreferred" }
}

# Fix (AWS-0132): encrypt at rest with the customer-managed KMS key.
resource "aws_s3_bucket_server_side_encryption_configuration" "exports" {
  bucket = aws_s3_bucket.exports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.pulsefit.arn
    }
  }
}

# Also addressing a MEDIUM baseline finding while we are here.
resource "aws_s3_bucket_versioning" "exports" {
  bucket = aws_s3_bucket.exports.id
  versioning_configuration { status = "Enabled" }
}

# Access logging to a dedicated bucket is a follow-up: a logging destination
# bucket must use SSE-S3 (AWS does not support SSE-KMS there), so it would need
# its own public-access-block + SSE-S3 config rather than the CMK used above.
# Left out here so every HIGH finding stays resolved; tracked as a LOW (AWS-0089).

# --- Database: member records ----------------------------------------------

resource "aws_db_instance" "members" {
  identifier          = "pulsefit-members"
  engine              = "mysql"
  engine_version      = "8.0"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = var.db_password # Fix: supplied at plan time, not hardcoded
  publicly_accessible = false           # Fix (AWS-0180): not internet-reachable
  storage_encrypted   = true            # Fix (AWS-0080): encrypted at rest...
  kms_key_id          = aws_kms_key.pulsefit.arn
  skip_final_snapshot                 = false
  backup_retention_period             = 14 # Fix (AWS-0077): keep backups
  iam_database_authentication_enabled = true # Fix (AWS-0176)
  deletion_protection                 = true # Fix (AWS-0177)
  performance_insights_enabled        = true # Fix (AWS-0133)
  performance_insights_kms_key_id     = aws_kms_key.pulsefit.arn
  vpc_security_group_ids              = [aws_security_group.db.id]
}

# --- Firewall (security groups) --------------------------------------------

resource "aws_security_group" "db" {
  name        = "pulsefit-db"
  description = "Pulsefit database access"

  # Fix (AWS-0107): MySQL only from the private app tier, not the internet.
  ingress {
    description = "MySQL from the app tier"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = [var.app_cidr]
  }

  # Fix (AWS-0107): SSH only from the restricted admin range.
  ingress {
    description = "SSH from the admin/bastion range"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  # Fix (AWS-0104): egress restricted to the VPC instead of the whole internet.
  egress {
    description = "Return traffic within the VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.app_cidr]
  }
}
