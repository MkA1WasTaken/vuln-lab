# iac — Pulsefit infrastructure-as-code security

A small Terraform description of Pulsefit's cloud infrastructure (storage bucket, database,
firewall), scanned for misconfigurations with **trivy config**. It started with deliberate bad
habits; every HIGH and CRITICAL has been fixed.

## No cloud account, never applied

These `.tf` files are **never `terraform apply`-ed** — there is no cloud account and no state. They
exist only to be *scanned as code*. `trivy config` reads Terraform statically and needs neither the
`terraform` binary nor credentials.

## What it does

- `main.tf` + `variables.tf` define an S3 bucket (member exports), an RDS MySQL database (member
  records), a KMS key, and a security group.
- `trivy config .` reports misconfigurations.

**Result:** baseline **17 findings — 1 CRITICAL, 9 HIGH**, 4 MEDIUM, 3 LOW → after fixes **0
HIGH/CRITICAL** (1 LOW accepted, documented).

## Findings fixed (all HIGH/CRITICAL)

| Trivy ID | Bad habit | Fix |
|---|---|---|
| AWS-0104 (CRIT) | Security group egress open to `0.0.0.0/0` | Egress restricted to the VPC CIDR |
| AWS-0107 (HIGH) | SSH + MySQL ingress open to `0.0.0.0/0` | Ingress scoped to admin and app CIDRs |
| AWS-0180 (HIGH) | Database publicly accessible | `publicly_accessible = false` |
| AWS-0080 (HIGH) | Database storage unencrypted | `storage_encrypted = true` + KMS CMK |
| AWS-0092 (HIGH) | Bucket `public-read` ACL | Private ACL + ownership controls |
| AWS-0086/0087/0091/0093 (HIGH) | Public access block disabled | All four blocks enabled |
| AWS-0132 (HIGH) | Bucket not encrypted with a CMK | SSE-KMS with a customer-managed key |

Also fixed while there: hardcoded DB password → variable; backups, deletion protection, IAM auth,
performance insights (MEDIUM/LOW). One LOW (AWS-0089, access logging) is **accepted** — a logging
destination bucket needs SSE-S3, not the CMK used elsewhere; tracked as follow-up.

A lesson captured in the history: a first pass added a `logs` bucket to clear a LOW and introduced
5 *new* HIGHs on that bucket — a reminder to rescan after every change, not just the first.

## How to run

```bash
cd iac
trivy config .                       # full report
trivy config --severity HIGH,CRITICAL --exit-code 1 .   # gate: non-zero if any HIGH/CRITICAL
```

## Evidence

| Path | What |
|---|---|
| `main.tf`, `variables.tf` | The hardened infrastructure (current). |
| `trivy-before-full.txt` | Baseline scan of the insecure version (17 findings). |
| `trivy-after-full.txt` | Rescan after fixes (1 LOW). |

The insecure baseline is preserved in git history / the before-scan; `git log -p iac/main.tf` shows
the full before→after diff.
