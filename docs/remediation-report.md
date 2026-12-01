# Pulsefit security remediation report

**To:** Management · **From:** Security · **Date:** 2026-12-01 · **Period:** Nov–Dec 2026

## Summary

We scanned Pulsefit across five angles — application dependencies, running app, source code,
cloud infrastructure-as-code, and the API server host — and consolidated every result into one
register (54 remediation items). We have **fixed 28, mitigated 1, and accepted 1** (a low-risk,
documented item). **22 remain open, 2 of them overdue.** No critical item is unresolved.

The highest risks — an authentication bypass in the member app, an end-of-life server base image,
and internet-open database/storage in the infrastructure code — have been fixed and verified.

## What was found and fixed

| Area | Found | Fixed / verified | Evidence |
|---|---|---|---|
| **App dependencies & image** (Trivy) | 306 findings → 27 fixes (4 P1, 20 P2, 3 P3) | API server base image (Debian 10 EOL), Flask stack, requests stack upgraded; **0 fixable HIGH/CRITICAL left** on the API server after rebuild | `cases/CF-01..03`, `scans/after/` |
| **App code** (manual + Semgrep) | SQL injection in login, reflected XSS, IDOR (another user's basket), outdated JWT libraries | All four fixed in code with regression tests that fail on the vulnerable version | `cases/CF-04..07`, `evidence/owasp-top3/` |
| **Cloud IaC** (trivy config) | 17 findings — 1 CRITICAL, 9 HIGH | **All 10 HIGH/CRITICAL fixed** (public bucket, unencrypted/public database, internet-open firewall); 1 LOW accepted | `iac/trivy-before-full.txt` → `trivy-after-full.txt` |
| **Server host** (Lynis) | Hardening index 58; 32 suggestions | **13 controls fixed** via an Ansible playbook (SSH hardening, firewall, unused drivers/protocols, password policy, core dumps, logging, legal banner); **index 58 → 67** | `hardening/reports/lynis-before.txt` → `lynis-after.txt` |
| **Patching** | Manual/ad-hoc | Automatic nightly security updates enabled; pending-patch report produced | `docs/patch-management-cadence.md`, `hardening/reports/pending-patches.txt` |

## Still open

- **22 open items**, mostly P2/P3 dependency upgrades in the member app (open findings by
  severity: P1 2, P2 100, P3 25, P4 3 at the individual-finding level). These are on track within
  their deadlines.
- **2 overdue** (past their deadline, need attention this week):
  - `APP-03` — vulnerable `lodash` bundled in `sanitize-html` (member app), P1, due 2026-10-08.
  - `APP-17` — missing security headers (CSP/COOP), P2, due 2026-11-14.
- **1 mitigated** — outdated host packages (`PKGS-7392`): unattended security upgrades now apply
  these automatically; tracked, not yet fully drained.

## Accepted risk

- `AWS-0089` (LOW) — S3 access logging to a dedicated bucket deferred; a logging destination
  bucket needs SSE-S3 rather than the CMK used elsewhere. Low risk, reviewed, scheduled as
  follow-up.

## How fast we fix

Mean time to remediate on the items closed this period: **9.8 days**. Deadlines follow the triage
policy (P1 7d, P2 30d, P3 90d, P4 180d) and are enforced by the tooling, which flags anything
overdue.

## Asks of management

1. Approve prioritising the 2 overdue member-app items in the next sprint (see the engineering
   message in `docs/`).
2. Note the one accepted LOW risk above.
3. No budget or staffing change requested; current cadence is holding.

Detail for every item: `register/register.csv`. Procedure: `docs/vulnerability-and-patch-management-procedure.md`.
