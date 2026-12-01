# Risk register

`register.csv` is the single, consolidated list of findings from every source in the lab, at the
**remediation-item level** (one row per fix, not per transitive CVE). It is built from the real
tool outputs by `build_register.py` (kept in the session scratchpad) — the numbers are not
hand-typed.

## Columns

| Column | Meaning |
|---|---|
| `ref` | Finding id: `APP-nn` (a vulntriage fix), `AWS-nnnn` (trivy config / IaC), or the Lynis control id |
| `title` | What the finding is |
| `source` | Which tool found it: Trivy (SCA), OWASP ZAP (DAST), Semgrep (SAST), trivy config (IaC), Lynis (host audit) |
| `system` | Affected system |
| `severity` | Native scale per source: `P1..P4` (vulntriage triage priority) or `Critical/High/Medium/Low` |
| `owner` | Team accountable for the fix |
| `opened` / `deadline` | From the triage policy (deadline = opened + per-severity SLA) |
| `status` | `resolved` / `open` / `overdue` / `accepted` / `mitigated` |
| `notes` | Count of underlying findings, or a caveat |

## Where the detail lives

- **`vulntriage-findings.csv`** — every individual app/dependency finding (345 rows: Trivy image
  CVEs, ZAP alerts, Semgrep rules), each mapped to its `APP-nn` fix. This is the authoritative
  per-CVE detail behind the `APP-*` register rows.
- **`vulntriage-fixlist.txt`** — the ranked fix list with open-by-severity counts, overdue flags
  and MTTR.
- IaC detail: `../iac/trivy-before-full.txt` (17 findings) and `../iac/trivy-after-full.txt`.
- Host detail: `../hardening/reports/lynis-before.txt` and `lynis-after.txt`.

## Current totals (point-in-time, 2026-12-01)

- **54 remediation items** across 5 sources.
- Status: **28 resolved, 2 overdue, 22 open, 1 accepted, 1 mitigated.**
- App/deps: 306 scan findings grouped into 27 fixes (P1 4, P2 20, P3 3); open findings by
  severity P1 2 / P2 100 / P3 25 / P4 3; MTTR 9.8 days over 4 resolved.
- IaC: 10 HIGH/CRITICAL resolved, 1 LOW accepted.
- Host: Lynis hardening index 58 → 67; 13 controls resolved.

Rebuild after new scans:
```bash
python3 build_register.py register/vulntriage-findings.csv register/register.csv
```
