# vulntriage

Turns vulnerability scan results into a short, ranked list of fixes.

It reads Trivy and OWASP ZAP JSON reports, adds each CVE's EPSS score (the chance it is exploited in the next 30 days) and whether it is on CISA's Known Exploited Vulnerabilities list, weights it by how important the affected Pulsefit system is, and groups findings that one fix resolves. Each fix gets a priority, an owner and a deadline.

## Run it

```bash
pip install pyyaml          

python vulntriage.py scans/api-old.json scans/juiceshop.json scans/zap.json \
    --assets assets.yaml --overrides overrides.yaml --owasp-map owasp-map.yaml
```

The tool detects each report's format itself, so Trivy and ZAP reports can be passed together.

| Option | What it does |
|---|---|
| `--top 20` | Print the top 20 rows (`0` prints all; default 25) |
| `--by-finding` | List individual findings instead of fixes, each with its fix number |
| `--explain CVE-2024-2961` | Show how a finding got its priority and which fix resolves it |
| `--csv ranked.csv` | Save every finding with its fix number, priority and status |
| `--overrides overrides.yaml` | Apply findings marked not reachable or risk-accepted |
| `--owasp-map owasp-map.yaml` | Show each ZAP finding's OWASP Top 10:2025 category, looked up by its CWE |
| `--include-info` | Keep ZAP's informational alerts (dropped by default) |
| `--offline` | Use cached EPSS and KEV data only (cache lasts a day, in `~/.cache/vulntriage`) |
| `--kev-file kev.json` | Use a downloaded KEV list instead of fetching it |

## One fix, counted once

Findings that the same change resolves are grouped into one fix:

| Findings | One fix |
|---|---|
| Every OS package in an end-of-life base image | Upgrade the base image |
| OS packages built from the same source package (libc6 and libc-bin come from glibc) | Upgrade that source package |
| One library in one system, across all its CVEs | Upgrade it to the highest "fixed in" version among them |
| One ZAP alert type on one site | One configuration or code change |

A fix takes the most urgent priority among its findings. The summary line shows how many findings, unique CVEs and fixes there are, for example "300 findings resolved by 40 fixes".

## How priority is decided

Rules from `triage-policy.md`, applied to each finding in order:

1. Start from CVSS severity: Critical P1, High P2, Medium P3, Low P4.
2. On the KEV list and reachable: P1, whatever the score.
3. EPSS of 0.1 or more: raise one level.
4. Internet-facing or sensitive data: raise one level, at most one even when both apply. Not reachable: lower one level.
5. P1 needs evidence of exploitation (KEV, or EPSS of 0.1 or more). Without it a finding is P2 at most.
6. Never above P1 or below P4.

| Priority | Fix within |
|---|---|
| P1 | 7 days |
| P2 | 30 days |
| P3 | 90 days |
| P4 | 180 days |

ZAP alerts have no CVE, so no CVSS, EPSS or KEV data. Their priority starts from ZAP's risk rating and follows the same rules, so a ZAP alert reaches P2 at most.

## Overrides

Scanners report every vulnerable package, even when the vulnerable code can never run. `overrides.yaml` records a person's judgement on a specific finding:

- `reachable: false` lowers its priority by one level.
- `accept: true` takes it off the fix list; it stays in the CSV with status `accepted`.

Every override needs a `reason` and a `review` date. Overrides without a reason, or past their review date, are ignored with a warning, so nothing stays hidden by accident.

## Files

| File | What it holds |
|---|---|
| `assets.yaml` | Each scanned image or site: exposure, data sensitivity, owners per layer |
| `overrides.yaml` | Findings marked not reachable or risk-accepted, with reasons |
| `owasp-map.yaml` | CWE to OWASP Top 10:2025 category, for ZAP findings |

Trivy findings are always shown as A03:2025 Software Supply Chain Failures, since they are known-vulnerable components.
