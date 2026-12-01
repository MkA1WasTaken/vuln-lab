# vulntriage

Turns vulnerability scan results into a short, ranked list of fixes.

It reads Trivy, OWASP ZAP and Semgrep JSON reports, adds each CVE's EPSS score (the chance it is exploited in the next 30 days) and whether it is on CISA's Known Exploited Vulnerabilities list, weights it by how important the affected Pulsefit system is, and groups findings that one fix resolves. Each fix gets a priority, an owner and a deadline.

## Run it

```bash
pip install pyyaml          

python vulntriage.py scans/api-old.json scans/juiceshop.json scans/zap.json scans/semgrep-juiceshop.json \
    --assets assets.yaml --overrides overrides.yaml --owasp-map owasp-map.yaml
```

The tool detects each report's format itself, so Trivy, ZAP and Semgrep reports can be passed together.

### Semgrep

Scan the source code and save JSON (`--metrics=off` and named rulesets keep the code's details off Semgrep's servers):

```bash
cd juice-shop
semgrep scan --metrics=off --config p/javascript --config p/typescript \
    --config p/owasp-top-ten --json --output ../vuln-lab/scans/semgrep-juiceshop.json .
```

A Semgrep report does not name the code it scanned, so vulntriage uses the file name without `.json` as the system name: `semgrep-juiceshop.json` is looked up as `semgrep-juiceshop` in `assets.yaml`. Its findings go to the owner listed under `code`.

| Option | What it does |
|---|---|
| `--top 20` | Print the top 20 rows (`0` prints all; default 25) |
| `--by-finding` | List individual findings instead of fixes, each with its fix number |
| `--explain CVE-2024-2961` | Show how a finding got its priority and which fix resolves it |
| `--csv ranked.csv` | Save every finding with its fix number, priority and status |
| `--overrides overrides.yaml` | Apply findings marked not reachable or risk-accepted |
| `--owasp-map owasp-map.yaml` | Show each ZAP finding's OWASP Top 10:2025 category, looked up by its CWE |
| `--include-info` | Keep ZAP's informational alerts and Semgrep `INFO` findings (dropped by default) |
| `--offline` | Use cached EPSS and KEV data only (cache lasts a day, in `~/.cache/vulntriage`) |
| `--kev-file kev.json` | Use a downloaded KEV list instead of fetching it |
| `--status status.yaml` | Remediation ledger: open date, state and resolved date per finding, for real deadlines, overdue flags and MTTR |

## Owner, deadline, overdue and MTTR

Every fix is assigned an **owner** (from `assets.yaml`, per layer) and a **deadline** from the
triage policy (P1 7d, P2 30d, P3 90d, P4 180d). With `--status`, deadlines run from each finding's
**open date** rather than today, so overdue is meaningful, and the summary reports progress:

```
Open findings by severity: P1 2, P2 100, P3 25, P4 3 (total 130)
Overdue fixes (past deadline, still open): 2 -> #3 Upgrade sanitize-html (due 2026-10-08), ...
Mean time to remediate: 9.8 days over 4 resolved finding(s)
```

The `Flag` column marks each fix `OVERDUE` or `done`. The ledger (`status.yaml`) records per
finding:

```yaml
status:
  - id: CVE-2023-50387     # id/system/package match like overrides; wildcards ok
    system: pulsefit-api:old
    opened: 2026-11-20
    resolved: 2026-12-01
    state: resolved        # open | resolved | accepted
```

Without `--status`, deadlines run from today and overdue/MTTR are unavailable (stated in the
output).

## One fix, counted once

Findings that the same change resolves are grouped into one fix:

| Findings | One fix |
|---|---|
| Every OS package in an end-of-life base image | Upgrade the base image |
| OS packages built from the same source package (libc6 and libc-bin come from glibc) | Upgrade that source package |
| One library in one system, across all its CVEs | Upgrade it to the highest "fixed in" version among them |
| One ZAP alert type on one site | One configuration or code change |
| One Semgrep rule in one codebase, in every place it matched | One code change |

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

ZAP alerts and Semgrep findings have no CVE, so no CVSS, EPSS or KEV data. Their priority starts from ZAP's risk rating or the Semgrep rule's severity (ERROR = High, WARNING = Medium, INFO = Low) and follows the same rules, so they reach P2 at most.

## Overrides

Scanners report every vulnerable package, even when the vulnerable code can never run. `overrides.yaml` records a person's judgement on a specific finding:

- `reachable: false` lowers its priority by one level.
- `accept: true` takes it off the fix list; it stays in the CSV with status `accepted`.

Every override needs a `reason` and a `review` date. Overrides without a reason, or past their review date, are ignored with a warning, so nothing stays hidden by accident.

`id` and `package` accept wildcards, so one override can cover a whole folder of Semgrep matches (`package: ".github/*"`) or every CVE in one package (`id: "CVE-*"`, `package: tar`). A wildcard `id` without a `package` is ignored, since it would match everything.

### Same fix

Scanners cannot always tell that one change resolves several findings, for example when a vulnerable library is a copy bundled inside another library. The `same_fix` list in `overrides.yaml` groups them:

```yaml
same_fix:
  - system: bkimminich/juice-shop
    name: Upgrade sanitize-html
    packages: [sanitize-html, lodash]
    reason: "The vulnerable lodash 2.4.2 is the copy bundled inside sanitize-html"
```

`packages` matches package names; `ids` matches CVE, ZAP or Semgrep ids instead. `fix: base-image` in place of `name` joins the group to that system's base image upgrade. Groups need a `reason`, which `--explain` shows.

## Files

| File | What it holds |
|---|---|
| `assets.yaml` | Each scanned image or site: exposure, data sensitivity, owners per layer |
| `overrides.yaml` | Findings marked not reachable or risk-accepted, with reasons |
| `owasp-map.yaml` | CWE to OWASP Top 10:2025 category, for ZAP findings and Semgrep rules that name no 2025 category |

Trivy findings are always shown as A03:2025 Software Supply Chain Failures, since they are known-vulnerable components. Semgrep rules usually name their own OWASP 2025 category, which is used as is.
