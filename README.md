  # vuln-lab

A personal security lab for practising the full vulnerability-management loop against a
deliberately insecure target: **scan → triage → fix → retest → document**. It pairs OWASP Juice
Shop (an intentionally vulnerable web app) and a small Flask "Pulsefit API" demo service with a
home-grown triage tool and a set of worked fixes, each written up as a case file with before/after
evidence.

> **Scope & safety.** Everything here targets applications in this lab that the owner controls
> (Juice Shop is built by OWASP to be attacked; the Pulsefit API is a local demo). Nothing here is
> for use against systems you are not authorised to test.

## What's in here

| Path | What it is |
|---|---|
| `api-server/` | "Pulsefit API": a tiny Flask app (`app.py`) with a `Dockerfile`. Deliberately started on an end-of-life base image with outdated dependencies, then remediated (see CF-01..03). |
| `vulntriage/` | A Python tool that turns Trivy, OWASP ZAP and Semgrep JSON reports into one ranked list of fixes. Has its own [README](vulntriage/README.md). |
| `scans/before/` | Baseline scans: Trivy (`api-old.json`, `juiceshop.json`), ZAP (`zap.json`), Semgrep (`semgrep-juiceshop.json`), plus the ZAP HTML report. |
| `scans/after/` | Post-fix rescan of the API server (`api-new.json`). |
| `cases/` | One case file per fix (finding, risk, change, before/after evidence). See [cases/README.md](cases/README.md). |
| `evidence/` | Saved test logs backing the application-code fixes (`evidence/owasp-top3/`) and the CI gate (`evidence/ci/`). |
| `hardening/` | Pulsefit API host audit with **Lynis** + an **Ansible** hardening/patching playbook; index 58 → 67. Its own [README](hardening/README.md). |
| `iac/` | Pulsefit **Terraform** (bucket, database, firewall) scanned with **trivy config**; all HIGH/CRITICAL fixed. Its own [README](iac/README.md). |
| `register/` | The consolidated risk register (`register.csv`) merging every source, plus the builder and vulntriage detail. See [register/README.md](register/README.md). |
| `docs/` | Management & process docs: the [procedure](docs/vulnerability-and-patch-management-procedure.md), [patch cadence](docs/patch-management-cadence.md), [remediation report](docs/remediation-report.md), and the two engineering [messages](docs/message-to-engineering.md). |
| `.github/` | CI: `security-scan` workflow (Trivy + gitleaks, fails on HIGH/CRITICAL or secrets) and Dependabot config. |

The **OWASP Juice Shop source** is not vendored in this repo. It is a separate clone at
`../juice-shop` (sibling directory), checked out at the same commit as the scanned Docker image
(`266448a`, v20.4.0-SNAPSHOT). The code fixes CF-04..07 live on branches of that clone.

## Toolchain

| Tool | Version used | Role |
|---|---|---|
| [Trivy](https://trivy.dev) | 0.76.2 | Container image & dependency scanning (SCA) |
| [OWASP ZAP](https://www.zaproxy.org) | (baseline report in `scans/before/`) | Dynamic scan of the running app (DAST) |
| [Semgrep](https://semgrep.dev) | 1.187.0 | Static analysis of the Juice Shop source (SAST) |
| [gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | Secret scanning + a local `pre-commit` hook |
| Docker | — | Building/running the API server and Juice Shop images |
| Node.js 26 / npm, Python 3.14 | — | Running the apps and their test suites |

## The workflow

1. **Scan** the targets with Trivy (images), ZAP (running app) and Semgrep (source). Reports land
   in `scans/`.
2. **Triage** with `vulntriage`: it merges the reports, adds EPSS exploit-likelihood and CISA KEV
   data, weights findings by each system's exposure/data sensitivity, groups findings that one
   fix resolves, and prints a ranked, owner-assigned, deadlined fix list. Judgement calls (not
   reachable / risk-accepted / "one fix resolves these") live in `vulntriage/overrides.yaml`, each
   with a reason and review date; longer exception records are in `vulntriage/exceptions/`.
3. **Fix** — top-ranked items first. Dependency/image fixes (CF-01..04) and application-code fixes
   (CF-05..07).
4. **Retest** — rebuild & rescan (API server) or run the app's test suites (Juice Shop), capturing
   before/after evidence.
5. **Document** — a case file per fix in `cases/`.

### Run the triage tool

```bash
cd vulntriage
pip install pyyaml
python vulntriage.py ../scans/before/api-old.json ../scans/before/juiceshop.json \
    ../scans/before/zap.json ../scans/before/semgrep-juiceshop.json \
    --assets assets.yaml --overrides overrides.yaml --owasp-map owasp-map.yaml
```
See [vulntriage/README.md](vulntriage/README.md) for all options (`--by-finding`, `--explain`,
`--csv`, `--offline`, …).

### Rebuild & rescan the API server

```bash
docker build -t pulsefit-api:new api-server
trivy image --format json --output scans/after/api-new.json pulsefit-api:new
```

### Secret scanning

`gitleaks git .` scans history; a `pre-commit` hook (in `.git/hooks/`) blocks commits that contain
secrets. The hook is local to this clone — CI should run gitleaks too.

## Fixes delivered

Dependency / image remediation on the Pulsefit API (committed, verified by rescan — 0 findings
with an available fix remain):

- **CF-01** base image Debian 10 → 13 (end-of-life), **CF-02** Flask stack, **CF-03** requests
  stack, each removing the targeted CVEs.

Application-code fixes in the Juice Shop source (branches of `../juice-shop`):

- **CF-04** replace the 2015-era JWT libraries (the upgrade that broke the app — see the case file).
- **CF-05** SQL injection in login → parameterised query.
- **CF-06** reflected XSS in search → output encoding.
- **CF-07** reading another user's basket (IDOR) → ownership check.

Each fix has before/after evidence; CF-05..07 tests are in `evidence/owasp-top3/`. Full index:
[cases/README.md](cases/README.md).

## Reproducing the application-code fixes (CF-05..07)

```bash
# in the Juice Shop clone
cd ../juice-shop && git switch fix/owasp-top3
npm install && npm rebuild sqlite3          # native module

# backend: SQLi + IDOR security tests, and the project's own suites
node --import ./test/api/helpers/test-env.mjs --import tsx --test test/api/securityTop3.test.ts
node --import ./test/api/helpers/test-env.mjs --import tsx --test test/api/login.test.ts test/api/basket.test.ts

# frontend: reflected-XSS component spec
cd frontend && node_modules/.bin/ng test --watch=false \
  --include='src/app/search-result/search-result.component.spec.ts'
```

Current status: backend security suite 6/6, `login` 18/18, `basket` 27/27, search-result spec
30/30, `tsc` clean.

## Caveats

- The Juice Shop clone's fix branches (`fix/jwt-libraries`, `fix/owasp-top3`) and this repo's
  `cases/` + `evidence/` are **not yet committed/merged** at time of writing.
- CF-05 and CF-07 intentionally disable the corresponding Juice Shop "challenges" — that is the
  point of fixing the training vulnerability.
- Scan counts are a point-in-time snapshot; CVE feeds change, so rescan before relying on numbers.
