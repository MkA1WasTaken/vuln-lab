# CF-01: API server base image (Debian 10, end of life)

| | |
|---|---|
| **System** | API server (`pulsefit-api`), internet-facing, sensitive data |
| **vulntriage fix** | #1 "Upgrade base image (debian 10.13 is end of life)", **P1**, due 7 days |
| **Owner** | platform |
| **Change** | Commit `9f9975c` on branch `fix/api-server-deps` |
| **Date** | 2026-12-01 |
| **Status** | Fixed and verified by rescan; not yet merged |

## Finding

The image was built on `python:3.8-slim-buster`: Debian 10.13 and Python 3.8, both past end of
life. Trivy flags the OS as end of life (`EOSL: true`).

- **138 findings** in this one fix: 125 in Debian packages, plus 13 in `pip`, `setuptools` and
  `wheel`, which the base image installs rather than `requirements.txt`.
- 2 Critical: `libdb5.3` CVE-2019-8457 and `zlib1g` CVE-2023-45853.

## Risk

The fix is P1 because 7 findings in it are P1. Each is High or Critical, has an EPSS score of 0.1
or more (likely to be exploited within 30 days), and sits in an internet-facing system with
sensitive data:

| CVE | Package | What it is | EPSS |
|---|---|---|---|
| CVE-2019-8457 | libdb5.3 | Heap out-of-bounds read (Critical) | 0.49 |
| CVE-2023-50868 | libsystemd0, libudev1 | DNSSEC NSEC3 CPU exhaustion | 0.43 |
| CVE-2024-2961 | libc6, libc-bin | glibc `iconv` out-of-bounds write, possible remote code execution | 0.39 |
| CVE-2019-19603 | libsqlite3-0 | SQLite crash on crafted SELECT | 0.11 |
| CVE-2019-19924 | libsqlite3-0 | SQLite error-handling flaw | 0.11 |

Debian stopped publishing fixes for Debian 10, so none of these could be fixed by updating
packages. It also stopped assessing new CVEs against Debian 10, so the old image's count
understated its real exposure.

## Change

`api-server/Dockerfile`:

```diff
-# Old, end-of-life base: Python 3.8 on Debian 10 (buster)
-FROM python:3.8-slim-buster
+# Python 3.14 on Debian 13 (trixie), both supported
+FROM python:3.14-slim-trixie
+
+RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
 ...
-RUN pip install --no-cache-dir -r requirements.txt
+RUN pip install --no-cache-dir -r requirements.txt && pip uninstall -y pip
```

- **`python:3.14-slim-trixie`** is a supported Python on a supported Debian. The `trixie` tag pins
  the Debian release, so a rebuild cannot silently switch the OS.
- **`apt-get upgrade`** applies Debian patches released after the base image was published (here
  `libzstd1`, `login.defs`, `passwd`).
- **Uninstalling pip** removes its bundled copies of `urllib3`, `msgpack` and `setuptools`
  (`pip/_vendor/`), which Trivy reports but the app never uses. Python 3.12+ images no longer
  ship `setuptools` or `wheel` at all.

## Evidence

**Before:** `scans/before/api-old.json` (Trivy, `pulsefit-api:old`). **After:**
`scans/after/api-new.json` (Trivy 0.76.2, `pulsefit-api:new`).

| | Before | After |
|---|---|---|
| OS | Debian 10.13, end of life | Debian 13.8 |
| Python | 3.8.17 | 3.14.10 |
| pip in image | yes | no |
| Findings with a fix available | 103 | **0** |
| Critical | 2 | **0** |
| The 7 P1 CVEs above, plus CVE-2023-50387 and CVE-2024-6345 | 10 matches | **0 matches** |
| P1 fixes for this system (vulntriage) | 2 | **0** |

The total rose from 175 to 226. Debian 13 is actively tracked, so new CVEs are listed against it.
All 226 are "affected" or "fix deferred", meaning Debian has not released a patch yet. vulntriage
groups them into 22 "No fix yet" items, each due for a check at the next rebuild.

App check (`GET /health`, run against each image):

```
pulsefit-api:old /health -> {"service":"pulsefit-api","status":"ok"} HTTP 200
pulsefit-api:new /health -> {"service":"pulsefit-api","status":"ok"} HTTP 200
```

**Reproduce:**

```bash
docker build -t pulsefit-api:new api-server
trivy image --format json --output scans/after/api-new.json pulsefit-api:new
jq '[.Results[].Vulnerabilities[]? | select(.FixedVersion != null and .FixedVersion != "")] | length' scans/after/api-new.json   # 0
jq -r '[.Results[].Vulnerabilities[]? | select(.VulnerabilityID|IN("CVE-2019-8457","CVE-2023-50868","CVE-2024-2961","CVE-2019-19603","CVE-2019-19924","CVE-2023-50387","CVE-2024-6345"))] | length' scans/after/api-new.json   # 0
```

## Follow-up

- Rebuild regularly (weekly, or when Debian publishes a security update) so "no fix yet" findings
  are picked up as soon as patches land. Rebuild with `--pull` to get the newest base image.
- `app.py` runs Flask's development server, which logs "Do not use it in a production
  deployment". Serving the app with `gunicorn` is a separate change.
