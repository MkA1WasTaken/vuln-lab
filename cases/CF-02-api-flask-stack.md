# CF-02: API server Flask stack (Flask, Werkzeug, Jinja2)

| | |
|---|---|
| **System** | API server (`pulsefit-api`), internet-facing, sensitive data |
| **vulntriage fix** | #2 "Upgrade Flask stack", **P1**, due 7 days |
| **Owner** | backend team |
| **Change** | Commit `9f9975c` on branch `fix/api-server-deps` |
| **Date** | 2026-12-01 |
| **Status** | Fixed and verified by rescan; not yet merged |

## Finding

`requirements.txt` pinned `flask==1.0`, `werkzeug==0.14.1` and `jinja2==2.10`, all from 2018.
That gave **18 findings (18 CVEs)**: 6 High, 10 Medium, 2 Low.

| Package | Installed | CVEs | Highest "fixed in" |
|---|---|---|---|
| Werkzeug | 0.14.1 | 10 | 3.1.9 |
| Jinja2 | 2.10 | 6 | 3.1.6 |
| Flask | 1.0 | 2 | 3.1.3 |

The three are one fix: Flask requires matching Werkzeug and Jinja2 versions, so they can only
move together.

## Risk

The fix is P1 because of **CVE-2019-14322**, a Werkzeug path traversal (CWE-22):

```
CVE-2019-14322 in Werkzeug 0.14.1 (API server, found by trivy)
  - high severity -> P2
  - EPSS 0.56 >= 0.1 -> raise
  - internet-facing + sensitive data -> raise (one level max)
  = P1, owner backend team
```

EPSS 0.56 means a 56% estimated chance of exploitation in the next 30 days. Also in the group:
**CVE-2023-30861** (Flask, High), where a missing `Vary: Cookie` header can let a caching proxy
serve one user's session cookie to another.

## Change

`api-server/requirements.txt`:

```diff
-flask==1.0
-werkzeug==0.14.1
-jinja2==2.10
-markupsafe==2.0.1
-itsdangerous==0.24
-click==6.7
+flask==3.1.3
+werkzeug==3.1.9
+jinja2==3.1.6
```

Target versions are the highest "fixed in" version per package, as vulntriage reported. The old
pins on `markupsafe`, `itsdangerous` and `click` were removed: Flask 3 needs newer versions of all
three, and keeping them would make `pip` fail with a dependency conflict. pip now resolves them
(installed: MarkupSafe 3.0.4, itsdangerous 2.2.0, click 8.5.1).

**Compatibility:** `app.py` only uses `Flask`, `@app.route` and `jsonify`, which are unchanged
from Flask 1.0 to 3.1. No code change was needed.

## Evidence

| | Before | After |
|---|---|---|
| Installed (from the image) | flask 1.0, werkzeug 0.14.1, jinja2 2.10 | flask 3.1.3, werkzeug 3.1.9, jinja2 3.1.6 |
| Findings in Flask, Werkzeug, Jinja2 | 18 | **0** |
| CVE-2019-14322 | Werkzeug 0.14.1, High | **gone** |
| CVE-2023-30861 | Flask 1.0, High | **gone** |

Sources: `scans/before/api-old.json`, `scans/after/api-new.json`. Installed versions were read
inside each running image with `importlib.metadata`.

App check:

```
pulsefit-api:old /health -> {"service":"pulsefit-api","status":"ok"} HTTP 200
pulsefit-api:new /health -> {"service":"pulsefit-api","status":"ok"} HTTP 200
```

**Reproduce:**

```bash
jq -r '.Results[].Vulnerabilities[]? | select(.PkgName|IN("Flask","Werkzeug","Jinja2")) | .VulnerabilityID' scans/after/api-new.json | wc -l   # 0
```

## Follow-up

- The health check covers one route. When the API grows, add tests so future upgrades are
  checked by more than a smoke test.
