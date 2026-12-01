# CF-03: API server requests stack (requests, urllib3, idna)

| | |
|---|---|
| **System** | API server (`pulsefit-api`), internet-facing, sensitive data |
| **vulntriage fix** | #5 "Upgrade requests stack", **P2**, due 30 days |
| **Owner** | backend team |
| **Change** | Commit `9f9975c` on branch `fix/api-server-deps` |
| **Date** | 2026-12-01 |
| **Status** | Fixed and verified by rescan; not yet merged |

## Finding

`requirements.txt` pinned `requests==2.19.0` (2018). That version caps `urllib3` below 1.24 and
`idna` below 2.8, so pip could only install old copies of both. Together they gave
**19 findings (19 CVEs)**: 7 High, 12 Medium.

| Package | Installed | CVEs | Highest "fixed in" |
|---|---|---|---|
| urllib3 | 1.23 | 12 | 2.8.0 |
| requests | 2.19.0 | 5 | 2.33.0 |
| idna | 2.7 | 2 | 3.15 |

## Risk

```
CVE-2018-18074 in requests 2.19.0 (API server, found by trivy)
  CWE-522
  - high severity -> P2
  - internet-facing + sensitive data -> raise (one level max)
  - no evidence of exploitation -> P2 at most
  = P2, owner backend team
```

CVE-2018-18074: when a request is redirected from HTTPS to HTTP, `requests` keeps the
`Authorization` header, so credentials can be sent in clear text. No finding in the group has an
EPSS score of 0.1 or more, so the policy caps it at P2.

**Exposure today:** `app.py` does not import `requests`, so the code is installed but not
called. That would justify a "not reachable" override, but the upgrade was cheap and removes the
risk before any code starts using it.

## Change

`api-server/requirements.txt`:

```diff
-requests==2.19.0
+requests==2.33.0
+urllib3==2.8.0
+idna==3.15
```

`urllib3` and `idna` are pinned explicitly at their fixed versions, so a future `requests`
release cannot pull them back to a vulnerable version.

## Evidence

| | Before | After |
|---|---|---|
| Installed (from the image) | requests 2.19.0, urllib3 1.23, idna 2.7 | requests 2.33.0, urllib3 2.8.0, idna 3.15 |
| Findings in requests, urllib3, idna | 19 | **0** |
| CVE-2018-18074 | requests 2.19.0, High | **gone** |

The first rescan still showed **urllib3 2.7.0** with 3 CVEs. It was the copy bundled inside
`pip` (`pip/_vendor/urllib3`, listed in `pip/_vendor/vendor.txt`), not the app's copy, which was
2.8.0. Removing pip from the image (CF-01) cleared it.

Sources: `scans/before/api-old.json`, `scans/after/api-new.json`.

**Reproduce:**

```bash
jq -r '.Results[].Vulnerabilities[]? | select(.PkgName|IN("requests","urllib3","idna")) | .VulnerabilityID' scans/after/api-new.json | wc -l   # 0
```
