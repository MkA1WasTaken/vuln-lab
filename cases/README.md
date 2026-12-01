# Fix case files

One file per fix: the finding, its risk, the change made, and before/after evidence.

CF-01..04 come from dependency/image remediation (ranked `vulntriage` items). CF-05..07 are the
three application-code flaws reproduced and fixed in the Juice Shop source (OWASP-style: an
injection, an XSS, and a broken-access-control issue).

| # | Fix | System | Category | Broke anything? | Status |
|---|---|---|---|---|---|
| [CF-01](CF-01-api-base-image.md) | Upgrade base image (Debian 10 EOL) | API server | A03 supply chain | No | Fixed, rescanned, committed `9f9975c` |
| [CF-02](CF-02-api-flask-stack.md) | Upgrade Flask stack | API server | A03 supply chain | No | Fixed, rescanned, committed `9f9975c` |
| [CF-03](CF-03-api-requests-stack.md) | Upgrade requests stack | API server | A03 supply chain | No | Fixed, rescanned, committed `9f9975c` |
| [CF-04](CF-04-juiceshop-jwt-libraries.md) | Replace old JWT libraries | Member app | A03 supply chain | **Yes** — code, key size, tests | Fixed, tests pass, image verified; not committed |
| [CF-05](CF-05-juiceshop-login-sqli.md) | Parameterised login query | Member app | A03 SQL injection | breaks SQLi challenges (intended) | Fixed, before/after tests; not committed |
| [CF-06](CF-06-juiceshop-search-xss.md) | Output-encode search term | Member app | A03 XSS (CWE-79) | No | Fixed, before/after tests; not committed |
| [CF-07](CF-07-juiceshop-basket-idor.md) | Basket ownership check | Member app | A01 broken access control | updates IDOR-era tests (intended) | Fixed, before/after tests; not committed |

CF-05..07 evidence (test logs, before and after) is in `../evidence/owasp-top3/`. All three were
fixed on branch `fix/owasp-top3` of the Juice Shop clone.

## Evidence locations

- **Trivy before/after** (API server): `scans/before/api-old.json`, `scans/after/api-new.json`.
- **Trivy** (Member app image): `scans/before/juiceshop.json`.
- **JWT test logs**: captured under the session scratchpad during the fix; the tallies are quoted
  in CF-04. Re-runnable from the `fix/jwt-libraries` branch of the Juice Shop clone with
  `npm run test:server` and the API tests.

## What "verified" means here

- **API server (CF-01..03):** rebuilt the image, confirmed `GET /health` returns 200, rescanned
  with the same Trivy version and format, and confirmed 0 findings with an available fix remain.
- **Member app (CF-04):** ran the project's unit and API test suites (98 and 66 tests), added
  security regression tests that fail on the old libraries, type-checked, built the Docker image,
  and confirmed login + an authorized route + rejection of an unauthenticated request against the
  running container.
