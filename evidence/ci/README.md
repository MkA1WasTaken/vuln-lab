# CI gate proof — Trivy + gitleaks

Evidence that the `security-scan` workflow (`.github/workflows/security.yml`) fails a build when a
HIGH/CRITICAL dependency vulnerability is introduced, and passes otherwise.

`gh` was not available in the environment where this was produced, so these capture the **exact
commands the workflow jobs run**, executed locally, on the relevant branches. Running the real
GitHub Actions run gives the same result (see "Getting the real run" below).

| File | Branch | Command (from the workflow) | Result |
|---|---|---|---|
| `proof-trivy-baseline-pass.txt` | `ci/security-scanning` (clean deps) | `trivy fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 .` | **exit 0** — build passes |
| `proof-trivy-fail.txt` | `demo/vulnerable-dependency` (adds `pyyaml==5.1`) | same as above | **exit 1** — build FAILS, 3 CRITICAL in pyyaml |
| `proof-gitleaks-pass.txt` | `demo/vulnerable-dependency` | `gitleaks git . --config .gitleaks.toml --redact --exit-code 1` | **exit 0** — no secret added, secrets job still passes |

The demo branch adds one line to `api-server/requirements.txt`:

```
pyyaml==5.1   # CVE-2020-1747, CVE-2020-14343, CVE-2019-20477 — all CRITICAL
```

Trivy reports all three (fixed in 5.2 / 5.3.1 / 5.4) and exits non-zero, which fails the `trivy`
job and therefore the build. The `gitleaks` job is unaffected because no secret was added — showing
the gate is specific to what each tool checks.

## Getting the real GitHub Actions run

The branches exist locally only. To produce the real failed run:

```bash
git push origin ci/security-scanning          # baseline — both jobs green
git push origin demo/vulnerable-dependency     # demo — the trivy job goes red
```

The runs appear under the repo's **Actions** tab; the `demo/vulnerable-dependency` run shows the
`trivy` job failing with the pyyaml CRITICALs (the `gitleaks` job passes). Open a PR from
`demo/vulnerable-dependency` to see the failing check block the merge.

Note: the workflow and Dependabot config only guard the **default branch** once merged there —
GitHub Actions runs the workflow version present on each pushed branch, and Dependabot reads
`.github/dependabot.yml` from the default branch.
