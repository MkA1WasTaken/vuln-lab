# Patch cadence — how often we patch, and why

This accompanies the patching section of the Ansible playbook
(`hardening/playbook/harden.yml`, tag `patching`), which enables unattended security upgrades and
produces a pending-patch report.

## The cadence

| Track | What | How often | Why |
|---|---|---|---|
| **Automatic security updates** | `unattended-upgrades` restricted to the distro **security** pocket | **Nightly**, auto-reboot 03:30 if required | Security fixes are low-risk, high-value. Applying them unattended closes the window between a vendor fix and our deployment without waiting for a human. Scoping to the security pocket keeps feature/version churn out. |
| **Routine OS patch cycle** | All remaining OS package updates (non-security), reviewed | **Monthly** (patch Tuesday + a few days) | Batching non-urgent updates limits change/reboot disruption while keeping drift bounded. The few-day lag lets us catch any update the community reports as broken. |
| **Application dependencies** | Dependabot PRs (pip, docker, github-actions) | **Weekly** PRs; merged on the triage SLA below | Keeps libraries current in small, reviewable steps; CI (Trivy + gitleaks) gates each PR. |
| **Emergency / out-of-band** | A single fix for an actively exploited or critical issue | **Within 24–48h**, outside the normal window | KEV-listed or high-EPSS bugs are being exploited now; waiting for the monthly cycle is the risk. |

## Tie-in with the triage SLA

Patch *timeliness for a specific vulnerability* follows the same deadlines the triage policy sets,
so "how often we patch" and "how fast we must fix finding X" are one system:

| Priority | Fix within | Typical driver |
|---|---|---|
| P1 | 7 days (24–48h if KEV/actively exploited) | Critical, or exploited |
| P2 | 30 days | High |
| P3 | 90 days | Medium |
| P4 | 180 days | Low |

The nightly security track usually satisfies P1/P2 for OS packages on its own; the monthly and
weekly tracks cover P3/P4 and application libraries.

## Why automate rather than patch by hand

- **Coverage**: a human forgets; a nightly job does not.
- **Speed**: the exposure window is the time between a fix existing and us applying it — automation
  shrinks it to hours.
- **Evidence**: the playbook writes `hardening/reports/pending-patches.txt` (all upgradable
  packages + the security ones unattended-upgrades would apply), so at any time we can show what is
  outstanding and prove the mechanism works.

## Guardrails

- Auto-reboot is confined to an off-hours window (03:30). Hosts that must not auto-reboot
  (stateful singletons) set `Automatic-Reboot "false"` and are drained manually on the monthly
  cycle.
- `needrestart` (installed by the playbook) flags services still running old libraries after an
  upgrade, so a library fix is not silently undone by a long-running process.
- Every automatic change is logged; the monthly review reads `pending-patches.txt` and the
  unattended-upgrades log to confirm the nightly track is actually applying fixes.
