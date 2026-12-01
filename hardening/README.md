# hardening — Pulsefit API host audit & remediation

Audit the Pulsefit API server with **Lynis**, then fix the findings **in code** with an **Ansible**
playbook (not by hand), and re-audit to show the score change. Also enables automatic security
patching.

## What it does

- Audits a Debian host with Lynis and records the hardening index + findings.
- `playbook/harden.yml` fixes findings across the categories Lynis flagged — SSH settings,
  firewall, unused services/drivers, password policy, core dumps, logging, legal banner — and adds
  automatic security updates + a pending-patch report.
- Re-audits to prove the improvement.

**Result:** hardening index **58 → 67**; **13 Lynis controls resolved**; firewall active;
unattended security upgrades enabled.

## The "VM"

There is no hypervisor in this environment, so the API host is a **Debian 12 Docker container**
standing in for the VM. This is an honest substitution with caveats:

- Lynis skips some kernel/boot/systemd controls in a container, so the absolute score is lower than
  a real VM would show — but the **audit → fix → re-audit delta is real**.
- The container is created with `--cap-add=NET_ADMIN` so `ufw`/iptables genuinely apply.
- One known caveat: after hardening, `ufw status` is **active**, but Lynis's firewall detection
  (`FIRE-4590`) still does not credit it inside a container; on a real VM it would. The +9 index
  comes from the other 13 fixes.

## How to run

```bash
# 1. Start the host (Debian container) and install the tools
docker run -d --name pulsefit-host --cap-add=NET_ADMIN -v "$PWD:/work" debian:12 sleep infinity
docker exec pulsefit-host apt-get update
docker exec pulsefit-host apt-get install -y lynis openssh-server ufw unattended-upgrades ansible sudo

# 2. Baseline audit
docker exec pulsefit-host bash -lc 'lynis audit system --quick --no-colors > /work/reports/lynis-before.txt; \
  cp /var/log/lynis-report.dat /work/reports/lynis-before.dat'

# 3. Harden with Ansible (idempotent)
docker exec pulsefit-host bash -lc 'cd /work/playbook && ansible-playbook -i inventory.ini harden.yml'
#   patch-only:  ... harden.yml --tags patching

# 4. Re-audit
docker exec pulsefit-host bash -lc 'lynis audit system --quick --no-colors > /work/reports/lynis-after.txt; \
  cp /var/log/lynis-report.dat /work/reports/lynis-after.dat'

# 5. Compare
docker exec pulsefit-host bash -lc 'grep "Hardening index" /work/reports/lynis-*.txt'
```

For a real VM, point `playbook/inventory.ini` at the host over SSH instead of `connection=local`;
the playbook is unchanged.

## Layout & evidence

| Path | What |
|---|---|
| `playbook/harden.yml` | The hardening + patching playbook. Each task notes the Lynis control id it addresses. |
| `playbook/inventory.ini` | Target host (local container here). |
| `reports/lynis-before.txt` / `.dat` | Baseline audit (index 58). |
| `reports/lynis-after.txt` / `.dat` | Post-hardening audit (index 67). |
| `reports/ansible-apply.txt` | Playbook run (ok=20, changed=9, failed=0). |
| `reports/pending-patches.txt` | Upgradable packages + the security ones unattended-upgrades would apply. |

Patch cadence rationale: `../docs/patch-management-cadence.md`.
