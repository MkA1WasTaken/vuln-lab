import csv, collections, sys

detail = sys.argv[1]      # vulntriage-findings.csv
out = sys.argv[2]         # register.csv

# Ledger of resolved / overdue ids (mirrors vulntriage/status.yaml)
resolved_ids = {"CVE-2023-50387", "CVE-2019-14322", "CVE-2018-18074", "hardcoded-jwt-secret"}
overdue_ids = {"CVE-2021-23337", "ZAP-10038"}

rows = []

# --- App / dependency / DAST / SAST findings: aggregate vulntriage fixes ---
by_fix = collections.OrderedDict()
for r in csv.DictReader(open(detail)):
    if not r["fix"]:
        continue
    f = by_fix.setdefault(r["fix"], {"title": r["fix_action"], "pri": r["fix_priority"],
                                     "system": r["system"], "owner": r["owner"], "due": r["due"],
                                     "ids": set(), "scanners": set(), "n": 0})
    f["ids"].add(r["id"]); f["scanners"].add(r["scanner"]); f["n"] += 1
scanner_src = {"trivy": "Trivy (SCA)", "zap": "OWASP ZAP (DAST)", "semgrep": "Semgrep (SAST)"}
for num, f in by_fix.items():
    status = "resolved" if (f["ids"] & resolved_ids) else ("overdue" if (f["ids"] & overdue_ids) else "open")
    src = " / ".join(sorted(scanner_src.get(s, s) for s in f["scanners"]))
    rows.append(["APP-%02d" % int(num), f["title"][:70], src, f["system"], f["pri"],
                 f["owner"], "", f["due"], status, "%d finding(s)" % f["n"]])

# --- IaC (trivy config) findings ---
iac = [
    ("AWS-0104", "SG allows unrestricted egress to any IP", "Critical", "resolved"),
    ("AWS-0107", "SG allows unrestricted ingress (22, 3306) from 0.0.0.0/0", "High", "resolved"),
    ("AWS-0180", "RDS instance publicly accessible", "High", "resolved"),
    ("AWS-0080", "RDS storage not encrypted", "High", "resolved"),
    ("AWS-0092", "S3 bucket public-read ACL", "High", "resolved"),
    ("AWS-0086", "S3 public access block: block_public_acls off", "High", "resolved"),
    ("AWS-0087", "S3 public access block: block_public_policy off", "High", "resolved"),
    ("AWS-0091", "S3 public access block: ignore_public_acls off", "High", "resolved"),
    ("AWS-0093", "S3 public access block: restrict_public_buckets off", "High", "resolved"),
    ("AWS-0132", "S3 bucket not encrypted with CMK", "High", "resolved"),
    ("AWS-0089", "S3 bucket access logging disabled", "Low", "accepted"),
]
for ref, title, sev, status in iac:
    rows.append([ref, title, "trivy config (IaC)", "pulsefit-iac", sev,
                 "platform", "2026-12-01", "2026-12-08" if sev in ("Critical", "High") else "2027-05-30",
                 status, "Terraform; never applied"])

# --- Host hardening (Lynis) findings ---
lynis_resolved = {
    "AUTH-9230": "Password hashing rounds not set", "AUTH-9286": "Password min/max age not set",
    "AUTH-9328": "Default umask too permissive", "KRNL-5820": "Core dumps not disabled",
    "NETW-3200": "Unused network protocols (dccp/sctp/rds/tipc) enabled",
    "USB-1000": "USB storage driver not disabled", "STRG-1846": "Firewire storage driver not disabled",
    "DEB-0280": "libpam-tmpdir not installed", "DEB-0831": "needrestart not installed",
    "PKGS-7370": "debsums not installed", "DEB-0811": "apt-listchanges not installed",
    "ACCT-9622": "Process accounting not enabled", "BANN-7126": "No legal banner",
    "SSH-7408": "sshd_config not hardened",
}
for ref, title in lynis_resolved.items():
    rows.append([ref, title, "Lynis (host audit)", "pulsefit-api-host", "Medium",
                 "platform", "2026-12-01", "2026-12-31", "resolved", "hardening index 58->67"])
lynis_open = [
    ("FIRE-4590", "Firewall not detected by Lynis", "Medium", "open",
     "ufw active but Lynis in container does not credit it"),
    ("PKGS-7392", "Vulnerable/outdated packages present", "High", "mitigated",
     "unattended-upgrades enabled; see pending-patches.txt"),
]
for ref, title, sev, status, note in lynis_open:
    rows.append([ref, title, "Lynis (host audit)", "pulsefit-api-host", sev,
                 "platform", "2026-12-01", "2026-12-31", status, note])

hdr = ["ref", "title", "source", "system", "severity", "owner", "opened", "deadline", "status", "notes"]
with open(out, "w", newline="") as fh:
    w = csv.writer(fh); w.writerow(hdr); w.writerows(rows)

st = collections.Counter(r[8] for r in rows)
print("register rows:", len(rows))
print("by status:", dict(st))
print("by source:", dict(collections.Counter(r[2].split(" (")[0].split(" /")[0] for r in rows)))
