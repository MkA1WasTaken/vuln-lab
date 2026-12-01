#!/usr/bin/env python3
"""vulntriage: turn Trivy and ZAP findings into a ranked list of fixes.

Reads Trivy and OWASP ZAP JSON reports, adds EPSS exploit-likelihood scores and
the CISA Known Exploited Vulnerabilities (KEV) flag, applies overrides (findings
marked not reachable or risk-accepted), and scores every finding against the
triage policy. Findings that one fix resolves are then grouped and counted once:

  - every OS package in an end-of-life base image -> "upgrade the base image"
  - OS packages from the same source package      -> "upgrade <source package>"
  - one library (npm, PyPI...) in one system      -> "upgrade <library>"
  - one ZAP alert type on one site                -> one config or code change

A fix takes the most urgent priority of the findings it resolves.

Priority rules (triage-policy.md):
  1. Start from CVSS severity: Critical=P1, High=P2, Medium=P3, Low=P4.
  2. On the KEV list and reachable -> P1, whatever the score.
  3. EPSS >= 0.1 -> raise one level.
  4. Internet-facing or sensitive data -> raise one level (one level max, even
     when both apply). Not reachable -> lower one level.
  5. P1 needs evidence of exploitation (KEV, or EPSS >= 0.1). Without it a
     finding is P2 at most.
  6. Never above P1 or below P4.

Usage:
  python vulntriage.py scans/*.json --assets assets.yaml
  python vulntriage.py scans/*.json --assets assets.yaml --overrides overrides.yaml
  python vulntriage.py scans/*.json --assets assets.yaml --explain CVE-2024-2961
  python vulntriage.py scans/*.json --assets assets.yaml --by-finding
"""

import argparse
import csv
import functools
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import date, timedelta
from pathlib import Path

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_DIR = Path.home() / ".cache" / "vulntriage"
CACHE_MAX_AGE = 24 * 3600  # seconds

SEVERITY_TO_PRIORITY = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "UNKNOWN": 4}
DEADLINE_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}
EPSS_HIGH = 0.1
NO_FIX = "no fix"


# ---------------------------------------------------------------- files

def read_data_file(path):
    """Read a YAML or JSON file."""
    text = Path(path).read_text()
    if path.endswith((".yaml", ".yml")):
        import yaml
        return yaml.safe_load(text) or {}
    return json.loads(text)


def load_assets(path):
    return read_data_file(path).get("assets", {})


def load_owasp_map(path):
    """CWE -> OWASP Top 10 category, e.g. {"CWE-79": "A05:2025 Injection"}."""
    if not path:
        return {}
    return {str(k).upper(): v for k, v in (read_data_file(path).get("cwe") or {}).items()}


def load_overrides(path, today):
    """Overrides mark a finding as not reachable or risk-accepted, with a reason.
    An override past its review date is ignored, so nothing stays hidden forever."""
    if not path:
        return []
    active = []
    for o in read_data_file(path).get("overrides") or []:
        if not o.get("id"):
            print(f"warning: override without an id ignored: {o}", file=sys.stderr)
            continue
        if not o.get("reason"):
            print(f"warning: override for {o['id']} has no reason; ignored", file=sys.stderr)
            continue
        review = o.get("review")
        if review and date.fromisoformat(str(review)) < today:
            print(f"warning: override for {o['id']} passed its review date ({review}); ignored",
                  file=sys.stderr)
            continue
        active.append(o)
    return active


# --------------------------------------------------------------- reports

def load_findings(report_paths, include_info=False):
    """Read every report, detect Trivy or ZAP, merge without duplicates."""
    findings, seen = [], set()
    for path in report_paths:
        report = json.loads(Path(path).read_text())
        if "site" in report:
            new = parse_zap(report, include_info)
        elif "Results" in report or "ArtifactName" in report:
            new = parse_trivy(report, Path(path).stem)
        else:
            print(f"warning: {path} is neither a Trivy nor a ZAP JSON report; skipped", file=sys.stderr)
            continue
        for f in new:
            key = (f["artifact"], f["id"], f["package"], f["installed"])
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return findings


def parse_trivy(report, fallback_name):
    artifact = report.get("ArtifactName", fallback_name)
    os_info = (report.get("Metadata") or {}).get("OS") or {}
    os_name = f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip()
    os_eol = bool(os_info.get("EOSL"))
    out = []
    for result in report.get("Results", []):
        layer = result.get("Class", "")  # os-pkgs or lang-pkgs
        for v in result.get("Vulnerabilities") or []:
            out.append({
                "scanner": "trivy",
                "artifact": artifact,
                "layer": layer,
                "id": v["VulnerabilityID"],
                "package": v["PkgName"],
                "source": v.get("SrcName") or v["PkgName"],  # Debian source package
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", "") or NO_FIX,
                "severity": v.get("Severity", "UNKNOWN").upper(),
                "cvss": cvss_score(v),
                "cwe": [c.upper() for c in v.get("CweIDs") or []],
                "owasp": "A03:2025 Software Supply Chain Failures",
                "os": os_name,
                "os_eol": os_eol and layer == "os-pkgs",
                "title": v.get("Title", ""),
            })
    return out


def cvss_score(vuln):
    """Prefer the NVD v3 score, then any other source's v3 score."""
    sources = vuln.get("CVSS") or {}
    if "nvd" in sources and sources["nvd"].get("V3Score"):
        return sources["nvd"]["V3Score"]
    for s in sources.values():
        if s.get("V3Score"):
            return s["V3Score"]
    return None


ZAP_RISK = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}


def parse_zap(report, include_info):
    """ZAP alerts have no CVE, so no CVSS, EPSS or KEV; priority comes from
    ZAP's risk rating and the system's importance."""
    out = []
    for site in report.get("site", []):
        artifact = site.get("@name", "")
        for a in site.get("alerts", []):
            risk = ZAP_RISK.get(str(a.get("riskcode")), "UNKNOWN")
            if risk == "INFO" and not include_info:
                continue
            cwe = str(a.get("cweid", ""))
            name = a.get("name") or a.get("alert", "")
            count = a.get("count") or len(a.get("instances", []))
            out.append({
                "scanner": "zap",
                "artifact": artifact,
                "layer": "web",
                "id": f"ZAP-{a.get('pluginid', '?')}",
                "package": name,
                "source": name,
                "installed": f"{count} URLs",
                "fixed": "config/code",
                "severity": "LOW" if risk == "INFO" else risk,
                "cvss": None,
                "cwe": [f"CWE-{cwe}"] if cwe not in ("", "0", "-1") else [],
                "owasp": "",
                "os": "",
                "os_eol": False,
                "title": name,
            })
    return out


# ------------------------------------------------------------ enrichment

def fetch_cached(url, cache_name, offline):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache = CACHE_DIR / cache_name
    if cache.exists() and (offline or time.time() - cache.stat().st_mtime < CACHE_MAX_AGE):
        return json.loads(cache.read_text())
    if offline:
        return None
    req = urllib.request.Request(url, headers={"User-Agent": "vulntriage"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read())
    cache.write_text(json.dumps(data))
    return data


def load_kev(offline, kev_file=None):
    try:
        data = json.loads(Path(kev_file).read_text()) if kev_file else fetch_cached(KEV_URL, "kev.json", offline)
    except Exception as e:
        print(f"warning: could not load the KEV list ({e}); treating all as not listed", file=sys.stderr)
        return None
    if not data:
        return None
    return {item["cveID"] for item in data.get("vulnerabilities", [])}


def load_epss(cve_ids, offline):
    scores = {}
    cves = sorted(c for c in set(cve_ids) if c.startswith("CVE-"))
    for i in range(0, len(cves), 50):
        batch = cves[i:i + 50]
        url = EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(batch)})
        name = "epss-" + re.sub(r"[^A-Za-z0-9]", "", batch[0] + batch[-1]) + f"-{len(batch)}.json"
        try:
            data = fetch_cached(url, name, offline)
        except Exception as e:
            print(f"warning: EPSS lookup failed ({e}); continuing without it", file=sys.stderr)
            return scores
        for row in (data or {}).get("data", []):
            scores[row["cve"]] = float(row["epss"])
    return scores


# ---------------------------------------------------------------- triage

def matching_override(f, overrides):
    for o in overrides:
        if o["id"] != f["id"]:
            continue
        if o.get("system") and o["system"] != f["artifact"]:
            continue
        if o.get("package") and o["package"] not in (f["package"], f["source"]):
            continue
        return o
    return None


def triage(f, asset, kev, epss, override=None):
    """Apply the policy rules. Returns (priority, reasons)."""
    exposure = asset.get("exposure", "internal")  # internet | internal | unreachable
    data = asset.get("data", "normal")            # high | normal
    if override and override.get("reachable") is False:
        exposure = "unreachable"
    reasons = []

    priority = SEVERITY_TO_PRIORITY.get(f["severity"], 4)
    reasons.append(f"{f['severity'].lower()} severity -> P{priority}")

    in_kev = bool(kev and f["id"] in kev)
    score = epss.get(f["id"])
    exploited = in_kev or (score is not None and score >= EPSS_HIGH)

    if in_kev and exposure != "unreachable":
        reasons.append("known exploited (KEV) -> P1")
        return 1, reasons

    if score is not None and score >= EPSS_HIGH:
        priority -= 1
        reasons.append(f"EPSS {score:.2f} >= {EPSS_HIGH} -> raise")

    context = []
    if exposure == "internet":
        context.append("internet-facing")
    if data == "high":
        context.append("sensitive data")
    if exposure == "unreachable":
        priority += 1
        why = f" ({override['reason']})" if override else ""
        reasons.append(f"not reachable{why} -> lower")
    elif context:
        priority -= 1
        reasons.append(" + ".join(context) + " -> raise (one level max)")

    if priority <= 1 and not exploited:
        priority = 2
        reasons.append("no evidence of exploitation -> P2 at most")

    return max(1, min(4, priority)), reasons


def score_findings(findings, assets, kev, epss, overrides, owasp_map):
    """Score every finding. Returns (active findings, accepted findings)."""
    active, accepted, warned = [], [], set()
    for f in findings:
        asset = assets.get(f["artifact"], {})
        if not asset and f["artifact"] not in warned:
            warned.add(f["artifact"])
            print(f"warning: {f['artifact']} is not in the assets file; treating it as internal, "
                  "normal data, no owner", file=sys.stderr)
        o = matching_override(f, overrides)
        f["override"] = o
        f["priority"], f["reasons"] = triage(f, asset, kev, epss, o)
        f["epss"] = epss.get(f["id"])
        f["kev"] = bool(kev and f["id"] in kev)
        f["system"] = asset.get("name", f["artifact"])
        f["owner"] = asset.get("owners", {}).get(f["layer"], asset.get("owner", "unassigned"))
        if not f["owasp"]:
            f["owasp"] = next((owasp_map[c] for c in f["cwe"] if c in owasp_map), "")
        (accepted if o and o.get("accept") else active).append(f)
    return active, accepted


# ----------------------------------------------------------------- fixes

def version_cmp(a, b):
    """Compare two version strings the way dpkg does (works for semver too):
    digits compare as numbers, '~' sorts before anything, epochs count first."""
    def split_epoch(v):
        return (int(v.split(":", 1)[0]), v.split(":", 1)[1]) if re.match(r"^\d+:", v) else (0, v)

    def order(c):
        if c == "~":
            return -1
        if c.isalpha():
            return ord(c)
        return ord(c) + 256 if c else 0

    def cmp_part(x, y):
        while x or y:
            nx = re.match(r"^[^0-9]*", x).group()
            ny = re.match(r"^[^0-9]*", y).group()
            for i in range(max(len(nx), len(ny))):
                cx = order(nx[i]) if i < len(nx) else 0
                cy = order(ny[i]) if i < len(ny) else 0
                if cx != cy:
                    return -1 if cx < cy else 1
            x, y = x[len(nx):], y[len(ny):]
            dx = re.match(r"^[0-9]*", x).group()
            dy = re.match(r"^[0-9]*", y).group()
            if int(dx or 0) != int(dy or 0):
                return -1 if int(dx or 0) < int(dy or 0) else 1
            x, y = x[len(dx):], y[len(dy):]
        return 0

    ea, va = split_epoch(a)
    eb, vb = split_epoch(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return cmp_part(va, vb)


def highest_fixed_version(values):
    """The lowest version that fixes every finding in a group is the highest
    'fixed in' version among them. "2.2.5, 2.3.2" lists fixes on two branches;
    taking the highest is a safe upgrade target."""
    versions = []
    for v in values:
        versions += re.findall(r"[0-9][0-9A-Za-z.+~:\-]*", v)
    if not versions:
        return None
    return max(versions, key=functools.cmp_to_key(version_cmp)).rstrip(".-")


def fix_key_and_action(f):
    """Which single fix resolves this finding, and how to describe it."""
    has_fix = f["fixed"] != NO_FIX
    if f["scanner"] == "zap":
        return (f["artifact"], "zap", f["id"]), f"Fix: {f['package']}"
    if f["os_eol"]:
        return ((f["artifact"], "base-image"),
                f"Upgrade base image ({f['os']} is end of life)")
    if f["layer"] == "os-pkgs":
        if has_fix:
            return (f["artifact"], "os", f["source"]), f"Upgrade {f['source']} (OS package)"
        return (f["artifact"], "os-nofix", f["source"]), f"No fix yet: {f['source']} (OS package)"
    if has_fix:
        return (f["artifact"], "lib", f["package"]), f"Upgrade {f['package']}"
    return (f["artifact"], "lib-nofix", f["package"]), f"No fix yet: {f['package']}"


def group_fixes(findings, today):
    groups = {}
    for f in findings:
        key, action = fix_key_and_action(f)
        g = groups.setdefault(key, {"action": action, "findings": [], "system": f["system"],
                                    "owner": f["owner"], "artifact": f["artifact"]})
        g["findings"].append(f)
        f["fix_action"] = action

    fixes = []
    for g in groups.values():
        fs = g["findings"]
        target = highest_fixed_version(x["fixed"] for x in fs if x["fixed"] not in (NO_FIX, "config/code"))
        if target and not g["action"].startswith(("Upgrade base image", "Fix:")):
            g["action"] += f" to {target} or later"
        g["priority"] = min(x["priority"] for x in fs)
        g["kev"] = any(x["kev"] for x in fs)
        g["epss"] = max((x["epss"] or 0 for x in fs), default=0)
        g["cvss"] = max((x["cvss"] or 0 for x in fs), default=0)
        g["cves"] = sorted({x["id"] for x in fs})
        g["packages"] = sorted({x["package"] for x in fs})
        g["due"] = (today + timedelta(days=DEADLINE_DAYS[g["priority"]])).isoformat()
        g["owasp"] = sorted({x["owasp"].split(":")[0] for x in fs if x["owasp"]})
        g["worst"] = sorted(fs, key=finding_sort_key)[0]
        for x in fs:
            x["fix_priority"] = g["priority"]
        fixes.append(g)
    fixes.sort(key=lambda g: (g["priority"], not g["kev"], -g["epss"], -g["cvss"], -len(g["cves"])))
    for i, g in enumerate(fixes, 1):
        g["num"] = i
        for x in g["findings"]:
            x["fix_num"] = i
    return fixes


def finding_sort_key(f):
    return (f["priority"], not f["kev"], -(f["epss"] or 0), -(f["cvss"] or 0))


# ---------------------------------------------------------------- output

def print_fixes(fixes, findings, accepted, top):
    rows = fixes[:top] if top else fixes
    header = (f"{'#':>3}  {'Pri':3}  {'Fix':58} {'CVEs':>4} {'Worst':16} {'EPSS':>5} {'KEV':3}  "
              f"{'System':12} {'Owner':12} Due")
    print(header)
    print("-" * len(header))
    for g in rows:
        epss = f"{g['epss']:.2f}" if g["epss"] else "-"
        print(f"{g['num']:>3}  P{g['priority']}   {g['action'][:58]:58} {len(g['cves']):>4} "
              f"{g['worst']['id'][:16]:16} {epss:>5} {'yes' if g['kev'] else 'no':3}  "
              f"{g['system'][:12]:12} {g['owner'][:12]:12} {g['due']}")
    counts = {p: sum(1 for g in fixes if g["priority"] == p) for p in (1, 2, 3, 4)}
    unique = len({(f["artifact"], f["id"]) for f in findings})
    print(f"\n{len(findings)} findings ({unique} unique per system) resolved by {len(fixes)} fixes: "
          + ", ".join(f"P{p} {n}" for p, n in counts.items()))
    unreachable = sum(1 for f in findings if f["override"] and f["override"].get("reachable") is False)
    if unreachable or accepted:
        print(f"Overrides: {unreachable} marked not reachable (priority lowered), "
              f"{len(accepted)} risk-accepted (not listed)")


def print_findings(findings, top):
    rows = sorted(findings, key=finding_sort_key)
    rows = rows[:top] if top else rows
    header = (f"{'#':>3}  {'Pri':3}  {'ID':16} {'Package / issue':24} {'Sev':8} {'CVSS':>4} {'EPSS':>5} "
              f"{'KEV':3}  {'OWASP':5} {'Fix #':>5}  System")
    print(header)
    print("-" * len(header))
    for i, f in enumerate(rows, 1):
        cvss = f"{f['cvss']:.1f}" if f["cvss"] is not None else "-"
        epss = f"{f['epss']:.2f}" if f["epss"] is not None else "-"
        owasp = f["owasp"].split(":")[0] if f["owasp"] else "-"
        print(f"{i:>3}  P{f['priority']}   {f['id'][:16]:16} {f['package'][:24]:24} {f['severity'][:8]:8} "
              f"{cvss:>4} {epss:>5} {'yes' if f['kev'] else 'no':3}  {owasp:5} {f['fix_num']:>5}  {f['system']}")
    print(f"\n{len(findings)} findings; the Fix # column points to the fix list (run without --by-finding)")


def explain(findings, accepted, wanted):
    hits = [f for f in findings + accepted if f["id"] == wanted]
    if not hits:
        print(f"{wanted} not found", file=sys.stderr)
        return
    for f in hits:
        print(f"{f['id']} in {f['package']} {f['installed']} ({f['system']}, found by {f['scanner']})")
        if f["cwe"] or f["owasp"]:
            print(f"  {', '.join(f['cwe']) or 'no CWE'} | {f['owasp'] or 'OWASP category not mapped'}")
        for r in f["reasons"]:
            print(f"  - {r}")
        if f in accepted:
            print(f"  = P{f['priority']}, but risk accepted: {f['override']['reason']}")
        else:
            print(f"  = P{f['priority']}, owner {f['owner']}")
            print(f"  Resolved by fix #{f['fix_num']} (P{f['fix_priority']}): {f['fix_action']}")
        print()


def write_csv(fixes, accepted, path):
    fields = ["fix", "fix_priority", "fix_action", "priority", "scanner", "id", "package", "installed",
              "fixed", "severity", "cvss", "epss", "kev", "cwe", "owasp", "system", "owner", "due",
              "status", "override_reason", "title"]
    with open(path, "w", newline="") as out:
        w = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for g in fixes:
            for f in sorted(g["findings"], key=finding_sort_key):
                w.writerow({**f, "fix": g["num"], "fix_priority": f"P{g['priority']}",
                            "priority": f"P{f['priority']}", "cwe": " ".join(f["cwe"]),
                            "due": g["due"], "status": "open",
                            "override_reason": (f["override"] or {}).get("reason", "")})
        for f in accepted:
            w.writerow({**f, "fix": "", "fix_priority": "", "fix_action": "",
                        "priority": f"P{f['priority']}", "cwe": " ".join(f["cwe"]), "due": "",
                        "status": "accepted", "override_reason": f["override"]["reason"]})


# ------------------------------------------------------------------ main

def main(argv=None):
    p = argparse.ArgumentParser(description="Turn Trivy and ZAP findings into a ranked list of fixes.")
    p.add_argument("reports", nargs="+",
                   help="Trivy JSON (trivy image --format json) and ZAP JSON (zap-baseline.py -J) reports")
    p.add_argument("--assets", required=True, help="assets file (YAML or JSON)")
    p.add_argument("--overrides", help="findings marked not reachable or risk-accepted (YAML or JSON)")
    p.add_argument("--owasp-map", help="CWE to OWASP Top 10 map (YAML or JSON)")
    p.add_argument("--top", type=int, default=25, help="rows to print (0 = all, default 25)")
    p.add_argument("--by-finding", action="store_true", help="list individual findings instead of fixes")
    p.add_argument("--csv", help="write every finding with its fix number to this CSV file")
    p.add_argument("--explain", metavar="ID", help="show how a finding got its priority and which fix resolves it")
    p.add_argument("--include-info", action="store_true", help="keep ZAP informational alerts")
    p.add_argument("--offline", action="store_true", help="use cached EPSS/KEV data only")
    p.add_argument("--kev-file", help="use a downloaded KEV JSON file instead of fetching it")
    args = p.parse_args(argv)

    today = date.today()
    assets = load_assets(args.assets)
    overrides = load_overrides(args.overrides, today)
    findings = load_findings(args.reports, args.include_info)
    if not findings:
        print("No vulnerabilities in the given reports.")
        return 0

    kev = load_kev(args.offline, args.kev_file)
    epss = load_epss([f["id"] for f in findings], args.offline)
    active, accepted = score_findings(findings, assets, kev, epss, overrides, load_owasp_map(args.owasp_map))
    fixes = group_fixes(active, today)

    if args.explain:
        explain(active, accepted, args.explain)
    elif args.by_finding:
        print_findings(active, args.top)
    else:
        print_fixes(fixes, active, accepted, args.top)
    if args.csv:
        write_csv(fixes, accepted, args.csv)
        print(f"Full list written to {args.csv}")
    if kev is None or not epss:
        print("note: ran without " + " and ".join(
            x for x, missing in (("KEV data", kev is None), ("EPSS scores", not epss)) if missing),
            file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
