#!/usr/bin/env python3
"""vulntriage: turn Trivy, ZAP and Semgrep findings into a ranked list of fixes.

Reads Trivy, OWASP ZAP and Semgrep JSON reports, adds EPSS exploit-likelihood scores and
the CISA Known Exploited Vulnerabilities (KEV) flag, applies overrides (findings
marked not reachable or risk-accepted), and scores every finding against the
triage policy. Findings that one fix resolves are then grouped and counted once:

  - every OS package in an end-of-life base image -> "upgrade the base image"
  - OS packages from the same source package      -> "upgrade <source package>"
  - one library (npm, PyPI...) in one system      -> "upgrade <library>"
  - one ZAP alert type on one site                -> one config or code change
  - one Semgrep rule in one codebase               -> one code change, in every place it matched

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
import fnmatch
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
        if any(c in str(o["id"]) for c in "*?[") and not o.get("package"):
            print(f"warning: override {o['id']} uses a wildcard id without a package, which would "
                  "match every finding; ignored", file=sys.stderr)
            continue
        review = o.get("review")
        if review and date.fromisoformat(str(review)) < today:
            print(f"warning: override for {o['id']} passed its review date ({review}); ignored",
                  file=sys.stderr)
            continue
        active.append(o)
    return active


def load_same_fix(path):
    """Groups of findings that one change resolves although the scanner cannot
    tell, e.g. a library and the old copy of lodash bundled inside it. Each
    group needs a name (or fix: base-image) and a reason."""
    if not path:
        return []
    groups = []
    for g in read_data_file(path).get("same_fix") or []:
        label = g.get("name") or g.get("fix") or g.get("packages") or g.get("ids")
        if not (g.get("packages") or g.get("ids")):
            print(f"warning: same_fix group {label} lists no packages or ids; ignored", file=sys.stderr)
        elif not g.get("reason"):
            print(f"warning: same_fix group {label} has no reason; ignored", file=sys.stderr)
        elif not g.get("name") and g.get("fix") != "base-image":
            print(f"warning: same_fix group {label} needs a name; ignored", file=sys.stderr)
        else:
            groups.append(g)
    return groups


# --------------------------------------------------------------- reports

def load_findings(report_paths, include_info=False):
    """Read every report, detect Trivy or ZAP, merge without duplicates."""
    findings, seen = [], set()
    for path in report_paths:
        report = json.loads(Path(path).read_text())
        if "site" in report:
            new = parse_zap(report, include_info)
        elif "results" in report and "paths" in report:
            new = parse_semgrep(report, Path(path).stem, include_info)
        elif "Results" in report or "ArtifactName" in report:
            new = parse_trivy(report, Path(path).stem)
        else:
            print(f"warning: {path} is not a Trivy, ZAP or Semgrep JSON report; skipped", file=sys.stderr)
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
        # Trivy records each package's Debian source name in the Packages list,
        # not on the vulnerability, so build a lookup from that list
        src_of = {p["Name"]: p["SrcName"] for p in result.get("Packages") or [] if p.get("SrcName")}
        for v in result.get("Vulnerabilities") or []:
            out.append({
                "scanner": "trivy",
                "artifact": artifact,
                "layer": layer,
                "id": v["VulnerabilityID"],
                "package": v["PkgName"],
                "source": v.get("SrcName") or src_of.get(v["PkgName"]) or v["PkgName"],  # Debian source package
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


# Older Semgrep rules use ERROR/WARNING/INFO, newer ones CRITICAL/HIGH/MEDIUM/LOW.
SEMGREP_SEVERITY = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "INFO",
                    "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def parse_semgrep(report, artifact, include_info):
    """Semgrep findings are spots in source code, with no CVE, so no CVSS, EPSS
    or KEV; priority comes from the rule's severity and the system's importance.
    The report does not name the system scanned, so the report's file name
    (without .json) is used as the system name to look up in the assets file."""
    out = []
    for r in report.get("results", []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        severity = SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "UNKNOWN")
        if severity == "INFO" and not include_info:
            continue
        rule = r["check_id"].rsplit(".", 1)[-1]  # last part of the rule id is its name
        cwe = [c.split(":")[0].strip().upper() for c in meta.get("cwe") or []]
        # Rules list OWASP categories for several years; keep the 2025 one if any.
        owasp = next((o.replace(" - ", " ") for o in meta.get("owasp") or [] if ":2025" in o), "")
        out.append({
            "scanner": "semgrep",
            "artifact": artifact,
            "layer": "code",
            "id": rule,
            "package": r["path"],
            "source": r["check_id"],
            "installed": f"line {r['start']['line']}",
            "fixed": "code",
            "severity": "LOW" if severity == "INFO" else severity,
            "cvss": None,
            "cwe": cwe,
            "owasp": owasp,
            "os": "",
            "os_eol": False,
            "title": (extra.get("message") or rule).strip().split("\n")[0],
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
        if not fnmatch.fnmatchcase(f["id"], str(o["id"])):
            continue
        if o.get("system") and o["system"] != f["artifact"]:
            continue
        # package may be a wildcard pattern, e.g. ".github/*" for every Semgrep match in that folder
        if o.get("package") and not any(fnmatch.fnmatchcase(x, o["package"])
                                         for x in (f["package"], f["source"])):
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


def same_fix_group(f, same_fix):
    for g in same_fix:
        if g.get("system") and g["system"] != f["artifact"]:
            continue
        if f["package"] in (g.get("packages") or []) or f["id"] in (g.get("ids") or []):
            return g
    return None


def fix_key_and_action(f, same_fix=()):
    """Which single fix resolves this finding, and how to describe it."""
    g = same_fix_group(f, same_fix)
    f["same_fix"] = g
    if g and g.get("fix") == "base-image":
        return (f["artifact"], "base-image"), f"Upgrade base image ({f['os']})"
    if g:
        return (f["artifact"], "same", g["name"]), g["name"]
    has_fix = f["fixed"] != NO_FIX
    if f["scanner"] == "zap":
        return (f["artifact"], "zap", f["id"]), f"Fix: {f['package']}"
    if f["scanner"] == "semgrep":
        return (f["artifact"], "semgrep", f["id"]), f"Fix code: {f['id']}"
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


def load_status(path):
    """Optional remediation ledger: when a finding was opened, its state
    (open|resolved|accepted) and, if resolved, when. Lets deadlines run from the
    open date (so overdue is real) and lets mean-time-to-remediate be computed.
    Each entry needs id and opened; system/package narrow the match."""
    if not path:
        return []
    out = []
    for s in read_data_file(path).get("status") or []:
        if not s.get("id") or not s.get("opened"):
            print(f"warning: status entry needs id and opened; ignored: {s}", file=sys.stderr)
            continue
        out.append(s)
    return out


def status_for(f, status):
    """The ledger entry for a finding, matched by id then optional system/package."""
    for s in status:
        if not fnmatch.fnmatchcase(f["id"], str(s["id"])):
            continue
        if s.get("system") and s["system"] != f["artifact"]:
            continue
        if s.get("package") and s["package"] not in (f["package"], f["source"]):
            continue
        return s
    return None


def mean_time_to_remediate(status):
    """Mean days between opened and resolved over every resolved ledger entry.
    Returns (mean_days, count) or (None, 0)."""
    spans = []
    for s in status:
        if str(s.get("state")) == "resolved" and s.get("opened") and s.get("resolved"):
            try:
                spans.append((date.fromisoformat(str(s["resolved"]))
                              - date.fromisoformat(str(s["opened"]))).days)
            except ValueError:
                continue
    if not spans:
        return None, 0
    return sum(spans) / len(spans), len(spans)


def group_fixes(findings, today, same_fix=(), status=()):
    groups = {}
    for f in findings:
        key, action = fix_key_and_action(f, same_fix)
        g = groups.setdefault(key, {"action": action, "findings": [], "system": f["system"],
                                    "owner": f["owner"], "artifact": f["artifact"], "kind": key[1]})
        if f["os_eol"]:  # the most informative wording for a base-image fix
            g["action"] = action
        g["findings"].append(f)

    fixes = []
    for g in groups.values():
        fs = g["findings"]
        upgradable = [x for x in fs if x["fixed"] not in (NO_FIX, "config/code", "code")]
        if g["kind"] == "same":
            # one target per package, e.g. "Flask 3.1.3, Werkzeug 3.1.9"
            targets = []
            for pkg in dict.fromkeys(x["package"] for x in upgradable):
                v = highest_fixed_version(x["fixed"] for x in upgradable if x["package"] == pkg)
                if v:
                    targets.append(f"{pkg} {v}")
            if targets:
                g["action"] += f" ({', '.join(targets)})"
        else:
            target = highest_fixed_version(x["fixed"] for x in upgradable)
            if target and not g["action"].startswith(("Upgrade base image", "Fix")):
                g["action"] += f" to {target} or later"
        if g["action"].startswith("Fix code:"):
            g["action"] += f" ({len(fs)} place{'s' if len(fs) > 1 else ''})"
        for x in fs:
            x["fix_action"] = g["action"]
        g["priority"] = min(x["priority"] for x in fs)
        g["kev"] = any(x["kev"] for x in fs)
        g["epss"] = max((x["epss"] or 0 for x in fs), default=0)
        g["cvss"] = max((x["cvss"] or 0 for x in fs), default=0)
        g["cves"] = sorted({x["id"] for x in fs})
        g["packages"] = sorted({x["package"] for x in fs})
        # Deadline runs from when the work was opened (status ledger) if known,
        # otherwise from today. Overdue = still open and past the deadline.
        entries = [status_for(x, status) for x in fs]
        entries = [e for e in entries if e]
        opened_dates = []
        for e in entries:
            try:
                opened_dates.append(date.fromisoformat(str(e["opened"])))
            except ValueError:
                pass
        start = min(opened_dates) if opened_dates else today
        due_date = start + timedelta(days=DEADLINE_DAYS[g["priority"]])
        g["opened"] = start.isoformat() if opened_dates else ""
        g["due"] = due_date.isoformat()
        g["state"] = ("resolved" if entries and all(str(e.get("state")) == "resolved" for e in entries)
                      else "open")
        g["overdue"] = g["state"] == "open" and due_date < today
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

def print_fixes(fixes, findings, accepted, top, status=()):
    rows = fixes[:top] if top else fixes
    header = (f"{'#':>3}  {'Pri':3}  {'Fix':58} {'CVEs':>4} {'Worst':16} {'EPSS':>5} {'KEV':3}  "
              f"{'System':12} {'Owner':12} {'Due':10} Flag")
    print(header)
    print("-" * len(header))
    for g in rows:
        epss = f"{g['epss']:.2f}" if g["epss"] else "-"
        flag = "OVERDUE" if g.get("overdue") else ("done" if g.get("state") == "resolved" else "")
        print(f"{g['num']:>3}  P{g['priority']}   {g['action'][:58]:58} {len(g['cves']):>4} "
              f"{g['worst']['id'][:16]:16} {epss:>5} {'yes' if g['kev'] else 'no':3}  "
              f"{g['system'][:12]:12} {g['owner'][:12]:12} {g['due']:10} {flag}")
    counts = {p: sum(1 for g in fixes if g["priority"] == p) for p in (1, 2, 3, 4)}
    unique = len({(f["artifact"], f["id"]) for f in findings})
    print(f"\n{len(findings)} findings ({unique} unique per system) resolved by {len(fixes)} fixes: "
          + ", ".join(f"P{p} {n}" for p, n in counts.items()))

    # Open findings by severity (a finding is open unless its fix is resolved).
    open_by_pri = {p: 0 for p in (1, 2, 3, 4)}
    for g in fixes:
        if g.get("state") != "resolved":
            for f in g["findings"]:
                open_by_pri[f["priority"]] += 1
    print("Open findings by severity: "
          + ", ".join(f"P{p} {open_by_pri[p]}" for p in (1, 2, 3, 4))
          + f" (total {sum(open_by_pri.values())})")

    overdue = [g for g in fixes if g.get("overdue")]
    if status:
        print(f"Overdue fixes (past deadline, still open): {len(overdue)}"
              + ("" if not overdue else " -> " + ", ".join(f"#{g['num']} {g['action'][:28]} (due {g['due']})"
                                                            for g in overdue)))
        mean_days, n = mean_time_to_remediate(status)
        if n:
            print(f"Mean time to remediate: {mean_days:.1f} days over {n} resolved finding(s)")
        else:
            print("Mean time to remediate: no resolved findings with open+resolved dates in the ledger")
    else:
        print("(no --status ledger given; deadlines run from today, and overdue / MTTR are unavailable)")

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
            if f.get("same_fix"):
                print(f"  Grouped by same_fix: {f['same_fix']['reason']}")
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
    p = argparse.ArgumentParser(description="Turn Trivy, ZAP and Semgrep findings into a ranked list of fixes.")
    p.add_argument("reports", nargs="+",
                   help="Trivy JSON (trivy image --format json), ZAP JSON (zap-baseline.py -J) "
                        "and Semgrep JSON (semgrep scan --json) reports")
    p.add_argument("--assets", required=True, help="assets file (YAML or JSON)")
    p.add_argument("--overrides", help="findings marked not reachable or risk-accepted (YAML or JSON)")
    p.add_argument("--owasp-map", help="CWE to OWASP Top 10 map (YAML or JSON)")
    p.add_argument("--top", type=int, default=25, help="rows to print (0 = all, default 25)")
    p.add_argument("--by-finding", action="store_true", help="list individual findings instead of fixes")
    p.add_argument("--csv", help="write every finding with its fix number to this CSV file")
    p.add_argument("--explain", metavar="ID", help="show how a finding got its priority and which fix resolves it")
    p.add_argument("--include-info", action="store_true", help="keep ZAP informational alerts and Semgrep INFO findings")
    p.add_argument("--offline", action="store_true", help="use cached EPSS/KEV data only")
    p.add_argument("--kev-file", help="use a downloaded KEV JSON file instead of fetching it")
    p.add_argument("--status", help="remediation ledger (YAML/JSON): opened date, state and "
                                     "resolved date per finding, for deadlines, overdue flags and MTTR")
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
    status = load_status(args.status)
    fixes = group_fixes(active, today, load_same_fix(args.overrides), status)

    if args.explain:
        explain(active, accepted, args.explain)
    elif args.by_finding:
        print_findings(active, args.top)
    else:
        print_fixes(fixes, active, accepted, args.top, status)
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
