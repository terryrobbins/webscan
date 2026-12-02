"""Assessment reports from a saved scan, for two audiences:

  executive  plain-English summary for leadership: level of concern, top issues, next steps
  technical  the same issues with addresses, software, CVEs, ATT&CK codes, an inventory and an appendix

Built only from the saved results and the local database. Nothing is sent anywhere. Every
finding is unverified: the wording says so, and says what the scan could not see.
"""
import html
import re
import time
from pathlib import Path

from webscan_config import CHECK_GROUPS
from webscan_results import checked_groups, ip_key
import webscan_vulns

AUDIENCES = {"executive": "Executive summary", "technical": "Technical report"}
LEVELS = ["High", "Elevated", "Moderate", "Low"]
LEVEL_TEXT = {
    "High": "Problems were found that attackers are known to take advantage of. Act on them first.",
    "Elevated": "Serious weaknesses were found. Plan fixes soon.",
    "Moderate": "Some weaknesses were found. Review them in normal maintenance.",
    "Low": "No significant problems were seen. This covers only what the scan could see.",
}
REMOTE_RULES = ("rdp", "smb", "vnc", "winrm")
TOP_CVES = 10           # CVEs listed under each software in the technical findings
GROUP_LABEL = {g["id"]: g["label"] for g in CHECK_GROUPS}

esc = lambda v: html.escape(str(v), quote=True)


def _ips(places):
    """Addresses from place strings such as "192.0.2.1:80 (www.example.com)"."""
    return sorted({p.split(":", 1)[0].split(" ", 1)[0] for p in places}, key=ip_key)


def _scan_time(name):
    """The date and time from a scan's file name, or 'unknown'."""
    m = re.search(r"scan_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})", name)
    return f"{m[1]}-{m[2]}-{m[3]} {m[4]}:{m[5]}" if m else "unknown"


def _systems(n):
    """'1 system' or 'n systems'."""
    return f"{n} system" + ("" if n == 1 else "s")


def _issues(rows, result):
    """The problems worth reporting, most urgent first. Each has plain words for leadership and
    the details an analyst needs."""
    issues = []
    cves_of = {}
    for item in result["items"]:
        if item["type"] == "cve":
            cves_of.setdefault(item["id"].split("|", 1)[1].rsplit("|", 1)[0], []).append(item)
    for list_ in cves_of.values():
        list_.sort(key=lambda c: (not c["kev"], -(c["cvss"] or 0), -(c["epss"] or 0), c["name"]))
    versions = [dict(v, cves=cves_of.get(v["key"], [])) for v in result["versions"]]
    exploited = [v for v in versions if any(c["kev"] for c in v["cves"])]
    serious = [v for v in versions if v not in exploited and any((c["cvss"] or 0) >= 7 for c in v["cves"])]
    other = [v for v in versions if v not in exploited and v not in serious and v["cves"]]

    def software_issue(level, vers, headline, why, action):
        """Add an issue for vulnerable software, if any versions qualify."""
        if vers:
            issues.append({"level": level, "headline": headline, "why": why, "action": action, "kind": "software",
                           "systems": _ips([p for v in vers for p in v["places"]]), "software": vers})

    software_issue("High", exploited, "Outdated software with weaknesses attackers are actively using",
                   "These software versions have flaws on the U.S. government's list of weaknesses used in real "
                   "attacks. That does not mean these systems were attacked.",
                   "Have the system owners confirm the versions and install the vendor's updates on these systems "
                   "first.")
    software_issue("Elevated", serious, "Outdated software with serious known weaknesses",
                   "These versions have flaws rated high or critical. None is on the list of flaws used in attacks "
                   "yet, but that can change.",
                   "Confirm the versions and schedule vendor updates.")
    software_issue("Moderate", other, "Software with lower-rated known weaknesses",
                   "These versions have flaws rated medium or low.", "Update in normal maintenance.")

    exposures = {i["id"].split("|", 1)[1]: i for i in result["items"] if i["type"] == "exposure"}

    def exposure_issue(level, ids, headline, why, action):
        """Add an issue for risky open services, if any were found."""
        found = [exposures[i] for i in ids if i in exposures]
        if found:
            places = [p for i in found for p in result["locations"][i["group"]]]
            issues.append({"level": level, "headline": headline, "why": why, "action": action, "kind": "exposure",
                           "systems": _ips(places), "exposures": found})

    exposure_issue("High", ["ot"], "Industrial control system connections are reachable",
                   "Ports used to monitor and control industrial equipment answered. Misuse could affect physical "
                   "processes.",
                   "Confirm these should be reachable from where the scan ran. Restrict them to the control "
                   "network and approved stations.")
    exposure_issue("High", ["telnet", "cleartext"], "Login services that send passwords without encryption",
                   "Telnet and FTP send passwords in readable form, so anyone watching the network can collect them.",
                   "Turn these services off, or replace them with encrypted versions such as SSH or SFTP.")
    exposure_issue("Elevated", list(REMOTE_RULES), "Remote access and file sharing services are open",
                   "Remote Desktop, file sharing, VNC and remote management are common ways in when exposed or "
                   "protected by weak passwords.",
                   "Confirm each one is needed. Limit it to approved networks and users, and require multi-factor "
                   "sign-in where possible.")
    exposure_issue("Moderate", ["ssh", "remote-external"], "Other remote login services are open",
                   "Remote logins are normal for administration, but each one is a place to try passwords.",
                   "Confirm each one is needed and limited to administrators.")
    logins = [r for r in rows if webscan_vulns_login(r)]
    if logins:
        issues.append({"level": "Moderate", "headline": "Login pages are reachable", "kind": "logins",
                       "why": "Sign-in pages for devices and applications are targets for password guessing and "
                              "default passwords.",
                       "action": "Make sure each page is meant to be reachable, default passwords are changed, and "
                                 "multi-factor sign-in is used where possible.",
                       "systems": sorted({r["ip"] for r in logins}, key=ip_key), "rows": logins})
    issues.sort(key=lambda i: LEVELS.index(i["level"]))
    return issues, versions


def webscan_vulns_login(row):
    """True if the result was recognised as a login page."""
    return "Login page" in str(row.get("category", ""))


def _overall(issues):
    """The report's overall level: that of the worst issue, or Low if there are none."""
    return issues[0]["level"] if issues else "Low"


CSS = """body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#1b1f29;max-width:1000px;margin:24px auto;padding:0 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;border-bottom:2px solid #1b1f29;padding-bottom:4px;margin:28px 0 10px}
h3{font-size:16px;margin:18px 0 6px}.meta{color:#555}.meta td{padding:2px 14px 2px 0;border:0}
table{border-collapse:collapse;width:100%;margin:6px 0 12px}th,td{border:1px solid #cfd3dc;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#eef0f5}.lvl{display:inline-block;padding:2px 10px;border-radius:4px;font-weight:700;color:#fff}
.High{background:#c0392b}.Elevated{background:#d35400}.Moderate{background:#b7950b}.Low{background:#2e7d32}
.box{border:1px solid #cfd3dc;border-left:6px solid #888;border-radius:4px;padding:10px 14px;margin:10px 0;page-break-inside:avoid}
.box.High{border-left-color:#c0392b;background:#fff}.box.Elevated{border-left-color:#d35400;background:#fff}
.box.Moderate{border-left-color:#b7950b;background:#fff}.box.Low{border-left-color:#2e7d32;background:#fff}
.note{color:#555;font-size:13px}.kev{color:#c0392b;font-weight:700}.mono{font-family:Consolas,monospace;font-size:12.5px}
.num{font-size:28px;font-weight:700}.stats{display:flex;gap:12px;flex-wrap:wrap}.stats>div{border:1px solid #cfd3dc;border-radius:6px;padding:8px 14px;min-width:150px}
[contenteditable]{border-bottom:1px dashed #999;min-width:200px;display:inline-block}[contenteditable]:empty:before{content:attr(data-ph);color:#999}
.desc{color:#444;font-size:12.5px}button.print{float:right;padding:6px 14px}
@media screen{html.dark body{background:#0d1117;color:#e6edf3}html.dark .meta,html.dark .note{color:#9aa4b2}
html.dark .desc{color:#b8c0cc}html.dark h2{border-bottom-color:#e6edf3}html.dark a{color:#6cb6ff}
html.dark th{background:#1c2330}html.dark th,html.dark td,html.dark .box,html.dark .stats>div{border-color:#30363d}
html.dark .box.High,html.dark .box.Elevated,html.dark .box.Moderate,html.dark .box.Low{background:#161b22}
html.dark .kev{color:#ff7b72}html.dark [contenteditable]{border-bottom-color:#6e7681}
html.dark button.print{background:#21262d;color:#e6edf3;border:1px solid #30363d}}
@media print{button.print{display:none}[contenteditable]{border:0}[contenteditable]:empty:before{content:""}body{margin:0;max-width:none}h2{page-break-after:avoid}}"""


def _head(title, name, result, audience, rows):
    """The top of a report: title, print button, and the scan and preparer details."""
    db = result.get("db") or {}
    built = db.get("built", "not available")
    return (f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{esc(title)} - {esc(name)}</title>'
            f'<style>{CSS}</style><button class="print" onclick="print()">Print or save as PDF</button>'
            f'<h1>{esc(title)}</h1><div class="meta"><table>'
            f'<tr><td>Prepared for</td><td><span contenteditable data-ph="Click to type the organisation"></span></td></tr>'
            f'<tr><td>Prepared by</td><td><span contenteditable data-ph="Click to type your name and unit"></span></td></tr>'
            f'<tr><td>Scan</td><td>{esc(name)} (run {esc(_scan_time(name))})</td></tr>'
            f'<tr><td>Report made</td><td>{esc(time.strftime("%Y-%m-%d %H:%M"))} by WebScan; '
            f'vulnerability data built {esc(built)}</td></tr></table></div>')


def _limits(result):
    """The section on what the assessment did not cover."""
    db = (result.get("db") or {}).get("built", "unknown")
    return ("<h2>What this assessment did not cover</h2><ul>"
            "<li>It saw only what answered from the place the scan ran, at the time it ran. Systems behind a firewall, "
            "switched off or on other ports may have been missed.</li>"
            "<li>Software weaknesses were matched from the version a service reports about itself. The version can be "
            "wrong or hidden, and vendors often fix flaws without changing it. <b>Each finding needs confirming.</b> "
            "Finding nothing does not mean a system is safe.</li>"
            "<li>No passwords were tried and nothing was exploited. Settings, user accounts and internal systems were "
            "not reviewed.</li>"
            f"<li>The vulnerability data is a snapshot built {esc(db)}. Newer flaws are not included.</li></ul>")


def _stats(rows, issues):
    """The row of headline numbers."""
    exploited = next((i for i in issues if i["kind"] == "software" and i["level"] == "High"), None)
    remote = {ip for i in issues if i["kind"] == "exposure" for ip in i["systems"]}
    cells = [(len({r["ip"] for r in rows}), "systems with web services"), (len(rows), "web services found"),
             (len(exploited["systems"]) if exploited else 0, "systems with software attackers are using"),
             (len(remote), "systems with risky services open")]
    return '<div class="stats">' + "".join(f'<div><div class="num">{n}</div>{esc(t)}</div>' for n, t in cells) + "</div>"


def executive(name, rows, result):
    """The executive summary report as HTML: overall level, top issues and next steps."""
    issues, _ = _issues(rows, result)
    level = _overall(issues)
    out = [_head("Network exposure assessment: executive summary", name, result, "executive", rows)]
    out.append(f'<h2>Overall level of concern</h2><p><span class="lvl {level}">{level}</span> {esc(LEVEL_TEXT[level])}</p>')
    out.append(_stats(rows, issues))
    out.append("<h2>Top issues</h2>")
    if not issues:
        out.append("<p>No issues met the bar for this report. See what the assessment did not cover below.</p>")
    for n, i in enumerate(issues[:6], 1):
        out.append(f'<div class="box {i["level"]}"><b>{n}. {esc(i["headline"])}</b> '
                   f'<span class="lvl {i["level"]}" style="font-size:11px">{i["level"]}</span>'
                   f'<p>{esc(i["why"])}</p><p><b>Affects:</b> {_systems(len(i["systems"]))}. '
                   f'<b>Recommended:</b> {esc(i["action"])}</p></div>')
    if len(issues) > 6:
        out.append(f'<p class="note">{len(issues) - 6} more issue(s) are in the technical report.</p>')
    out.append("<h2>Recommended next steps</h2><ol>")
    for i in issues[:6]:
        out.append(f"<li>{esc(i['action'])} ({esc(i['headline'].lower())})</li>")
    out.append("<li>Ask the technical team to confirm each finding before acting on it, using the technical "
               "report.</li><li>Scan again after fixes to check they worked.</li></ol>")
    out.append(_limits(result))
    out.append('<p class="note">Possible findings from an automated scan, not verified.</p>')
    return "".join(out)


def _cve_row(c, desc=False):
    """One CVE as a table row, linked to NVD."""
    cid = esc(c["name"])
    link = f'<a href="https://nvd.nist.gov/vuln/detail/{cid}">{cid}</a>' if re.fullmatch(r"CVE-\d{4}-\d+", c["name"]) else cid
    epss = "" if c["epss"] is None else f"{c['epss'] * 100:.1f}%"
    flags = [t for t, on in (("needs conditions", c["conditional"]), ("borderline version", c["borderline"])) if on]
    about = f'<div class="desc">{esc(c["about"])}</div>' if desc else ""
    return (f'<tr><td class="mono">{link}</td><td>{esc(c.get("title", ""))}{about}</td>'
            f'<td>{"" if c["cvss"] is None else esc(c["cvss"])}</td><td>{epss}</td>'
            f'<td>{"<span class=kev>Yes</span>" if c["kev"] else "No"}</td><td>{esc(", ".join(flags))}</td></tr>')


CVE_HEAD = ("<tr><th>CVE</th><th>Type of flaw</th><th>CVSS</th><th>EPSS</th><th>Used in attacks</th>"
            "<th>Notes</th></tr>")


def technical(name, rows, result):
    """The technical report as HTML: summary, scope and method, each finding and the evidence."""
    issues, versions = _issues(rows, result)
    level = _overall(issues)
    out = [_head("Network exposure assessment: technical report", name, result, "technical", rows)]
    out.append(f'<h2>1. Summary</h2><p><span class="lvl {level}">{level}</span> {esc(LEVEL_TEXT[level])}</p>')
    out.append(_stats(rows, issues))
    if issues:
        out.append("<table><tr><th>#</th><th>Level</th><th>Issue</th><th>Systems</th></tr>" + "".join(
            f'<tr><td>{n}</td><td><span class="lvl {i["level"]}">{i["level"]}</span></td><td>{esc(i["headline"])}</td>'
            f'<td>{len(i["systems"])}</td></tr>' for n, i in enumerate(issues, 1)) + "</table>")

    groups = sorted({g for r in rows for g in checked_groups(r)})
    codes = sorted({str(r.get("status", "")) for r in rows if r.get("status")})
    out.append("<h2>2. Scope and method</h2><ul>"
               f"<li>{len({r['ip'] for r in rows})} address(es) answered with {len(rows)} web result(s). Addresses "
               "that did not answer are not listed: see the scan's settings for the full scope.</li>"
               f"<li>Status codes in the results: {esc(', '.join(codes) or 'none')}.</li>"
               f"<li>Extra port groups checked: {esc(', '.join(GROUP_LABEL.get(g, g) for g in groups) or 'none')}.</li>"
               f"<li>Service greetings recorded: {'yes' if any(r.get('greetings') for r in rows) else 'no'}.</li>"
               "<li>Method: one web request per web port, TCP connections for the port groups, and matching of "
               "reported software versions against the local vulnerability database.</li></ul>")

    out.append("<h2>3. Findings</h2><p class='note'>All findings are <b>unverified</b>. Confirm each one on the "
               "system before reporting it as fact. \"Used in attacks\" means the flaw is on CISA's Known Exploited "
               "Vulnerabilities list.</p>")
    for n, i in enumerate(issues, 1):
        out.append(f'<div class="box {i["level"]}"><h3>3.{n} {esc(i["headline"])} '
                   f'<span class="lvl {i["level"]}" style="font-size:11px">{i["level"]}</span></h3>'
                   f'<p>{esc(i["why"])}</p><p><b>Recommended:</b> {esc(i["action"])}</p>'
                   f'<p><b>Status:</b> not verified.</p>')
        if i["kind"] == "software":
            for v in i["software"]:
                kev = sum(c["kev"] for c in v["cves"])
                out.append(f'<p><b>{esc(v["product"])} {esc(v["version"])}</b>: {len(v["cves"])} possible CVE(s)'
                           f'{f", <span class=kev>{kev} used in attacks</span>" if kev else ""}; '
                           f'{esc(v["confidence"])} confidence.<br><b>Where:</b> '
                           f'<span class="mono">{esc(", ".join(v["places"]))}</span></p>')
                for caveat in v["caveats"]:
                    out.append(f'<p class="note">{esc(caveat)}</p>')
                shown = v["cves"][:TOP_CVES]
                out.append("<table>" + CVE_HEAD + "".join(_cve_row(c) for c in shown) + "</table>")
                if len(v["cves"]) > TOP_CVES:
                    out.append(f'<p class="note">{len(v["cves"]) - TOP_CVES} more in the appendix.</p>')
        elif i["kind"] == "exposure":
            for e in i["exposures"]:
                tech = "; ".join(f"{t} {result['techniques'][t]['name']}" for t in e["techniques"])
                mit = "; ".join(f"{m} {result['mitigations'][m]['name']}" for m in e["mitigations"])
                out.append(f'<p><b>{esc(e["name"])}</b><br><b>Where:</b> <span class="mono">'
                           f'{esc(", ".join(result["locations"][e["group"]]))}</span><br><b>ATT&amp;CK:</b> {esc(tech)}'
                           f'<br><b>Mitigations:</b> {esc(mit)}<br><span class="note">{esc(e["why"])}</span></p>')
        else:
            out.append("<table><tr><th>Address</th><th>URL</th><th>Title</th><th>Category</th></tr>" + "".join(
                f'<tr><td class="mono">{esc(r["ip"])}</td><td class="mono">{esc(r.get("url", ""))}</td>'
                f'<td>{esc(r.get("title", ""))}</td><td>{esc(r.get("category", ""))}</td></tr>' for r in i["rows"])
                + "</table>")
        out.append("</div>")
    if not issues:
        out.append("<p>No issues met the bar for this report.</p>")

    out.append("<h2>4. Web services found</h2><table><tr><th>Address</th><th>Name</th><th>URL</th><th>Status</th>"
               "<th>Title</th><th>Server</th><th>Category</th><th>Open ports</th></tr>")
    for r in sorted(rows, key=lambda r: (ip_key(r["ip"]), str(r.get("port", "")))):
        ports = " ".join(sorted({p for g in checked_groups(r) for p in str(r.get(f"{g}_ports", "")).split()},
                                key=lambda p: int(p) if p.isdigit() else 0))
        moved = f'<br><span class="note">redirects to {esc(r["redirect"])}</span>' if r.get("redirect") else ""
        out.append(f'<tr><td class="mono">{esc(r["ip"])}</td><td>{esc(r.get("name", ""))}</td>'
                   f'<td class="mono">{esc(r.get("url", ""))}{moved}</td><td>{esc(r.get("status", ""))}</td>'
                   f'<td>{esc(r.get("title", ""))}</td><td>{esc(r.get("server", ""))}</td>'
                   f'<td>{esc(r.get("category", ""))}</td><td class="mono">{esc(ports)}</td></tr>')
    out.append("</table>")
    if result.get("unrecognised"):
        out.append("<h3>Software not checked for CVEs</h3><p class='note'>WebScan does not recognise these banners, so "
                   "they were not compared. Check them by hand.</p><table><tr><th>Banner</th><th>Where</th></tr>"
                   + "".join(f'<tr><td class="mono">{esc(u["text"])}</td><td class="mono">{esc(", ".join(u["places"]))}'
                             "</td></tr>" for u in result["unrecognised"]) + "</table>")
    out.append(_limits(result).replace("<h2>", "<h2>5. ", 1))
    with_cves = [v for v in versions if v["cves"]]
    if with_cves:
        out.append("<h2>Appendix: every possible CVE</h2>")
        for v in with_cves:
            out.append(f'<h3>{esc(v["product"])} {esc(v["version"])}</h3><table>{CVE_HEAD}'
                       + "".join(_cve_row(c, desc=True) for c in v["cves"]) + "</table>")
    out.append(f'<p class="note">{esc(_notices())}</p>')
    return "".join(out)


def _notices():
    """The data source notices, shared with the exports."""
    from webscan_export import NOTICES
    return NOTICES


def build(name, rows, audience, paths=None, dark=True):
    """The report as an HTML page: dark on screen if dark, always light when printed.
    Raises ValueError for an unknown audience."""
    if audience not in AUDIENCES:
        raise ValueError("unknown audience")
    result = webscan_vulns.analyze(rows, paths)
    if not result["available"]:
        result = dict(result, access={}, unrecognised=[])
    page = executive if audience == "executive" else technical
    out = page(Path(name).name, rows, result)
    return out.replace('<html lang="en">', '<html lang="en" class="dark">', 1) if dark else out


# PlexTrac: its "Report Findings CSV" template. Headers from PlexTrac's documentation; its
# downloadable template is the authority on column order, so check against it.
PLEXTRAC_COLUMNS = ["title", "severity", "status", "description", "recommendations", "references",
                    "affected_assets", "tags", "cvss_temporal", "cwe", "cve", "category"]


def _severity(score):
    """The CVSS severity name for a score."""
    if score is None:
        return "Informational"
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"


def _assets(places):
    """Addresses and names, the way PlexTrac lists assets."""
    out = []
    for p in places:
        ip = p.split(":", 1)[0].split(" ", 1)[0]
        name = p.partition("(")[2].rstrip(")").strip()
        out += [ip] + ([name] if name else [])
    return ", ".join(dict.fromkeys(out))


def plextrac_rows(rows, result):
    """The issues as PlexTrac findings, one per software version or exposure."""
    issues, _ = _issues(rows, result)
    out = []
    unverified = ("Found by an automated WebScan scan and not verified. Confirm on the system before reporting "
                  "it as fact.")
    for i in issues:
        if i["kind"] == "software":
            for v in i["software"]:
                top = max((c["cvss"] for c in v["cves"] if c["cvss"] is not None), default=None)
                kev = [c for c in v["cves"] if c["kev"]]
                listed = "; ".join(f"{c['name']} ({c.get('title', '')}, CVSS {c['cvss']})" for c in v["cves"][:15])
                desc = (f"{v['product']} {v['version']} was reported by the service (banner) on the affected assets. "
                        f"This version matches {len(v['cves'])} CVE(s) in the National Vulnerability Database"
                        + (f", {len(kev)} of them on CISA's Known Exploited Vulnerabilities list" if kev else "")
                        + f". Highest: {listed}. " + " ".join(v["caveats"]) + " " + unverified)
                out.append({"title": f"Outdated {v['product']} {v['version']} with known vulnerabilities",
                            "severity": "Critical" if kev else _severity(top), "status": "Open",
                            "description": desc, "recommendations": i["action"],
                            "references": ", ".join(f"https://nvd.nist.gov/vuln/detail/{c['name']}"
                                                    for c in v["cves"][:15]),
                            "affected_assets": _assets(v["places"]),
                            "tags": ", ".join(["webscan", "unverified"] + (["known-exploited"] if kev else [])),
                            "cvss_temporal": "" if top is None else top, "cwe": "",
                            "cve": ", ".join(c["name"] for c in v["cves"]), "category": "Vulnerable software"})
        elif i["kind"] == "exposure":
            for e in i["exposures"]:
                tech = "; ".join(f"{t} {result['techniques'][t]['name']}" for t in e["techniques"])
                out.append({"title": e["name"],
                            "severity": {"High": "High", "Elevated": "Medium"}.get(i["level"], "Low"),
                            "status": "Open", "description": f"{i['why']} {e['why']} ATT&CK: {tech}. {unverified}",
                            "recommendations": i["action"], "references": "", "category": "Exposed service",
                            "affected_assets": _assets(result["locations"][e["group"]]),
                            "tags": "webscan, unverified", "cvss_temporal": "", "cwe": "", "cve": ""})
        else:
            out.append({"title": "Login pages reachable", "severity": "Low", "status": "Open",
                        "description": f"{i['why']} {unverified}", "recommendations": i["action"], "references": "",
                        "affected_assets": ", ".join(dict.fromkeys(r.get("name") or r["ip"] for r in i["rows"])),
                        "tags": "webscan, unverified", "cvss_temporal": "", "cwe": "", "cve": "",
                        "category": "Exposed service"})
    return out


def plextrac_csv(name, rows, paths=None):
    """The findings as a CSV that PlexTrac can import."""
    import csv
    import io
    from webscan_export import _safe_cell
    result = webscan_vulns.analyze(rows, paths)
    if not result["available"]:
        result = dict(result, access={}, unrecognised=[])
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(PLEXTRAC_COLUMNS)
    for f in plextrac_rows(rows, result):
        w.writerow([_safe_cell(f[c]) for c in PLEXTRAC_COLUMNS])
    return buf.getvalue()
