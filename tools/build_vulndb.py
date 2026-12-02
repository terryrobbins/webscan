#!/usr/bin/env python3
"""Build vulndb.sqlite from official sources. Standard library only.

    python tools/build_vulndb.py                      # writes vulndb.sqlite next to the app
    python tools/build_vulndb.py -o ~/WebScan/vulndb.sqlite   # update an installed app

Sends only public product names and CVE IDs. Nothing about your scans is read or sent.
Takes several minutes, mostly because the NVD limits how fast it can be asked.
Set NVD_API_KEY to use your own NVD key (faster).
"""
import argparse
import datetime
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from webscan_products import ACCESS, OT_RULE, PRODUCTS, RULES, WEB_RULE   # noqa: E402

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
ATTACK = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{0}-attack/{0}-attack.json"
SCHEMA_VERSION = "2"

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE cves(id TEXT PRIMARY KEY, summary TEXT, cvss REAL, severity TEXT, vector TEXT, cwe TEXT,
                  published TEXT, status TEXT, kev INTEGER, kev_added TEXT, epss REAL, epss_percentile REAL);
CREATE TABLE ranges(cve TEXT, product TEXT, exact TEXT, start_inc TEXT, start_exc TEXT,
                    end_inc TEXT, end_exc TEXT, conditional INTEGER);
CREATE INDEX ranges_product ON ranges(product);
CREATE TABLE techniques(id TEXT PRIMARY KEY, name TEXT, domain TEXT, tactics TEXT, url TEXT);
CREATE TABLE tactics(domain TEXT, shortname TEXT, id TEXT, name TEXT, position INTEGER);
CREATE TABLE mitigations(id TEXT PRIMARY KEY, name TEXT, domain TEXT, url TEXT);
CREATE TABLE mitigates(mitigation TEXT, technique TEXT, PRIMARY KEY(mitigation, technique));
"""


def fetch(url, tries=5):
    """Download a URL as JSON, retrying with longer waits. Stops the build if every try fails."""
    headers = {"User-Agent": "WebScan-vulndb-builder"}
    if url.startswith(NVD) and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=180) as r:
                return json.load(r)
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as e:
            if attempt == tries:
                raise SystemExit(f"download failed: {url}\n{e}")
            print(f"  retry {attempt} after: {e}", flush=True)
            time.sleep(15 * attempt)


# ATT&CK
def load_attack(db):
    """Load MITRE ATT&CK tactics, techniques and mitigations (enterprise and ICS). Returns their versions."""
    versions = []
    for domain in ("enterprise", "ics"):
        print(f"MITRE ATT&CK ({domain})...", flush=True)
        objects = fetch(ATTACK.format(domain))["objects"]
        ids = {}
        # tactic order comes from the ATT&CK matrix itself
        by_ref = {o["id"]: o for o in objects if o.get("type") == "x-mitre-tactic"}
        order = [ref for o in objects if o.get("type") == "x-mitre-matrix" for ref in o.get("tactic_refs", [])]
        for position, ref in enumerate(dict.fromkeys(order)):
            t = by_ref[ref]
            code = next(r["external_id"] for r in t["external_references"] if r.get("source_name") == "mitre-attack")
            db.execute("INSERT INTO tactics VALUES(?,?,?,?,?)",
                       (domain, t["x_mitre_shortname"], code, t["name"], position + (100 if domain == "ics" else 0)))
        for o in objects:
            if o.get("type") == "x-mitre-collection":
                versions.append(f"{domain} {o.get('x_mitre_version', '?')}")
            if o.get("type") not in ("attack-pattern", "course-of-action") or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if not ref:
                continue
            code, url = ref["external_id"], ref.get("url", "")
            if o["type"] == "attack-pattern" and code.startswith("T"):
                tactics = ", ".join(p["phase_name"] for p in o.get("kill_chain_phases", []))
                db.execute("INSERT OR IGNORE INTO techniques VALUES(?,?,?,?,?)", (code, o["name"], domain, tactics, url))
            elif o["type"] == "course-of-action" and code.startswith("M"):
                db.execute("INSERT OR IGNORE INTO mitigations VALUES(?,?,?,?)", (code, o["name"], domain, url))
            else:
                continue
            ids[o["id"]] = code
        for o in objects:
            if (o.get("type") == "relationship" and o.get("relationship_type") == "mitigates"
                    and not o.get("revoked") and not o.get("x_mitre_deprecated")):
                m, t = ids.get(o.get("source_ref")), ids.get(o.get("target_ref"))
                if m and t:
                    db.execute("INSERT OR IGNORE INTO mitigates VALUES(?,?)", (m, t))
    return ", ".join(versions)


def check_rules(db):
    """Every T and M code in the rules must exist, and ATT&CK itself must link each pair."""
    problems = []
    cve_rules = [{"id": f"cve-{key}", "technique": t, "mitigations": m}
                 for key, spec in ACCESS.items() for t, m in spec["techniques"]]
    for rule in RULES + [OT_RULE, WEB_RULE] + cve_rules:
        t = rule["technique"]
        if not db.execute("SELECT 1 FROM techniques WHERE id=?", (t,)).fetchone():
            problems.append(f"{rule['id']}: {t} is not a current technique")
            continue
        official = [r[0] for r in db.execute("SELECT mitigation FROM mitigates WHERE technique=? ORDER BY 1", (t,))]
        for m in rule["mitigations"]:
            if m not in official:
                problems.append(f"{rule['id']}: ATT&CK does not list {m} for {t} (it lists {', '.join(official)})")
    if problems:
        raise SystemExit("exposure rules disagree with ATT&CK:\n  " + "\n  ".join(problems))


# NVD
def nvd_records(cpe):
    """Yield every NVD CVE record for a product's CPE, page by page, within NVD's rate limit."""
    start = 0
    delay = 0.8 if os.environ.get("NVD_API_KEY") else 6.5
    while True:
        query = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{cpe}",
                                        "resultsPerPage": 2000, "startIndex": start})
        page = fetch(f"{NVD}?{query}")
        time.sleep(delay)
        yield from (v["cve"] for v in page["vulnerabilities"])
        start += page["resultsPerPage"]
        if start >= page["totalResults"] or not page["resultsPerPage"]:
            return


def version_ranges(cve, cpe):
    """The version ranges of one product that NVD marks vulnerable. Entries that name no
    version at all are left out, because they would match every install."""
    out = set()
    for conf in cve.get("configurations", []):
        # AND means something else is also required, such as a certain operating system or module
        conditional = int(conf.get("operator") == "AND" or any(n.get("operator") == "AND" for n in conf.get("nodes", [])))
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if not m.get("vulnerable") or len(parts) < 7 or ":".join(parts[3:5]) != cpe:
                    continue
                bounds = tuple(m.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                                  "versionEndIncluding", "versionEndExcluding"))
                exact = None
                if not any(bounds):
                    if parts[5] in ("*", "-"):
                        continue
                    update = parts[6] if parts[6] not in ("*", "-") else ""
                    exact = parts[5].replace("\\", "") + (f"-{update}" if update else "")
                out.add((exact,) + bounds + (conditional,))
    return out


def shorten(text, limit=2000):
    """Cut a long CVE description to the limit, saying it was shortened."""
    # conditions are often at the end of a description, so keep nearly all of them whole
    return text if len(text) <= limit else text[:limit] + "... (shortened; open the CVE for the rest)"


def cvss_of(cve):
    """The CVE's newest CVSS score, severity and vector, preferring NVD's own (Primary) score."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = sorted(metrics.get(key, []), key=lambda e: e.get("type") != "Primary")
        if entries:
            data = entries[0]["cvssData"]
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity", "")
            return data.get("baseScore"), severity, data.get("vectorString", "")
    return None, "", ""


def load_nvd(db, products):
    """Load the CVEs and affected version ranges for every product WebScan recognises."""
    for pid, (name, cpes, *_rest) in products.items():
        found = set()
        for cpe in cpes:
            for cve in nvd_records(cpe):
                if cve.get("vulnStatus") in ("Rejected",):
                    continue
                ranges = version_ranges(cve, cpe)
                if not ranges:
                    continue
                summary = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                               if d.get("value", "").startswith("CWE-")})
                score, severity, vector = cvss_of(cve)
                db.execute("INSERT OR IGNORE INTO cves VALUES(?,?,?,?,?,?,?,?,0,'',NULL,NULL)",
                           (cve["id"], shorten(" ".join(summary.split())), score, severity, vector, " ".join(cwes),
                            cve.get("published", "")[:10], cve.get("vulnStatus", "")))
                for r in ranges:
                    row = (cve["id"], pid) + r
                    if row not in found:
                        found.add(row)
                        db.execute("INSERT INTO ranges VALUES(?,?,?,?,?,?,?,?)", row)
        print(f"NVD {name}: {len({r[0] for r in found})} CVEs with version ranges", flush=True)


def load_kev(db):
    """Mark the CVEs on CISA's Known Exploited Vulnerabilities list. Returns the catalogue version."""
    print("CISA Known Exploited Vulnerabilities...", flush=True)
    data = fetch(KEV)
    for v in data["vulnerabilities"]:
        db.execute("UPDATE cves SET kev=1, kev_added=? WHERE id=?", (v.get("dateAdded", ""), v["cveID"]))
    return data.get("catalogVersion", "")


def load_epss(db):
    """Add EPSS exploit-likelihood scores to every CVE. Returns the date of the scores."""
    ids = [r[0] for r in db.execute("SELECT id FROM cves ORDER BY id")]
    print(f"EPSS scores for {len(ids)} CVEs...", flush=True)
    date = ""
    for i in range(0, len(ids), 100):
        batch = ",".join(ids[i:i + 100])
        for row in fetch(f"{EPSS}?{urllib.parse.urlencode({'cve': batch, 'limit': 100})}")["data"]:
            date = max(date, row.get("date", ""))
            db.execute("UPDATE cves SET epss=?, epss_percentile=? WHERE id=?",
                       (float(row["epss"]), float(row["percentile"]), row["cve"]))
        time.sleep(1.1)
    return date


def main():
    """Build a new database and replace the old one only once it is complete."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", "--output", default=str(ROOT / "vulndb.sqlite"))
    out = Path(parser.parse_args().output).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".new")
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript(SCHEMA)
    attack = load_attack(db)
    check_rules(db)               # fail early, before the slow part
    load_nvd(db, PRODUCTS)
    kev = load_kev(db)
    epss = load_epss(db)
    counts = {t: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
              for t in ("cves", "ranges", "tactics", "techniques", "mitigations")}
    if min(counts.values()) == 0:
        raise SystemExit(f"a table is empty, database not replaced: {counts}")
    meta = {"schema": SCHEMA_VERSION, "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
            "attack_version": attack, "kev_version": kev, "epss_date": epss}
    db.executemany("INSERT INTO meta VALUES(?,?)", meta.items())
    db.commit()
    db.execute("VACUUM")
    db.close()
    os.replace(tmp, out)          # the old database stays usable until the new one is complete
    kev_count = sqlite3.connect(out)
    n = kev_count.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0]
    kev_count.close()
    print(f"Wrote {out} ({out.stat().st_size / 1e6:.1f} MB): {counts}, known exploited: {n}")
    print(meta)


if __name__ == "__main__":
    main()
