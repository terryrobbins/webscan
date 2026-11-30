"""Possible vulnerabilities and ATT&CK codes for saved scan results.

Works only on what a scan already collected (Server headers, greetings, open ports) and
the local database. It sends nothing. A version in a banner does not prove a system is
vulnerable, and finding nothing does not prove it is safe.
"""
import csv
import io
import re
import sqlite3
import sys
from pathlib import Path

from webscan_config import DATA_DIR, GROUP_IDS
from webscan_products import CVE_RULES, OT_RULE, PRODUCTS, RULES, VENDOR_BUILD, WEB_RULE
from webscan_results import checked_groups, ip_key

DB_NAME = "vulndb.sqlite"
SCHEMA_VERSION = "1"
MAX_CVES = 100          # per product and version; the total is always reported
MAX_PLACES = 200        # addresses listed per finding

_PATTERNS = [(pid, re.compile(p, re.I)) for pid, spec in PRODUCTS.items() for p in spec[2]]
_VENDOR = re.compile(VENDOR_BUILD, re.I)
_PRE = ("alpha", "beta", "rc", "pre", "dev", "milestone", "m", "snapshot")


# ───────────────────────── database ─────────────────────────

def candidates():
    here = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return [DATA_DIR / DB_NAME, here / DB_NAME]


def _open(path):
    db = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)
    try:
        meta = dict(db.execute("SELECT key, value FROM meta"))
        if meta.get("schema") != SCHEMA_VERSION:
            raise sqlite3.DatabaseError("different database format")
    except sqlite3.Error:
        db.close()
        raise
    return db, meta


def open_db(paths=None):
    """(connection, meta) for the most recently built usable database, or None."""
    best = None
    for path in paths if paths is not None else candidates():
        if not Path(path).is_file():
            continue
        try:
            db, meta = _open(path)
        except sqlite3.Error:
            continue
        meta["path"] = str(path)
        if best is None or meta.get("built", "") > best[1].get("built", ""):
            if best:
                best[0].close()
            best = (db, meta)
        else:
            db.close()
    return best


# ───────────────────────── versions ─────────────────────────

def version_key(v):
    """Sortable form: (release numbers, phase, suffix). 1.1.1 < 1.1.1k, 9.0-rc1 < 9.0."""
    v = str(v).lower()
    m = re.match(r"\d+(?:\.\d+)*", v)
    if not m:
        return (), 0, ()
    release = [int(x) for x in m.group(0).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    words = re.findall(r"\d+|[a-z]+", v[m.end():])
    phase = 0 if not words else -1 if words[0] in _PRE else 1
    return tuple(release), phase, tuple((0, int(w)) if w.isdigit() else (1, w) for w in words)


def in_range(version, exact, start_inc, start_exc, end_inc, end_exc):
    v = version_key(version)
    if exact is not None:
        return v == version_key(exact)
    return not ((start_inc and v < version_key(start_inc)) or (start_exc and v <= version_key(start_exc))
                or (end_inc and v > version_key(end_inc)) or (end_exc and v >= version_key(end_exc)))


def match_range(product, version, bounds):
    """'yes', 'borderline' or None."""
    strict = in_range(version, *bounds)
    base = re.match(r"(.*?\d)p\d+$", version)
    if product == "openssh" and base and not any(b and re.search(r"\d-?p\d", b) for b in bounds):
        # NVD often leaves out the portable "pN". If that changes the answer, say so.
        loose = in_range(base.group(1), *bounds)
        if strict != loose:
            return "borderline"
    return "yes" if strict else None


# ───────────────────────── banners ─────────────────────────

def identify(text):
    """[(product id, version)] named in a Server header or greeting."""
    found = {}
    for pid, pattern in _PATTERNS:
        m = pattern.search(text)
        if m:
            found.setdefault(pid, m.group(1).lower().rstrip("."))
    return list(found.items())


def evidence_of(row):
    """[(port, 'web' or 'service', source label, text)] collected by the scan."""
    out = []
    if row.get("server"):
        out.append((str(row.get("port", "")), "web", "Server header", str(row["server"])[:300]))
    for part in str(row.get("greetings", "")).split(" | "):
        port, sep, text = part.partition(": ")
        if sep and port.isdigit():
            out.append((port, "service", "greeting", text[:300]))
    return out


def cve_matches(db, product, version):
    by_cve = {}
    for cve, *bounds, conditional in db.execute(
            "SELECT cve, exact, start_inc, start_exc, end_inc, end_exc, conditional FROM ranges WHERE product=?", (product,)):
        how = match_range(product, version, bounds)
        if how:
            # keep the least doubtful of the ranges that match
            doubt = (how == "borderline", bool(conditional))
            by_cve[cve] = min(by_cve.get(cve, doubt), doubt)
    out = []
    for cve, (borderline, conditional) in by_cve.items():
        r = db.execute("SELECT summary, cvss, severity, vector, cwe, published, status, kev, kev_added, epss, "
                       "epss_percentile FROM cves WHERE id=?", (cve,)).fetchone()
        if r:
            out.append({"id": cve, "summary": r[0], "cvss": r[1], "severity": r[2], "vector": r[3], "cwe": r[4],
                        "published": r[5], "status": r[6], "kev": bool(r[7]), "kev_added": r[8], "epss": r[9],
                        "epss_percentile": r[10], "conditional": conditional, "borderline": borderline,
                        "network": "AV:N" in (r[3] or "")})
    # Known exploited first; doubtful ones after clear ones; then likelihood and severity
    out.sort(key=lambda c: (not c["kev"], c["borderline"] or c["conditional"], -(c["epss"] or 0), -(c["cvss"] or 0), c["id"]))
    return out


# ───────────────────────── findings ─────────────────────────

def _code(db, table, code):
    r = db.execute(f"SELECT name, url FROM {table} WHERE id=?", (code,)).fetchone()
    url = r[1] if r and r[1].startswith("https://attack.mitre.org/") else ""
    return {"id": code, "name": r[0] if r else "", "url": url}


def attack_codes(db, rule):
    return {"technique": _code(db, "techniques", rule["technique"]),
            "mitigations": [_code(db, "mitigations", m) for m in rule["mitigations"]]}


def _places(found):
    ordered = sorted(found, key=lambda p: (ip_key(p[0]), int(p[1]) if p[1].isdigit() else 0))
    return {"places": [f"{ip}:{port}" for ip, port in ordered[:MAX_PLACES]], "place_count": len(ordered)}


def _versions(db, rows):
    groups, unknown = {}, {}
    for row in rows:
        for port, kind, source, text in evidence_of(row):
            found = identify(text)
            if not found:
                unknown.setdefault(text, set()).add((row["ip"], port))
            for pid, version in found:
                vendor = bool(_VENDOR.search(text))
                g = groups.setdefault((pid, version, vendor, kind), {"at": set(), "evidence": set()})
                g["at"].add((row["ip"], port))
                if len(g["evidence"]) < 5:
                    g["evidence"].add(f"{source}: {text}")
    out, cache = [], {}
    for (pid, version, vendor, kind), g in groups.items():
        name, _, _, min_parts, note = PRODUCTS[pid]
        precise = len(re.match(r"\d+(?:\.\d+)*", version).group(0).split(".")) >= min_parts
        if (pid, version) not in cache:
            cache[pid, version] = cve_matches(db, pid, version) if precise else []
        cves = cache[pid, version]
        caveats = [note] if note else []
        if not precise:
            caveats.append("The version is not precise enough to compare, so no CVEs were matched.")
        if vendor:
            caveats.append("This looks like a distributor or vendor build, which may have fixes back-ported "
                           "without a new version number. Check the vendor's advisories.")
        out.append({"product": name, "version": version, "confidence": "low" if vendor or note else "medium",
                    "compared": precise, "caveats": caveats, "evidence": sorted(g["evidence"]),
                    "cve_count": len(cves), "kev_count": sum(c["kev"] for c in cves), "cves": cves[:MAX_CVES],
                    "attack": attack_codes(db, CVE_RULES[kind]) if any(c["network"] for c in cves) else None,
                    **_places(g["at"])})
    out.sort(key=lambda f: (-f["kev_count"], -max((c["cvss"] or 0 for c in f["cves"]), default=0),
                            f["product"], f["version"]))
    return out, [{"text": t, **_places(at)} for t, at in sorted(unknown.items())[:50]], len(unknown)


def _exposures(db, rows):
    hits = {}
    for row in rows:
        ip = row["ip"]
        if row.get("url"):
            hits.setdefault("web", set()).add((ip, str(row.get("port", ""))))
        for g in checked_groups(row) & set(GROUP_IDS):
            ports = str(row.get(f"{g}_ports", "")).split()
            for port in ports:
                if g == "ot":
                    hits.setdefault("ot", set()).add((ip, port))
                for rule in RULES:
                    if port.isdigit() and int(port) in rule["ports"]:
                        hits.setdefault(rule["id"], set()).add((ip, port))
    out = []
    for rule in [OT_RULE, *RULES, WEB_RULE]:
        if rule["id"] in hits:
            needs = rule.get("needs") or "Based on the port number only; the service on it was not confirmed."
            out.append({"title": rule["title"], "needs": needs, **attack_codes(db, rule), **_places(hits[rule["id"]])})
    return out


def analyze(rows, paths=None):
    """Findings for a list of scan rows."""
    opened = open_db(paths)
    if not opened:
        return {"available": False, "versions": [], "exposures": [], "unrecognised": [], "unrecognised_count": 0,
                "db": None}
    db, meta = opened
    try:
        versions, unknown, unknown_count = _versions(db, rows)
        meta["cves"] = db.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        return {"available": True, "db": meta, "versions": versions, "exposures": _exposures(db, rows),
                "unrecognised": unknown, "unrecognised_count": unknown_count,
                "products": sorted(spec[0] for spec in PRODUCTS.values())}
    finally:
        db.close()


def _cell(v):
    s = str("" if v is None else v)
    return "'" + s if s[:1] in "=+-@\t\r" else s      # banners are untrusted: no spreadsheet formulas


def findings_csv(result):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["type", "status", "location", "product", "version", "cve", "cvss", "severity", "known_exploited",
                "epss", "technique", "technique_name", "mitigations", "evidence_or_note"])
    for f in result["versions"]:
        t = f["attack"]
        for c in f["cves"]:
            doubt = [x for x, on in (("borderline version range", c["borderline"]),
                                     ("needs extra conditions", c["conditional"])) if on]
            use = t if t and c["network"] else None
            for place in f["places"]:
                w.writerow(map(_cell, [
                    "cve", "possible, unverified", place, f["product"], f["version"], c["id"], c["cvss"], c["severity"],
                    "yes" if c["kev"] else "no", c["epss"], use["technique"]["id"] if use else "",
                    use["technique"]["name"] if use else "", " ".join(m["id"] for m in use["mitigations"]) if use else "",
                    "; ".join(f["evidence"] + doubt)]))
    for e in result["exposures"]:
        for place in e["places"]:
            w.writerow(map(_cell, ["exposure", "to review", place, "", "", "", "", "", "", "", e["technique"]["id"],
                                   e["technique"]["name"], " ".join(m["id"] for m in e["mitigations"]),
                                   f"{e['title']}. {e['needs']}"]))
    return buf.getvalue()
