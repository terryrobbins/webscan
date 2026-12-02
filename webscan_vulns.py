"""Possible vulnerabilities and ATT&CK codes for saved scan results.

Works only on what a scan already collected (Server headers, greetings, open ports) and
the local database. It sends nothing. A version in a banner does not prove a system is
vulnerable, and finding nothing does not prove it is safe.
"""
import re
import sqlite3
import sys
from pathlib import Path

from webscan_config import DATA_DIR, GROUP_IDS
from webscan_products import ACCESS, ACCESS_ORDER, OT_RULE, PRODUCTS, RULES, VENDOR_BUILD, WEB_RULE
from webscan_results import checked_groups, ip_key, name_of

DB_NAME = "vulndb.sqlite"
SCHEMA_VERSION = "2"

_PATTERNS = [(pid, re.compile(p, re.I)) for pid, spec in PRODUCTS.items() for p in spec[2]]
_VENDOR = re.compile(VENDOR_BUILD, re.I)
_PRE = ("alpha", "beta", "rc", "pre", "dev", "milestone", "m", "snapshot")


# database

def candidates():
    """Where to look for the vulnerability database: the data folder first, then beside the program."""
    here = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return [DATA_DIR / DB_NAME, here / DB_NAME]


def _open(path):
    """Open the database read-only and check that its format is the one WebScan expects."""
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


# versions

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
    """True if the version is within the given bounds (or equals the exact version)."""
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


# banners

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
    """The CVEs that match a product version, known exploited first, then most likely and most severe."""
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


# what could it give an attacker?

# OpenSSH's CVEs cover the client tools as well as the server, and the score cannot tell them apart
_CLIENT_ONLY = re.compile(r"only on the client side", re.I)
_CLIENT_TOOL = re.compile(r"\b(scp|ssh-agent|ssh-add|ssh-keyscan|ssh-keygen|ssh client|OpenSSH client|client[- ]side)\b"
                          r"|\b(?:in )?ssh in OpenSSH\b|\b(?:ssh|scp|sftp)\(1\)", re.I)
_SERVER = re.compile(r"\bsshd\b|\bssh server\b", re.I)


def looks_client_side(pid, summary):
    """True when an OpenSSH description points at a client tool rather than the server seen."""
    if pid != "openssh":
        return False
    return bool(_CLIENT_ONLY.search(summary) or (_CLIENT_TOOL.search(summary) and not _SERVER.search(summary)))


def vector_parts(vector):
    """A CVSS vector as a dictionary, e.g. {'AV': 'N', ...}."""
    return dict(p.split(":", 1) for p in str(vector).split("/") if ":" in p)


def access_of(vector):
    """(category, reason) estimated from a CVSS vector. When the score does not show what an
    attacker would gain, the answer is "unmapped" rather than a guess."""
    m = vector_parts(vector)
    if "AV" not in m:
        return "unmapped", "NVD gives no score to judge from."
    old = "Au" in m                                   # CVSS version 2
    v4 = str(vector).startswith("CVSS:4")
    c, i, a = (m.get(k, "N") for k in (("VC", "VI", "VA") if v4 else ("C", "I", "A")))
    full = "C" if old else "H"
    needs_login = m.get("Au" if old else "PR", "N") != "N"
    needs_user = m.get("UI", "N") != "N"
    reach = m["AV"]
    if c == "N" and i == "N":
        if a != "N" and reach in ("N", "A") and not needs_user:
            return "impact", "The score shows only an effect on availability."
        return "unmapped", "The score shows no effect on data or control that fits a mapping."
    if needs_user:
        return "unmapped", "It needs a user to do something, so check how it would be reached."
    if not (c == full and i == full):
        if reach == "L" and (c == full or i == full) and not old:
            return "privesc", "Local access, with a high effect on data or control."
        if old:
            return "unmapped", "Only an older (version 2) score, too coarse to say what an attacker gains."
        return "unmapped", "The score shows data exposure or tampering, not control of the system."
    if reach == "L":
        return "privesc", "Needs local access, then gives high control."
    if reach == "N" and not needs_login:
        return "initial", ("Over the network, no sign-in or user action, high effect on data and control. "
                           "Initial access if an outsider can reach it.")
    if reach in ("N", "A"):
        why = "an account" if needs_login else "a position on the same network segment"
        return "lateral", f"Needs {why}, then gives high control."
    return "unmapped", "Needs physical access."


# short titles. NVD gives CVEs no title, so one is made from its weakness type (CWE) or,
# where that is missing or too broad to say anything, from the start of NVD's description

CWE_TITLES = {
    "22": "Path traversal", "59": "Symbolic link following", "77": "Command injection", "78": "OS command injection",
    "79": "Cross-site scripting", "89": "SQL injection", "94": "Code injection", "116": "Output encoding flaw",
    "119": "Memory buffer error", "120": "Buffer overflow", "121": "Stack buffer overflow",
    "122": "Heap buffer overflow", "125": "Out-of-bounds read", "134": "Format string flaw",
    "190": "Integer overflow", "191": "Integer underflow", "193": "Off-by-one error", "200": "Information exposure",
    "203": "Information leak from differing responses", "269": "Privilege management flaw",
    "287": "Authentication flaw", "295": "Certificate check flaw", "306": "Missing authentication",
    "327": "Weak or broken encryption", "352": "Cross-site request forgery", "362": "Race condition",
    "400": "Resource exhaustion", "401": "Memory leak", "404": "Resource not released properly",
    "415": "Double free memory error", "416": "Use-after-free memory error", "434": "Unrestricted file upload",
    "444": "HTTP request smuggling", "476": "Null pointer crash", "502": "Unsafe deserialization",
    "601": "Open redirect", "611": "XML external entity (XXE)", "617": "Reachable assertion",
    "770": "No limit on resource use", "787": "Out-of-bounds write", "835": "Infinite loop",
    "862": "Missing authorization check", "863": "Incorrect authorization check",
    "918": "Server-side request forgery"}
TITLE_MAX = 90


def short_title(cwe, summary):
    """A short CVE title: the weakness name if known, otherwise the description's first sentence."""
    for code in re.findall(r"CWE-(\d+)", str(cwe)):
        if code in CWE_TITLES:
            return CWE_TITLES[code]
    text = " ".join(str(summary).split())
    # the first sentence: a full stop followed by a capital, so version numbers stay whole
    text = re.split(r"(?<=[^A-Z])\.\s+(?=[A-Z])", text, maxsplit=1)[0].rstrip(".")
    text = re.sub(r"^(?:An? (?:flaw|issue|vulnerability) (?:was|has been) (?:found|discovered|identified) in )",
                  "Flaw in ", text, flags=re.I)
    if len(text) > TITLE_MAX:
        text = text[:TITLE_MAX].rsplit(" ", 1)[0].rstrip(" ,;:(") + "..."
    return text or "No description"


# findings

def _places(found):
    """found holds (ip, port, name). The name is "" for anything that belongs to the address."""
    ordered = sorted(found, key=lambda p: (ip_key(p[0]), int(p[1]) if p[1].isdigit() else 0, p[2]))
    return [f"{ip}:{port}" + (f" ({name})" if name else "") for ip, port, name in ordered]


def _version_key(pid, version, vendor, kind):
    """A text key for one product version as seen in one way."""
    return f"{pid}|{version}|{int(vendor)}|{kind}"


def _versions(db, rows):
    """The product versions seen in the results, with where they were seen and their CVEs."""
    groups, unknown = {}, {}
    for row in rows:
        for port, kind, source, text in evidence_of(row):
            found = identify(text)
            # a Server header belongs to the named site; a greeting belongs to the address
            place = (row["ip"], port, name_of(row) if kind == "web" else "")
            if not found:
                unknown.setdefault(text, set()).add(place)
            for pid, version in found:
                vendor = bool(_VENDOR.search(text))
                g = groups.setdefault((pid, version, vendor, kind), {"at": set(), "evidence": set(), "marks": set()})
                if vendor:
                    g["marks"].add(_VENDOR.search(text).group(0))
                g["at"].add(place)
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
            seen = ", ".join(f'"{m}"' for m in sorted(g["marks"]))
            caveats.append(f"Vendor build (the banner contains {seen}). Fixes may be included without a new "
                           "version number, so check the vendor's advisories.")
        out.append({"key": _version_key(pid, version, vendor, kind), "product": name, "version": version,
                    "confidence": "low" if vendor or note else "medium", "compared": precise, "caveats": caveats,
                    "evidence": sorted(g["evidence"]), "places": _places(g["at"]), "cve_count": len(cves),
                    "kev_count": sum(c["kev"] for c in cves), "cves": cves})
    out.sort(key=lambda f: (-f["kev_count"], f["product"], f["version"]))
    listed = [{"text": t, "places": _places(at)} for t, at in sorted(unknown.items())[:50]]
    return out, listed, len(unknown)


def _exposures(db, rows):
    """The risky services found open, with where they were found."""
    hits = {}
    for row in rows:
        ip = row["ip"]
        if row.get("url"):
            hits.setdefault("web", set()).add((ip, str(row.get("port", "")), name_of(row)))
        for g in checked_groups(row) & set(GROUP_IDS):
            for port in str(row.get(f"{g}_ports", "")).split():
                if g == "ot":
                    hits.setdefault("ot", set()).add((ip, port, ""))
                for rule in RULES:
                    if port.isdigit() and int(port) in rule["ports"]:
                        hits.setdefault(rule["id"], set()).add((ip, port, ""))
    return [(rule, _places(hits[rule["id"]])) for rule in [OT_RULE, *RULES, WEB_RULE] if rule["id"] in hits]


class _Codes:
    """The T codes, M codes and tactics the findings actually use."""

    def __init__(self, db):
        """Load the tactics; techniques and mitigations are looked up as they are used."""
        self.db = db
        self.techniques, self.mitigations, self.used_tactics = {}, {}, set()
        self.tactics = {f"{d}:{s}": {"key": f"{d}:{s}", "id": i, "name": n + (" (ICS)" if d == "ics" else ""),
                                     "position": pos}
                        for d, s, i, n, pos in db.execute("SELECT domain, shortname, id, name, position FROM tactics")}

    def _row(self, sql, code):
        """One database row for a code, or blanks if it is not there."""
        r = self.db.execute(sql, (code,)).fetchone()
        return r or ("", "", "", "")

    @staticmethod
    def _url(url):
        """The URL if it is on attack.mitre.org, otherwise ''."""
        return url if str(url).startswith("https://attack.mitre.org/") else ""

    def technique(self, code):
        """Look up a technique and note its tactics. Returns the code."""
        if code not in self.techniques:
            name, url, domain, tactics = self._row("SELECT name, url, domain, tactics FROM techniques WHERE id=?", code)
            keys = [k for k in (f"{domain}:{s.strip()}" for s in str(tactics).split(",")) if k in self.tactics]
            self.techniques[code] = {"name": name, "url": self._url(url), "tactics": keys}
        self.used_tactics.update(self.techniques[code]["tactics"])
        return code

    def mitigation(self, code):
        """Look up a mitigation. Returns the code."""
        if code not in self.mitigations:
            r = self.db.execute("SELECT name, url FROM mitigations WHERE id=?", (code,)).fetchone() or ("", "")
            self.mitigations[code] = {"name": r[0], "url": self._url(r[1])}
        return code

    def tactics_of(self, techniques):
        """The tactics of these techniques, in ATT&CK matrix order."""
        keys = dict.fromkeys(k for t in techniques for k in self.techniques[t]["tactics"])
        return sorted(keys, key=lambda k: self.tactics[k]["position"])


def _item(codes, ident, kind, access, pairs, **extra):
    """One finding with its ATT&CK techniques, mitigations and tactics."""
    techniques = [codes.technique(t) for t, _ in pairs]
    mitigations = list(dict.fromkeys(codes.mitigation(m) for _, ms in pairs for m in ms))
    return {"id": ident, "type": kind, "access": access, "techniques": techniques, "mitigations": mitigations,
            "tactics": codes.tactics_of(techniques), **extra}


def default_order(item):
    """Highest CVSS first, then highest EPSS. Items with no score (open ports) come last."""
    cvss, epss = item["cvss"], item["epss"]
    return (cvss is None, -(cvss or 0), epss is None, -(epss or 0),
            ACCESS_ORDER.index(item["access"]), not item["kev"], item["name"], item["software"])


def _items(codes, versions, exposures):
    """One flat, sortable list. "group" points into locations, so each address list is stored once."""
    items, locations = [], []
    for ver in versions:
        locations.append(ver["places"])
        for cve in ver["cves"]:
            access, why = access_of(cve["vector"])
            if looks_client_side(ver["key"].split("|")[0], cve["summary"]):
                access, why = "unmapped", ("The description points to an OpenSSH client tool, not the server that "
                                           "was seen. Check whether that client is used on the machine.")
            items.append(_item(
                codes, f"cve|{ver['key']}|{cve['id']}", "cve", access, ACCESS[access]["techniques"],
                name=cve["id"], title=short_title(cve["cwe"], cve["summary"]), software=f"{ver['product']} {ver['version']}", about=cve["summary"], why=why,
                group=len(locations) - 1, count=len(ver["places"]), confidence=ver["confidence"],
                evidence=ver["evidence"], cvss=cve["cvss"], severity=cve["severity"], vector=cve["vector"],
                epss=cve["epss"], kev=cve["kev"], conditional=cve["conditional"], borderline=cve["borderline"]))
    for rule, places in exposures:
        codes.technique(rule["technique"])
        tactics = [k.split(":", 1)[1] for k in codes.techniques[rule["technique"]]["tactics"]]
        access = ("initial" if "initial-access" in tactics else "lateral" if "lateral-movement" in tactics
                  else "credential" if "credential-access" in tactics else "unmapped")
        why = rule.get("needs") or "Based on the port number only; the service on it was not confirmed."
        locations.append(places)
        items.append(_item(
            codes, f"exposure|{rule['id']}", "exposure", access, [(rule["technique"], rule["mitigations"])],
            name=rule["title"], software="", about=rule["title"], why=why, group=len(locations) - 1,
            count=len(places), confidence="port only" if rule["id"] != "web" else "web reply", evidence=[],
            cvss=None, severity="", vector="", epss=None, kev=False, conditional=False, borderline=False))
    items.sort(key=default_order)
    for n, item in enumerate(items, 1):
        item["order"] = n
    return items, locations


def analyze(rows, paths=None):
    """Findings for a list of scan rows."""
    opened = open_db(paths)
    if not opened:
        return {"available": False, "db": None, "items": [], "locations": [], "versions": [], "tactics": [],
                "techniques": {}, "mitigations": {}, "unrecognised": [], "unrecognised_count": 0}
    db, meta = opened
    try:
        versions, unknown, unknown_count = _versions(db, rows)
        codes = _Codes(db)
        items, locations = _items(codes, versions, _exposures(db, rows))
        meta["cves"] = db.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        for ver in versions:
            del ver["cves"]
        tactics = sorted((codes.tactics[k] for k in codes.used_tactics), key=lambda t: t["position"])
        return {"available": True, "db": meta, "items": items, "locations": locations, "versions": versions,
                "tactics": tactics, "techniques": codes.techniques, "mitigations": codes.mitigations,
                "access": {k: spec["label"] for k, spec in ACCESS.items()},
                "unrecognised": unknown, "unrecognised_count": unknown_count,
                "products": sorted(spec[0] for spec in PRODUCTS.values())}
    finally:
        db.close()


# the same findings, arranged by scan result

def _seen_in(row):
    """[(version key, port, is a greeting, banner has a version we know)] for one result."""
    out = []
    for port, kind, _, text in evidence_of(row):
        found = identify(text)
        if not found:
            out.append((None, port, kind == "service", text))
        for pid, version in found:
            out.append((_version_key(pid, version, bool(_VENDOR.search(text)), kind), port, kind == "service", text))
    return out


def by_result(rows, paths=None):
    """Which software, and so which CVEs, goes with each scan result.

    "here" is what the result's own port announced: its Server header, or a greeting on that
    port. "elsewhere" is what other ports on the same address announced in greetings. Those
    belong to the address, not to this web page, so they are never mixed together."""
    result = analyze(rows, paths)
    if not result["available"]:
        return {"available": False, "software": {}, "results": []}
    software = {v["key"]: {"name": f"{v['product']} {v['version']}", "confidence": v["confidence"],
                           "compared": v["compared"], "cves": []} for v in result["versions"]}
    for item in result["items"]:
        if item["type"] != "cve":
            continue
        _, key = item["id"].split("|", 1)
        software[key.rsplit("|", 1)[0]]["cves"].append(
            {"id": item["name"], "title": item["title"], "cvss": item["cvss"], "severity": str(item["severity"] or "").lower(),
             "epss": item["epss"], "kev": item["kev"],
             "doubtful": item["conditional"] or item["borderline"], "access": result["access"][item["access"]],
             "about": item["about"]})
    for entry in software.values():       # known exploited first, then the highest scores
        entry["cves"].sort(key=lambda c: (not c["kev"], -(c["cvss"] or 0), -(c["epss"] or 0), c["id"]))
    greeted = {}                          # address -> {(version key or None, port)}
    for row in rows:
        for key, port, greeting, text in _seen_in(row):
            if greeting:
                greeted.setdefault(row["ip"], set()).add((key, port))
    out = []
    for row in rows:
        own = str(row.get("port", ""))
        seen = _seen_in(row)
        here = list(dict.fromkeys((key, port) for key, port, greeting, _ in seen if key and port == own))
        elsewhere = sorted(((key, port) for key, port in greeted.get(row["ip"], ()) if key and port != own),
                           key=lambda p: (int(p[1]), p[0]))
        out.append({"ip": row["ip"], "port": own, "name": name_of(row), "url": str(row.get("url", "")),
                    "here": [{"key": k, "port": p} for k, p in here],
                    "elsewhere": [{"key": k, "port": p} for k, p in elsewhere],
                    # so an empty list can say why, and never reads as "safe"
                    "unread": sorted({text for key, port, _, text in seen if not key and port == own})[:3]})
    return {"available": True, "software": software, "results": out}

