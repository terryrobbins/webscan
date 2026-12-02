"""Saved results: sorting, CSV, reading scans back, and comparing two scans."""
import csv
import io
import ipaddress
import re

from webscan_config import COLUMNS, GROUP_IDS, LEGACY_CHECKED

IP_RE = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
WEB_FIELDS = ("status", "url", "title", "server")


def ip_key(ip):
    """An address as a number for sorting (0 if it is not an IPv4 address)."""
    try:
        return int(ipaddress.IPv4Address(ip))
    except ValueError:
        return 0


def scheme_of(r):
    """http or https from a result's URL, or '' if it has none."""
    return str(r.get("url", "")).split(":", 1)[0].lower() if r.get("url") else ""


def name_of(r):
    """A result's host name in lower case, or ''."""
    return str(r.get("name", "") or "").lower()


def site_count(rows):
    """The number of different sites (address and name) in the results."""
    return len({(r["ip"], name_of(r)) for r in rows})


def row_key(r):
    """Sort key for results: address, then port, then name."""
    port = str(r.get("port", ""))
    return ip_key(r["ip"]), int(port) if port.isdigit() else 0, name_of(r)


def host_count(rows):
    """The number of different addresses in the results."""
    return len({r["ip"] for r in rows})


def checked_groups(r):
    """The port groups that were checked for this result."""
    return set(str(r.get("checked", "")).split()) & set(GROUP_IDS)


def rows_to_csv(rows):
    """Results as CSV text in the standard column order, sorted."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COLUMNS)
    for r in sorted(rows, key=row_key):
        w.writerow([r.get(c, "") for c in COLUMNS])
    return buf.getvalue()


def parse_scan_rows(text):
    """Return a list of row dicts. CSV from this tool -> full rows; anything else -> bare IPs."""
    text = text.lstrip("﻿")
    first = text.splitlines()[0].lower() if text.strip() else ""
    if not (first.startswith("ip,") or first.startswith('"ip"')):
        return [{"ip": ip} for ip in sorted(set(IP_RE.findall(text)), key=ip_key)]
    reader = csv.DictReader(io.StringIO(text))
    fields = reader.fieldnames or []
    out = []
    for r in reader:
        ip = (r.get("ip") or "").strip()
        if not IP_RE.fullmatch(ip):
            continue
        row = {**{c: r.get(c, "") or "" for c in COLUMNS}, "ip": ip}
        if "name" not in fields:      # saved before names were recorded: unknown, which is not "no name"
            del row["name"]
        if "checked" not in fields:   # only claim a check if the file really has that column
            row["checked"] = " ".join(g for g in LEGACY_CHECKED.split() if f"{g}_ports" in fields) or "none"
        if not row["port"]:
            m = re.match(r"https?://[^/:]+:(\d+)", row["url"])
            row["port"] = m.group(1) if m else ""
        out.append(row)
    return out


def _changed_fields(a, b, web_fields):
    """The fields that differ between two results, comparing port groups only if both scans checked them."""
    fields = [c for c in web_fields if c in a and c in b and str(a[c]) != str(b[c])]
    both = checked_groups(a) & checked_groups(b)
    for g in GROUP_IDS:                       # compare a port group only if both scans checked it
        c = f"{g}_ports"
        if g in both and str(a.get(c, "")) != str(b.get(c, "")):
            fields.append(c)
    return fields


def _unnamed(sides):
    """True if one side never recorded names and the other has at most one name per address,
    so the two can safely be matched by address."""
    for a, b in (sides, sides[::-1]):
        if a and b and not any("name" in r for r in a) and any(name_of(r) for r in b):
            return site_count(b) == host_count(b)
    return False


def _by_address(r):
    """A row with its name taken out of the URL, for comparing with a scan that has no names."""
    name = name_of(r)
    if not name:
        return r
    return {**r, "url": str(r.get("url", "")).replace(f"://{name}", f"://{r['ip']}", 1), "name": ""}


def _keyed(sides, by_port):
    """Each side as {key: [rows]}. The key is the address and name. By port, the scheme is
    part of the key only where one port answered on both http and https."""
    key = site = lambda r: (ip_key(r["ip"]), name_of(r))
    if by_port:
        port_key = lambda r: site(r) + (row_key(r)[1],)
        dual = set()
        for s in sides:
            schemes = {}
            for r in s:
                schemes.setdefault(port_key(r), set()).add(scheme_of(r))
            dual |= {k for k, v in schemes.items() if len(v) > 1}
        key = lambda r: port_key(r) + ((scheme_of(r),) if port_key(r) in dual else ("",))
    out = []
    for s in sides:
        d = {}
        for r in sorted(s, key=row_key):
            d.setdefault(key(r), []).append(r)
        out.append(d)
    return out


def diff_scans(old_rows, new_rows):
    """Match by IP and domain name. If either side lists one of those more than once (all-ports
    scan) and both sides have port numbers, match by port as well so no row is lost."""
    sides = (old_rows, new_rows)
    unnamed = _unnamed(sides)
    if unnamed:
        sides = tuple([_by_address(r) for r in s] for s in sides)
    by_port = (any(len(s) != site_count(s) for s in sides)
               and all(r.get("port") for s in sides for r in s))
    old, cur = _keyed(sides, by_port)
    changed, new, dropped, unchanged = [], [], [], 0
    for k in sorted(set(old) | set(cur)):
        if k not in old:
            new += cur[k] if not by_port else cur[k][-1:]
        elif k not in cur:
            dropped += old[k] if not by_port else old[k][-1:]
        else:
            a, b = old[k][0], cur[k][0]
            # matching by IP with several rows on one side: there is no single web page to compare
            single = by_port or (len(old[k]) == 1 and len(cur[k]) == 1)
            fields = _changed_fields(a, b, WEB_FIELDS if single else ())
            if fields:
                label = f"{b['ip']}:{b['port']}" if by_port else b["ip"]
                if name_of(b):
                    label += f" ({name_of(b)})"
                changed.append({"ip": label, "fields": fields, "old": a, "new": b})
            else:
                unchanged += 1
    seen = [{g for r in s for g in checked_groups(r)} for s in sides]
    return {"by_port": by_port, "names_ignored": unnamed, "old_count": len(old), "new_count": len(cur), "unchanged": unchanged,
            "new": new, "dropped": dropped, "changed": changed,
            "groups": [g for g in GROUP_IDS if g in seen[0] | seen[1]],
            "not_compared": [g for g in GROUP_IDS if g in seen[0] ^ seen[1]] if all(sides) else []}
