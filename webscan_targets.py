"""Scope, exclusion and port-list parsing."""
import bisect
import functools
import ipaddress
import re
import socket
import urllib.parse

from webscan_config import CHECK_GROUPS, TLS_PORTS, WEB


def clean_line(raw):
    """A scope or exclusion line without its comment and spaces."""
    return re.sub(r"\s+", "", raw.split("#", 1)[0])


def _clean_lines(text):
    """Non-empty scope lines with comments and spaces removed."""
    for raw in (text or "").splitlines():
        line = clean_line(raw)
        if line:
            yield line


def parse_exclusions(text):
    """Exclusions as (last octets, addresses, ranges, bad lines)."""
    octets, ips, nets, bad = set(), set(), [], []
    for line in _clean_lines(text):
        try:
            if line.isdigit() and 0 <= int(line) <= 255:
                octets.add(int(line))
            elif "/" in line:
                nets.append(ipaddress.IPv4Network(line, strict=False))
            else:
                ips.add(int(ipaddress.IPv4Address(line)))
        except ValueError:
            bad.append(line)
    net_ranges = [(int(n.network_address), int(n.broadcast_address)) for n in nets]
    return octets, ips, net_ranges, bad


def is_excluded(n, excl):
    """True if address number n is excluded."""
    octets, ips, ranges, _ = excl
    if (n & 255) in octets or n in ips:
        return True
    for lo, hi in ranges:
        if lo <= n <= hi:
            return True
    return False


HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")
URL_RE = re.compile(r"(https?)://([^/?]*)(?:[/?].*)?", re.I)
# A port on a scope line gets a web request, so industrial ports are refused there
OT_PORTS = frozenset(p for g in CHECK_GROUPS if g["id"] == "ot" for p in g["ports"])


def valid_name(name):
    """True if the text is a usable host name and not just numbers."""
    return bool(HOST_RE.match(name)) and not re.fullmatch(r"[\d.]+", name)


# second-level endings such as co.uk, where *. would cover other organisations' domains
SHARED_ENDING = re.compile(r"(co|com|net|org|gov|edu|ac|mil)\.[a-z]{2}", re.I)


def split_wildcard(line):
    """(domain, port or None, scheme or None) for a *.domain line, or None for any other line.
    A port or scheme follows the same rules as on other lines. Raises ValueError."""
    if "*" not in line:
        return None
    url = URL_RE.fullmatch(line)
    rest = url.group(2) if url else line
    if not url and "://" in line:
        raise ValueError("only http and https URLs are accepted")
    if not url:
        rest = line.split("/", 1)[0]
    if "*" not in rest:
        return None                       # only in a path, which is ignored
    if not rest.startswith("*.") or "*" in rest[2:]:
        raise ValueError("a * is only accepted at the start, as in *.example.com")
    host, port, scheme = split_line(line.replace("*.", "", 1))
    if not valid_name(host) or SHARED_ENDING.fullmatch(host):
        raise ValueError("put your own domain after *., as in *.example.com")
    return host.lower(), port, scheme


# the heading a subdomain search writes in place of a *. line. Only this exact wording counts,
# so a *. line that someone has commented out gives nothing
FOUND_HEADING = re.compile(r"^[ \t]*# \*\.([A-Za-z0-9_.-]+): \d+ subdomain\(s\) found\.", re.M)


def found_heading(domain, count):
    """The comment line placed above the subdomains found for *.domain."""
    return f"# *.{domain}: {count} subdomain(s) found. Delete any you are not authorized to scan."


def wildcard_domains(scope_text):
    """The domains the scope gave as *.domain, whether or not they have been searched yet."""
    out = {d.lower() for d in FOUND_HEADING.findall(scope_text or "") if valid_name(d)}
    for line in _clean_lines(scope_text):
        try:
            wild = split_wildcard(line)
        except ValueError:
            continue
        if wild:
            out.add(wild[0])
    return {d for d in out if not SHARED_ENDING.fullmatch(d)}


def split_line(line):
    """(host or CIDR, port or None, scheme or None) for one cleaned scope line.
    Accepts an IP, CIDR or domain, host:port, and http(s) URLs. A URL path is ignored.
    Raises ValueError with a reason."""
    url = URL_RE.fullmatch(line)
    scheme = None
    if url:
        scheme, host = url.group(1).lower(), url.group(2)
    elif "://" in line:
        raise ValueError("only http and https URLs are accepted")
    else:
        host = line
        head, sep, _ = line.partition("/")      # domain/path is accepted, as before
        if sep and valid_name(head.split(":", 1)[0]):
            host = head
    host, sep, port_text = host.partition(":")
    if not sep:
        return host, None, scheme               # no port: all the web ports are tried
    if not re.fullmatch(r"\d{1,5}", port_text) or not 0 < int(port_text) <= 65535 or "/" in host:
        raise ValueError("bad port")
    port = int(port_text)
    if port in OT_PORTS:
        raise ValueError("OT port; a port on a scope line is sent a web request")
    return host, port, scheme or ("https" if port in TLS_PORTS else "http")


@functools.lru_cache(maxsize=4096)
def resolve_domain(name):
    """Domain -> IPv4 string (first A record), or None if it doesn't resolve."""
    try:
        return socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (socket.gaierror, OSError):
        return None


def _take(lo, hi, seen):
    """The parts of lo..hi not yet in seen, then add lo..hi to it. seen is a sorted list of
    separate (first, last) ranges, so long scope lists stay quick."""
    i = bisect.bisect_left(seen, (lo,))
    if i and seen[i - 1][1] >= lo - 1:       # the range before reaches this one
        i -= 1
    parts, start, first, last, j = [], lo, lo, hi, i
    while j < len(seen) and seen[j][0] <= hi + 1:
        a, b = seen[j]
        if a > start:
            parts.append((start, min(hi, a - 1)))
        start = max(start, b + 1)
        first, last = min(first, a), max(last, b)
        j += 1
    if start <= hi:
        parts.append((start, hi))
    seen[i:j] = [(first, last)]
    return parts


def _parse_scope(scope_text, stats):
    """Yield (first, last, name, port, scheme) for each usable scope line. name is "" for an
    IP or CIDR. port and scheme are None when the line did not give a port."""
    def invalid(text):
        """Note a scope line that could not be read."""
        if stats is not None:
            stats.setdefault("invalid", []).append(text)

    for line in _clean_lines(scope_text):
        try:
            wild = split_wildcard(line)
            if wild:              # never looked up here: this also runs while the scope is typed
                if stats is not None:
                    stats.setdefault("wildcards", []).append(f"*.{wild[0]}")
                continue
            host, port, scheme = split_line(line)
        except ValueError as e:
            invalid(f"{line} ({e})")
            continue
        name = ""
        if valid_name(host):
            name = host.lower()
            host = resolve_domain(name)
            if host is None:
                invalid(f"{name} (does not resolve)")
                continue
        try:
            if "/" in host:
                net = ipaddress.IPv4Network(host, strict=False)
                if net.prefixlen >= 31:
                    lo, hi = int(net.network_address), int(net.broadcast_address)
                else:
                    lo, hi = int(net.network_address) + 1, int(net.broadcast_address) - 1
            else:
                lo = hi = int(ipaddress.IPv4Address(host))
        except ValueError:
            invalid(line)
            continue
        yield lo, hi, name, port, scheme


def iter_hosts(scope_text, excl, stats=None):
    """Yield (ip, sites) with each IPv4 address once, so one worker handles everything on it.

    sites is a tuple of (name, sweep, extra): name is the domain to ask for ("" for the bare
    IP), sweep says whether to try the usual web ports, and extra is a tuple of (port, scheme)
    given on scope lines. Lines that share an address are merged, never overwritten.

    CIDRs skip network/broadcast (except /31, /32). Exclusions apply to the address, after
    names are resolved. A domain is resolved to its first IPv4 address."""
    lines = list(_parse_scope(scope_text, stats))
    single, ranged = {}, []         # address -> {name: [sweep, [(port, scheme)]]}
    for lo, hi, name, port, scheme in lines:
        if lo != hi:
            ranged.append((lo, hi))
            continue
        site = single.setdefault(lo, {}).setdefault(name, [False, []])
        if port is None:
            site[0] = True
        elif (port, scheme) not in site[1]:
            site[1].append((port, scheme))
    seen = []
    for lo, hi, *_ in lines:
        for a, b in _take(lo, hi, seen):
            for n in range(a, b + 1):
                if is_excluded(n, excl):
                    if stats is not None:
                        stats["excluded"] = stats.get("excluded", 0) + 1
                    continue
                sites = {k: [v[0], v[1]] for k, v in single.get(n, {}).items()}
                if any(x <= n <= y for x, y in ranged):     # a CIDR also asks for the bare IP
                    sites.setdefault("", [False, []])[0] = True
                yield (str(ipaddress.IPv4Address(n)),
                       tuple((name, sweep, tuple(extra)) for name, (sweep, extra) in sites.items()))


def iter_targets(scope_text, excl, stats=None):
    """Each target address once."""
    return (ip for ip, _ in iter_hosts(scope_text, excl, stats))


def redirect_destination(url, scope_text, excl, web):
    """(address, "") if a redirect to url may be pictured, or (None, why not).

    The host must be in the scope: a domain written there, an address inside an IP or CIDR
    line, or, where the scope had *.domain, that domain and anything under it. Its address
    must not be excluded, and the port must be one the scan would send a web request to: from
    the web port list, or named on a matching line. Never an OT port."""
    try:
        parts = urllib.parse.urlsplit(url)
        scheme, host, port = parts.scheme, (parts.hostname or "").lower(), parts.port
    except ValueError:
        return None, "it is not a usable address"
    if scheme not in ("http", "https") or not host or parts.username is not None:
        return None, "it is not a plain http or https address"
    if port is None:
        port = 443 if scheme == "https" else 80
    if port in OT_PORTS:
        return None, "it is on an OT port"
    if valid_name(host):
        address, number = resolve_domain(host), None
    else:
        try:
            number = int(ipaddress.IPv4Address(host))
        except ValueError:
            return None, "its host is not in your scope"
        address = host
    listed = port_ok = False
    if number is None and any(host == d or host.endswith("." + d) for d in wildcard_domains(scope_text)):
        listed = True
        port_ok = any(port == p for p, _ in web)
    for lo, hi, name, line_port, _ in _parse_scope(scope_text, None):
        if (name == host) if number is None else (not name and lo <= number <= hi):
            listed = True
            port_ok = port_ok or (port == line_port if line_port is not None
                                  else any(port == p for p, _ in web))
    if not listed:
        return None, "its host is not in your scope"
    if not port_ok:
        return None, f"port {port} is not one this scan tries for that host"
    if address is None:
        return None, "its host does not resolve"
    if is_excluded(int(ipaddress.IPv4Address(address)), excl):
        return None, "its address is excluded"
    return address, ""


def estimate(scope_text, excl_text, cap=5_000_000):
    """How many targets the scope makes after exclusions (counting stops at cap), with any problems."""
    excl = parse_exclusions(excl_text)
    stats = {"excluded": 0}
    count = 0
    capped = False
    for _ in iter_targets(scope_text, excl, stats):
        count += 1
        if count >= cap:
            capped = True
            break
    return {"targets": count, "capped": capped, "excluded": stats.get("excluded", 0),
            "invalid": stats.get("invalid", [])[:20], "bad_exclusions": excl[3][:20],
            "wildcards": list(dict.fromkeys(stats.get("wildcards", [])))}


def parse_ports(text, default, limit=200):
    """'80, 8081 9000-9003' -> [80, 8081, 9000, ...]; blank -> default."""
    if not (text or "").strip():
        return list(default), []
    out, bad = [], []
    for tok in re.split(r"[,\s]+", text.strip()):
        if not tok:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", tok)
        if not m:
            bad.append(tok)
            continue
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (0 < lo <= hi <= 65535) or hi - lo > 1000:
            bad.append(tok)
            continue
        for p in range(lo, hi + 1):
            if p not in out:
                out.append(p)
    return out[:limit], bad


def parse_web_ports(text):
    """'80, 443, 8000/http, 8444/https' -> [(80,'http'), (443,'https'), ...]. https is assumed
    for common TLS ports unless /http is given."""
    if not (text or "").strip():
        return list(WEB), []
    out, bad = [], []
    for tok in re.split(r"[,\s]+", text.strip()):
        if not tok:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:/(https?))?", tok, re.I)
        if not m or not 0 < int(m.group(1)) <= 65535:
            bad.append(tok)
            continue
        port = int(m.group(1))
        scheme = (m.group(2) or ("https" if port in TLS_PORTS else "http")).lower()
        if (port, scheme) not in out:
            out.append((port, scheme))
    return out[:50], bad
