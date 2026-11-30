"""Scope, exclusion and port-list parsing."""
import functools
import ipaddress
import re
import socket

from webscan_config import TLS_PORTS, WEB


def _clean_lines(text):
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0]
        line = re.sub(r"\s+", "", line)
        if line:
            yield line


def parse_exclusions(text):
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
    octets, ips, ranges, _ = excl
    if (n & 255) in octets or n in ips:
        return True
    for lo, hi in ranges:
        if lo <= n <= hi:
            return True
    return False


HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")
HOSTNAMES = {}   # resolved ip -> domain, for Host header, SNI and log messages


@functools.lru_cache(maxsize=512)
def resolve_domain(name):
    """Domain -> IPv4 string (first A record), or None if it doesn't resolve."""
    try:
        return socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (socket.gaierror, OSError):
        return None


def _new_parts(lo, hi, seen):
    """The parts of lo..hi not covered by any (a, b) range in seen."""
    parts = [(lo, hi)]
    for a, b in seen:
        parts = [piece for x, y in parts
                 for piece in ((x, min(y, a - 1)), (max(x, b + 1), y)) if piece[0] <= piece[1]]
    return parts


def iter_targets(scope_text, excl, stats=None):
    """Yield each IPv4 address string once. Mirrors scan_all.sh: CIDRs skip network/broadcast
    (except /31, /32); exclusions apply after expansion. Domain names (optionally with
    http(s):// and a path) are resolved to their IPv4 address. Repeated or overlapping scope
    lines do not scan an address twice."""
    seen = []
    for line in _clean_lines(scope_text):
        host = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", line).split("/", 1)[0].split(":", 1)[0]
        if HOST_RE.match(host) and not re.fullmatch(r"[\d.]+", host):
            ip = resolve_domain(host.lower())
            if ip is None:
                if stats is not None:
                    stats.setdefault("invalid", []).append(f"{host} (does not resolve)")
                continue
            HOSTNAMES[ip] = host.lower()
            line = ip
        try:
            if "/" in line:
                net = ipaddress.IPv4Network(line, strict=False)
                if net.prefixlen >= 31:
                    lo, hi = int(net.network_address), int(net.broadcast_address)
                else:
                    lo, hi = int(net.network_address) + 1, int(net.broadcast_address) - 1
            else:
                lo = hi = int(ipaddress.IPv4Address(line))
        except ValueError:
            if stats is not None:
                stats.setdefault("invalid", []).append(line)
            continue
        parts = _new_parts(lo, hi, seen)
        seen.append((lo, hi))
        for a, b in parts:
            for n in range(a, b + 1):
                if is_excluded(n, excl):
                    if stats is not None:
                        stats["excluded"] = stats.get("excluded", 0) + 1
                    continue
                yield str(ipaddress.IPv4Address(n))


def estimate(scope_text, excl_text, cap=5_000_000):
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
            "invalid": stats.get("invalid", [])[:20], "bad_exclusions": excl[3][:20]}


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
