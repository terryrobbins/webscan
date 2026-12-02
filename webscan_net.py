"""Network checks: TCP connects, one HTTP GET per web port, and the on-demand banner."""
import hashlib
import html
import http.client
import os
import re
import socket
import ssl
import tempfile
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from webscan_categories import categorize
from webscan_config import GREETING_WAIT, WEB

TITLE_RE = re.compile(rb"<title[^>]*>([^<]*)", re.I)

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
try:
    CTX.set_ciphers("DEFAULT:@SECLEVEL=0")  # embedded devices often use old TLS
except ssl.SSLError:
    pass
CTX.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED


def tcp_open(ip, port, timeout):
    """True if a TCP connection to the port succeeds within the timeout."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def clean_greeting(data):
    """First line of what a service sent, made safe to store and display."""
    lines = data.decode("utf-8", "replace").strip().splitlines()
    return "".join(c for c in lines[0] if c.isprintable() and c != "|").strip()[:120] if lines else ""


def read_greeting(ip, port, timeout, wait=GREETING_WAIT):
    """(is_open, greeting). Connects once and only listens; nothing is sent."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return False, ""
    with sock:
        try:
            sock.settimeout(wait)
            return True, clean_greeting(sock.recv(256))
        except OSError:             # silent service: it waits for the client to speak first
            return True, ""


def _connect_reason(e):
    """A plain reason why a connection failed."""
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "no connection within the connect timeout (closed, filtered, offline or slow)"
    return f"could not connect: {e.strerror or e}"


def redirect_target(status, location, base):
    """Where a 3xx reply points, as a full address, made safe to store and display. "" if the
    reply is not a redirect. It is only reported: WebScan never follows it."""
    if not 300 <= status <= 399 or not location:
        return ""
    location = "".join(c for c in location if c.isprintable()).strip()
    try:
        location = urllib.parse.urljoin(base, location)
    except ValueError:              # not a usable address: show it as it was sent
        pass
    return location[:500]


def probe_web(ip, port, scheme, conn_to, http_to, codes=(200,), name=""):
    """One connection per web port. Returns (is_open, result, reason). result is
    (status, title, server, category, redirect) when the port answers with a selected code; otherwise it is
    None and reason says why."""
    try:
        sock = socket.create_connection((ip, port), timeout=conn_to)
    except OSError as e:
        return False, None, _connect_reason(e)
    conn = None
    handshaking = False
    try:
        sock.settimeout(http_to)
        # Domain targets: use the name so Host header + TLS SNI are sent (shared hosts/CDNs need it)
        name = name or ip
        if scheme == "https":
            handshaking = True
            sock = CTX.wrap_socket(sock, server_hostname=name)
            handshaking = False
            conn = http.client.HTTPSConnection(name, port, context=CTX)
        else:
            conn = http.client.HTTPConnection(name, port)
        conn.sock = sock
        conn.request("GET", "/", headers={"User-Agent": "WebScan", "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        if codes and resp.status not in codes:
            return True, None, f"answered with status {resp.status}, which is not selected"
        server = resp.getheader("Server", "") or ""
        try:
            body = resp.read(65536)
        except Exception:
            body = b""
        m = TITLE_RE.search(body)
        title = ""
        if m:
            title = html.unescape(m.group(1).decode("utf-8", "replace"))
            title = re.sub(r"\s+", " ", title).strip()
        realm = resp.getheader("WWW-Authenticate", "") or ""
        category = categorize(title, server, realm, body, resp.status)
        base = f"{scheme}://{name}" + ("" if port == {"http": 80, "https": 443}.get(scheme) else f":{port}") + "/"
        redirect = redirect_target(resp.status, resp.getheader("Location", ""), base)
        return True, (resp.status, title, server.strip(), category, redirect), ""
    except (socket.timeout, TimeoutError):
        what = "TLS handshake" if handshaking else "reply"
        return True, None, f"port open, but no {what} within the HTTP timeout"
    except Exception as e:
        if handshaking:
            return True, None, "port open, but the TLS handshake failed (it may be plain HTTP or not a web service)"
        hint = " (it may need HTTPS)" if scheme == "http" else ""
        if isinstance(e, http.client.RemoteDisconnected) or isinstance(e, ConnectionError):
            return True, None, "port open, but it closed the connection without an HTTP reply" + hint
        if isinstance(e, http.client.HTTPException):
            return True, None, "port open, but the reply was not valid HTTP" + hint
        return True, None, f"port open, but the request failed: {type(e).__name__}"
    finally:
        if conn:
            conn.close()
        sock.close()


def check_ports(ip, ports, timeout, per_host=1, listen=()):
    """({port: is_open}, {port: greeting}). per_host is how many connections may run at once
    against this host. Ports in listen are also given a moment to send a greeting."""
    def one(p):
        """Check one port: read its greeting if greetings are on for it, otherwise just connect."""
        return read_greeting(ip, p, timeout) if p in listen else (tcp_open(ip, p, timeout), "")

    if per_host <= 1 or len(ports) <= 1:
        results = [one(p) for p in ports]
    else:
        with ThreadPoolExecutor(max_workers=min(per_host, len(ports))) as pool:
            results = list(pool.map(one, ports))
    return ({p: r[0] for p, r in zip(ports, results)},
            {p: r[1] for p, r in zip(ports, results) if r[1]})


BY_IP = (("", True, ()),)     # the plain case: one address, no name, the usual web ports


def scan_host(ip, conn_to, http_to, stop, codes=(200,), web=WEB, groups=None, all_ports=False, per_host=1,
              greetings=False, on_miss=None, sites=BY_IP):
    """Return the rows for one address.

    sites is as iter_hosts gives it. For each name, the usual web ports give at most one row
    (or one per responding port if all_ports), and each port named on a scope line gives its
    own row if it answers. The extra port checks run once for the address, however many
    names it has, and their results are copied to each of its rows.

    groups maps a check-group id to its port list; no other extra ports are contacted.
    on_miss(ip, port, scheme, reason, is_open, name) is told about web ports that gave no result.
    greetings listens on open group ports, except any port in the OT group.
    If stop is set, no further web ports are probed, but a host that already has a result
    still gets all of its port checks, so a saved row is never half checked."""
    groups = groups or {}
    hits, known = [], {}

    def probe(name, port, scheme):
        """Try one web port, remember whether it was open, and report a miss if it gave no result."""
        is_open, res, reason = probe_web(ip, port, scheme, conn_to, http_to, codes, name)
        known[port] = known.get(port, False) or is_open
        if res is None:
            if on_miss:
                on_miss(ip, port, scheme, reason, is_open, name)
            return None
        return (name, port, scheme) + res       # name, port, scheme, status, title, server, category, redirect

    for name, sweep, extra in sites:
        for port, scheme in extra:
            if stop.is_set():
                break
            hit = probe(name, port, scheme)
            if hit:
                hits.append(hit)
        if not sweep:
            continue
        found = fallback = None
        for port, scheme in web:
            if stop.is_set():
                if not all_ports and not found:
                    fallback = None             # the sweep was not finished, so it has no best answer
                break                           # keep what was already found
            if (port, scheme) in extra:
                continue                        # already asked
            hit = probe(name, port, scheme)
            if not hit:
                continue
            if all_ports:
                hits.append(hit)
            elif hit[3] == 200:
                found = hit
                break
            elif fallback is None:              # first non-200 responder, used only if no port gives 200
                fallback = hit
        if found or fallback:
            hits.append(found or fallback)
    if not hits:
        return []
    # Each port is checked at most once, even if it is in several groups or was a web port.
    todo = list(dict.fromkeys(p for ports in groups.values() for p in ports if p not in known))
    listen = set(todo) - set(groups.get("ot", ())) if greetings else set()
    checked_now, greeted = check_ports(ip, todo, conn_to, per_host, listen)
    known.update(checked_now)
    opened = {g: [p for p in ports if known.get(p)] for g, ports in groups.items()}
    extras = {f"{g}_ports": " ".join(map(str, v)) for g, v in opened.items()}
    extras["greetings"] = " | ".join(f"{p}: {greeted[p]}" for p in sorted(greeted))
    checked = " ".join(groups) or "none"
    return [{"ip": ip, "port": port, "url": f"{scheme}://{name or ip}:{port}", "status": status,
             "title": title, "server": server, "ot_ports": "", "common_ports": "", **extras,
             "ot_count": len(opened["ot"]) if "ot" in opened else "", "checked": checked, "name": name,
             "category": category, "redirect": redirect}
            for name, port, scheme, status, title, server, category, redirect in hits]


# banner (on-demand, like curl -skI)

def tls_info(ip, port, timeout, name=""):
    """The TLS version, cipher and certificate details of an HTTPS port."""
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            with CTX.wrap_socket(s, server_hostname=name or None) as ss:
                der = ss.getpeercert(binary_form=True)
                info["version"] = ss.version()
                c = ss.cipher()
                info["cipher"] = c[0] if c else ""
        if der:
            info["sha256"] = hashlib.sha256(der).hexdigest()
            try:  # decode subject/issuer/dates without third-party libs
                with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
                    f.write(ssl.DER_cert_to_PEM_cert(der))
                try:
                    d = ssl._ssl._test_decode_cert(f.name)
                finally:
                    os.unlink(f.name)
                flat = lambda t: ", ".join("=".join(x) for rdn in t for x in rdn)
                info.update(subject=flat(d.get("subject", ())), issuer=flat(d.get("issuer", ())),
                            not_before=d.get("notBefore", ""), not_after=d.get("notAfter", ""),
                            san=[v for _, v in d.get("subjectAltName", ())])
            except Exception:
                pass
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
    return info


def fetch_banner(ip, port, scheme, timeout=6, name=""):
    """The full response to one GET /: status, headers, start of the body and TLS details."""
    host = name or ip
    out = {"url": f"{scheme}://{host}:{port}/", "status": None, "reason": "", "version": "",
           "headers": [], "body": "", "tls": None, "error": None}
    try:
        if scheme == "https":
            out["tls"] = tls_info(ip, port, timeout, name)
        # Connect to the scanned address ourselves. Looking the name up again could reach a
        # different machine, including an excluded one.
        sock = socket.create_connection((ip, port), timeout=timeout)
        if scheme == "https":
            try:
                sock = CTX.wrap_socket(sock, server_hostname=host)
            except Exception:
                sock.close()
                raise
            conn = http.client.HTTPSConnection(host, port, context=CTX)
        else:
            conn = http.client.HTTPConnection(host, port)
        conn.sock = sock
        conn.request("GET", "/", headers={"User-Agent": "WebScan", "Accept": "*/*", "Connection": "close"})
        r = conn.getresponse()
        out["status"], out["reason"] = r.status, r.reason
        out["version"] = {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(r.version, "HTTP")
        out["headers"] = [[k, v] for k, v in r.getheaders()]
        out["body"] = r.read(2048).decode("utf-8", "replace")
        conn.close()
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out
