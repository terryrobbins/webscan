"""Network checks: TCP connects, one HTTP GET per web port, and the on-demand banner."""
import hashlib
import html
import http.client
import os
import re
import socket
import ssl
import tempfile
from concurrent.futures import ThreadPoolExecutor

from webscan_config import GREETING_WAIT, WEB
from webscan_targets import HOSTNAMES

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
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "no connection within the connect timeout (closed, filtered, offline or slow)"
    return f"could not connect: {e.strerror or e}"


def probe_web(ip, port, scheme, conn_to, http_to, codes=(200,)):
    """One connection per web port. Returns (is_open, result, reason). result is
    (status, title, server) when the port answers with a selected code; otherwise it is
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
        name = HOSTNAMES.get(ip, ip)
        if scheme == "https":
            handshaking = True
            sock = CTX.wrap_socket(sock, server_hostname=name)
            handshaking = False
            conn = http.client.HTTPSConnection(name, port, context=CTX)
        else:
            conn = http.client.HTTPConnection(name, port)
        conn.sock = sock
        conn.request("GET", "/", headers={"User-Agent": "WebScan/1.0", "Accept": "*/*", "Connection": "close"})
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
        return True, (resp.status, title, server.strip()), ""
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
        return read_greeting(ip, p, timeout) if p in listen else (tcp_open(ip, p, timeout), "")

    if per_host <= 1 or len(ports) <= 1:
        results = [one(p) for p in ports]
    else:
        with ThreadPoolExecutor(max_workers=min(per_host, len(ports))) as pool:
            results = list(pool.map(one, ports))
    return ({p: r[0] for p, r in zip(ports, results)},
            {p: r[1] for p, r in zip(ports, results) if r[1]})


def scan_host(ip, conn_to, http_to, stop, codes=(200,), web=WEB, groups=None, all_ports=False, per_host=1,
              greetings=False, on_miss=None):
    """Return a list of rows: at most one, or one per responding web port if all_ports.

    groups maps a check-group id to its port list; no other extra ports are contacted.
    on_miss(ip, port, scheme, reason, is_open) is told about web ports that gave no result.
    greetings listens on open group ports, except any port in the OT group.
    If stop is set, no further web ports are probed, but a host that already has a result
    still gets all of its port checks, so a saved row is never half checked."""
    groups = groups or {}
    hits, found, fallback, known = [], None, None, {}
    for port, scheme in web:
        if stop.is_set():
            if not all_ports and not found:
                return []
            break                                # keep what was already found
        is_open, res, reason = probe_web(ip, port, scheme, conn_to, http_to, codes)
        known[port] = known.get(port, False) or is_open
        if res is None:
            if on_miss:
                on_miss(ip, port, scheme, reason, is_open)
            continue
        cand = (port, scheme) + res              # port, scheme, status, title, server
        if all_ports:
            hits.append(cand)
            continue
        if res[0] == 200:
            found = cand
            break
        if fallback is None:                     # first non-200 responder, used only if no port gives 200
            fallback = cand
    if not all_ports:
        hits = [found or fallback] if (found or fallback) else []
    if not hits:
        return []
    # Each port is contacted at most once, even if it is in several groups or was a web port.
    todo = list(dict.fromkeys(p for ports in groups.values() for p in ports if p not in known))
    listen = set(todo) - set(groups.get("ot", ())) if greetings else set()
    checked_now, greeted = check_ports(ip, todo, conn_to, per_host, listen)
    known.update(checked_now)
    opened = {g: [p for p in ports if known.get(p)] for g, ports in groups.items()}
    extra = {f"{g}_ports": " ".join(map(str, v)) for g, v in opened.items()}
    extra["greetings"] = " | ".join(f"{p}: {greeted[p]}" for p in sorted(greeted))
    checked = " ".join(groups) or "none"
    return [{"ip": ip, "port": port, "url": f"{scheme}://{ip}:{port}", "status": status,
             "title": title, "server": server, "ot_ports": "", "common_ports": "", **extra,
             "ot_count": len(opened["ot"]) if "ot" in opened else "", "checked": checked}
            for port, scheme, status, title, server in hits]


# ───────────────────────── banner (on-demand, like curl -skI) ─────────────────────────

def tls_info(ip, port, timeout):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            with CTX.wrap_socket(s) as ss:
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


def fetch_banner(ip, port, scheme, timeout=6):
    out = {"url": f"{scheme}://{ip}:{port}/", "status": None, "reason": "", "version": "",
           "headers": [], "body": "", "tls": None, "error": None}
    try:
        if scheme == "https":
            out["tls"] = tls_info(ip, port, timeout)
            conn = http.client.HTTPSConnection(HOSTNAMES.get(ip, ip), port, timeout=timeout, context=CTX)
        else:
            conn = http.client.HTTPConnection(HOSTNAMES.get(ip, ip), port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "WebScan/1.0", "Accept": "*/*", "Connection": "close"})
        r = conn.getresponse()
        out["status"], out["reason"] = r.status, r.reason
        out["version"] = {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(r.version, "HTTP")
        out["headers"] = [[k, v] for k, v in r.getheaders()]
        out["body"] = r.read(2048).decode("utf-8", "replace")
        conn.close()
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out
