#!/usr/bin/env python3
"""
WebScan: browser-based front end for the scan_all.sh / diff_scans.sh tools.

Runs a small server on 127.0.0.1 only, opens your browser, and does low-impact
checks: plain TCP connects, hosts in parallel, one port at a time per host by
default. It keeps hosts whose web ports answer with a selected HTTP status and
checks only the extra port groups that are turned on. Standard library only.

This file is the local web server. The rest is split into:
  webscan_config   defaults and the list of check groups
  webscan_targets  scope, exclusions and port lists
  webscan_net      TCP and HTTP checks, banner and TLS details
  webscan_job      running a scan
  webscan_results  CSV, reading saved scans, comparison
  webscan_shots    screenshots
  webscan_export   HTML and Excel reports
  webscan_vulns    possible CVEs and ATT&CK codes, from the local database
  webscan_auth     who may control the app
  webscan_cli      scanning from the terminal
"""
import csv
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote

import webscan_auth
import webscan_export
import webscan_import
import webscan_report
import webscan_subdomains
import webscan_resume
import webscan_shots
import webscan_vulns
from webscan_config import APP_NAME, CHECK_GROUPS, COLUMNS, MAX_PER_HOST, SCANS_DIR
from webscan_job import ScanJob, parse_groups
from webscan_net import fetch_banner
from webscan_results import diff_scans, parse_scan_rows, row_key
from webscan_shots import find_shot, shot_dir, shot_path, take_screenshot
from webscan_targets import estimate, parse_web_ports, valid_name

SCANS_DIR.mkdir(parents=True, exist_ok=True)


def parse_codes(v):
    """List of ints (or numeric strings) in 100-599; empty/invalid -> [200]. 200 is always kept."""
    out = {200}
    for x in (v if isinstance(v, list) else []):
        try:
            if 100 <= int(x) <= 599:
                out.add(int(x))
        except (ValueError, TypeError):
            pass
    return sorted(out)


def load_side(spec):
    """Read one side of a comparison: a saved scan from History, or pasted CSV text."""
    if "history" in spec:
        p = (SCANS_DIR / Path(spec["history"]).name)
        return parse_scan_rows(p.read_text(encoding="utf-8", errors="replace"))
    return parse_scan_rows(spec.get("text", ""))


# HTTP server

JOB = None
JOB_LOCK = threading.Lock()
ACCESS = webscan_auth.Access()
PORT = 0
SERVER = None


def history_list():
    """Saved scans, newest first, with their host count and whether they can be resumed."""
    items = []
    for p in sorted(SCANS_DIR.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            with p.open(encoding="utf-8", errors="replace") as f:
                hosts = len({row[0] for row in list(csv.reader(f))[1:] if row})
        except OSError:
            continue
        items.append({"name": p.name, "hosts": hosts, "mtime": int(p.stat().st_mtime),
                      "resumable": webscan_resume.state_path(SCANS_DIR, p.name).is_file()})
    return items


class Handler(BaseHTTPRequestHandler):
    """Serves the WebScan page and its API to this computer only."""
    server_version = "WebScan"

    def log_message(self, *a):
        """Keep the console quiet."""
        pass

    def _host_ok(self):
        """True if the request was addressed to 127.0.0.1 or localhost (blocks DNS rebinding)."""
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _send(self, code, body, ctype="application/json", extra=None):
        """Send a response with security headers and no caching."""
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") or "json" in ctype else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        """Send an object as JSON."""
        self._send(code, json.dumps(obj))

    def _authed(self):
        """True if the request is local and carries this session's token."""
        return self._host_ok() and secrets.compare_digest(self.headers.get("X-Token", "").encode(), ACCESS.token.encode())

    def do_GET(self):
        """The page itself, and the read-only API calls (status, banners, history, reports and exports)."""
        if not self._host_ok():
            return self._send(403, "forbidden", "text/plain")
        u = urlparse(self.path)
        if u.path == "/":
            page = UI_HTML.replace("__GROUPS__", json.dumps(CHECK_GROUPS))
            return self._send(200, page, "text/html")          # holds no secret
        if u.path == "/api/hello":                             # lets a new launch recognise this copy
            m = re.fullmatch(r"nonce=([0-9a-f]{32})", u.query)
            if not m:
                return self._json({"error": "bad request"}, 400)
            return self._json({"proof": webscan_auth.hello_proof(ACCESS.key, self.server.server_address[1], m.group(1))})
        if not self._authed():
            return self._send(403, "forbidden", "text/plain")
        q = dict(p.split("=", 1) for p in u.query.split("&") if "=" in p)
        if u.path == "/api/status":
            with JOB_LOCK:
                job = JOB
            if not job:
                return self._json({"state": "idle"})
            return self._json(job.status(int(q.get("rows", 0)), int(q.get("logs", 0)), int(q.get("misses", 0))))
        if u.path == "/api/banner":
            try:
                ip = str(ipaddress.IPv4Address(q.get("ip", "")))
                port = int(q.get("port", ""))
                scheme = q.get("scheme", "http")
                name = unquote(q.get("name", ""))
                if scheme not in ("http", "https") or not 0 < port < 65536 or (name and not valid_name(name)):
                    raise ValueError
            except ValueError:
                return self._json({"error": "bad target"}, 400)
            return self._json(fetch_banner(ip, port, scheme, name=name))
        if u.path == "/api/shot":
            try:
                ip = str(ipaddress.IPv4Address(q.get("ip", "")))
                port = int(q.get("port", ""))
            except ValueError:
                return self._json({"error": "bad target"}, 400)
            folder = shot_dir(Path(unquote(q.get("scan", ""))).name)
            p = find_shot(folder, ip, port, q.get("scheme", "http"), unquote(q.get("name", "")))
            if not p:
                return self._json({"error": "no screenshot"}, 404)
            return self._send(200, p.read_bytes(), "image/png")
        if u.path == "/api/history":
            return self._json(history_list())
        if u.path == "/api/scan":
            p = SCANS_DIR / Path(unquote(q.get("name", ""))).name
            if not p.is_file():
                return self._json({"error": "not found"}, 404)
            return self._json(parse_scan_rows(p.read_text(encoding="utf-8", errors="replace")))
        if u.path == "/api/export":
            name = Path(unquote(q.get("name", ""))).name
            p = SCANS_DIR / name
            if not p.is_file():
                return self._json({"error": "not found"}, 404)
            rows = sorted(parse_scan_rows(p.read_text(encoding="utf-8", errors="replace")), key=row_key)
            stem = p.stem
            if q.get("fmt") == "xlsx":
                return self._send(200, webscan_export.build_xlsx(rows, COLUMNS),
                                  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                  {"Content-Disposition": f'attachment; filename="{stem}.xlsx"'})
            return self._send(200, webscan_export.build_html_report(name, rows, COLUMNS, shot_dir(name)), "text/html",
                              {"Content-Disposition": f'attachment; filename="{stem}_report.html"'})
        if u.path == "/api/assessment":          # report for leadership or analysts; sends nothing
            name = Path(unquote(q.get("name", ""))).name
            p = SCANS_DIR / name
            audience = q.get("audience", "")
            if audience not in webscan_report.AUDIENCES and audience != "plextrac":
                return self._json({"error": "bad audience"}, 400)
            if not p.is_file():
                return self._json({"error": "not found"}, 404)
            stem = re.sub(r"[^A-Za-z0-9._-]", "_", p.stem)
            rows = parse_scan_rows(p.read_text(encoding="utf-8", errors="replace"))
            if audience == "plextrac":       # UTF-8 with a byte order mark: PlexTrac asks for "CSV UTF-8"
                return self._send(200, ("\ufeff" + webscan_report.plextrac_csv(name, rows)).encode("utf-8"), "text/csv",
                                  {"Content-Disposition": f'attachment; filename="{stem}_plextrac_findings.csv"'})
            page = webscan_report.build(name, rows, audience, dark=q.get("theme") != "light")
            return self._send(200, page, "text/html",
                              {"Content-Disposition": f'attachment; filename="{stem}_{audience}_report.html"'})
        if u.path == "/api/result-findings":     # CVEs beside each result on the Scan page; sends nothing
            name = Path(unquote(q.get("name", ""))).name
            job = JOB
            if job and job.filename == name:       # the file of a running scan can be a little behind
                with job.lock:
                    rows = list(job.rows)
            elif (SCANS_DIR / name).is_file():
                rows = parse_scan_rows((SCANS_DIR / name).read_text(encoding="utf-8", errors="replace"))
            else:
                return self._json({"error": "not found"}, 404)
            return self._json(webscan_vulns.by_result(rows))
        if u.path == "/api/findings":
            name = Path(unquote(q.get("name", ""))).name
            p = SCANS_DIR / name
            if not p.is_file():
                return self._json({"error": "not found"}, 404)
            return self._json(webscan_vulns.analyze(parse_scan_rows(p.read_text(encoding="utf-8", errors="replace"))))
        if u.path == "/api/download":
            name = Path(unquote(q.get("name", ""))).name
            p = SCANS_DIR / name
            if not p.is_file():
                return self._json({"error": "not found"}, 404)
            return self._send(200, p.read_bytes(), "text/csv",
                              {"Content-Disposition": f'attachment; filename="{name}"'})
        self._send(404, "not found", "text/plain")

    def _discard_body(self, limit=65536):
        """Read a refused request's body first. Closing with it unread can make Windows drop
        the connection before the reply arrives. Bounded in size and time."""
        try:
            n = min(max(int(self.headers.get("Content-Length") or 0), 0), limit)
            self.connection.settimeout(2)
            self.rfile.read(n)
        except (ValueError, OSError):
            pass

    def _trade_code(self):
        """The only request allowed without a token: swap a launch code for it."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 < n <= 1024:
                self._discard_body()
                raise ValueError
            code = json.loads(self.rfile.read(n)).get("code")
        except (ValueError, AttributeError):
            return self._json({"error": "bad request"}, 400)
        token = ACCESS.redeem(code, self.server.server_address[1])
        return self._json({"token": token}) if token else self._json({"error": "link expired or already used"}, 403)

    def _export_findings(self, body):
        """The findings table as CSV, Excel or HTML, with the rows and order the page is showing."""
        if not isinstance(body, dict):
            return self._json({"error": "bad request"}, 400)
        name = Path(str(body.get("name", ""))).name
        p = SCANS_DIR / name
        fmt, ids = body.get("fmt"), body.get("ids")
        if fmt not in ("csv", "xlsx", "html") or not (ids is None or
                (isinstance(ids, list) and all(isinstance(i, str) for i in ids))):
            return self._json({"error": "bad request"}, 400)
        if not p.is_file():
            return self._json({"error": "not found"}, 404)
        result = webscan_vulns.analyze(parse_scan_rows(p.read_text(encoding="utf-8", errors="replace")))
        if not result["available"]:
            return self._json({"error": "no vulnerability database"}, 400)
        items = webscan_export.select_findings(result, ids)
        note = str(body.get("note", ""))[:500]
        if fmt == "csv":
            data, ctype, ending = webscan_export.findings_csv(result, items), "text/csv", "_findings.csv"
        elif fmt == "xlsx":
            data = webscan_export.findings_xlsx(result, items, name, note)
            ctype, ending = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "_findings.xlsx"
        else:
            data, ctype, ending = webscan_export.findings_html(result, items, name, note), "text/html", "_findings.html"
        stem = re.sub(r"[^A-Za-z0-9._-]", "_", p.stem)
        return self._send(200, data, ctype, {"Content-Disposition": f'attachment; filename="{stem}{ending}"'})

    def do_POST(self):
        """API calls that start, stop or change something, or need a request body."""
        global JOB
        if self._host_ok() and self.path == "/api/session":
            return self._trade_code()
        if not self._authed():
            self._discard_body()
            return self._send(403, "forbidden", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._json({"error": "bad request"}, 400)
        path = urlparse(self.path).path
        if path == "/api/findings-export":
            return self._export_findings(body)
        if path == "/api/import":      # reads a file the page sends; nothing is scanned
            try:
                result = webscan_import.parse(str(body.get("text", "")).encode("utf-8"))
            except (ValueError, AttributeError) as e:
                return self._json({"error": f"Could not import: {e}"}, 400)
            return self._json({"block": webscan_import.scope_block(result, body.get("name", "file")),
                               "count": len(result["lines"]), "summary": webscan_import.summary(result)})
        if path == "/api/estimate":
            return self._json(estimate(body.get("scope", ""), body.get("exclude", "")))
        if path == "/api/subdomains":    # DNS lookups and, if on, a crt.sh search; no scanning
            return self._json(webscan_subdomains.expand_scope(str(body.get("scope", "")),
                                                              body.get("cert_logs") is not False))
        if path == "/api/start":
            with JOB_LOCK:
                if JOB and JOB.state in ("preparing", "running", "stopping"):
                    return self._json({"error": "A scan is already running."}, 409)
                if estimate(str(body.get("scope", "")), "")["wildcards"]:     # never skipped silently
                    return self._json({"error": "Search for the *. subdomains first, then start the scan."}, 400)
                web, b1 = parse_web_ports(body.get("web_ports", ""))
                groups, b2 = parse_groups(body.get("groups"))
                if b1 or b2:
                    return self._json({"error": "Invalid port(s): " + ", ".join((b1 + b2)[:10])}, 400)
                clamp = lambda v, lo, hi, d: max(lo, min(hi, int(v))) if str(v).lstrip("-").isdigit() else d
                JOB = ScanJob(body.get("scope", ""), body.get("exclude", ""),
                              clamp(body.get("threads"), 1, 500, 40),
                              clamp(body.get("conn_timeout"), 1, 30, 1),
                              clamp(body.get("http_timeout"), 1, 60, 4),
                              body.get("name", ""), parse_codes(body.get("codes")), web, groups,
                              body.get("shots") is True, body.get("all_ports") is True,
                              clamp(body.get("per_host"), 1, MAX_PER_HOST, 1),
                              body.get("greetings") is True, body.get("shot_codes"))
                threading.Thread(target=JOB.run, daemon=True).start()
                return self._json({"ok": True, "filename": JOB.filename})
        if path == "/api/resume":
            with JOB_LOCK:
                if JOB and JOB.state in ("preparing", "running", "stopping"):
                    return self._json({"error": "A scan is already running."}, 409)
                try:
                    JOB = ScanJob.resume(str(body.get("name", "")))
                except (ValueError, OSError) as e:
                    return self._json({"error": str(e)}, 400)
                threading.Thread(target=JOB.run, daemon=True).start()
                return self._json({"ok": True, "filename": JOB.filename})
        if path == "/api/shot-one":   # capture on demand (e.g. host that wasn't shot during the scan)
            try:
                ip = str(ipaddress.IPv4Address(body.get("ip", "")))
                port = int(body.get("port"))
                scheme = body.get("scheme", "http")
                host = str(body.get("name", ""))
                if scheme not in ("http", "https") or not 0 < port < 65536 or (host and not valid_name(host)):
                    raise ValueError
            except (ValueError, TypeError):
                return self._json({"error": "bad target"}, 400)
            name = Path(body.get("scan", "")).name
            if not name:
                return self._json({"error": "no scan"}, 400)
            out = shot_path(shot_dir(name), ip, port, scheme, host)
            ok = take_screenshot(f"{scheme}://{host or ip}:{port}/", out, ip=ip)
            return self._json({"ok": ok, "browser": bool(webscan_shots.BROWSER), "error": webscan_shots.explain(webscan_shots.LAST_SHOT_ERROR.get(str(out), ""))})
        if path == "/api/stop":
            with JOB_LOCK:
                if JOB:
                    JOB.stop.set()
            return self._json({"ok": True})
        if path == "/api/diff":
            try:
                return self._json(diff_scans(load_side(body["old"]), load_side(body["new"])))
            except (KeyError, OSError) as e:
                return self._json({"error": f"Could not read scan: {e}"}, 400)
        if path == "/api/delete":
            p = SCANS_DIR / Path(body.get("name", "")).name
            if p.is_file() and p.suffix == ".csv":
                p.unlink()
                webscan_resume.state_path(SCANS_DIR, p.name).unlink(missing_ok=True)
                import shutil
                shutil.rmtree(shot_dir(p.name), ignore_errors=True)
            return self._json({"ok": True})
        if path == "/api/open-folder":
            if hasattr(os, "startfile"):
                os.startfile(str(SCANS_DIR))  # noqa
            return self._json({"ok": True, "path": str(SCANS_DIR)})
        if path == "/api/quit":
            self._json({"ok": True})
            threading.Thread(target=SERVER.shutdown, daemon=True).start()
            return
        self._send(404, "not found", "text/plain")


class Server(ThreadingHTTPServer):
    """WebScan's web server, one thread per request."""
    # Windows would otherwise let a second program bind a port that is already in use
    allow_reuse_address = os.name != "nt"


def reopen(running):
    """Open (or print) a fresh link to the copy that is already running."""
    port, key = running
    if "--no-browser" in sys.argv:
        print("WebScan is already running. Open this link within 10 minutes (it works once):")
        print(webscan_auth.launch_url(key, port, webscan_auth.PRINT_TTL))
    else:
        webbrowser.open(webscan_auth.launch_url(key, port, webscan_auth.OPEN_TTL))


def bind():
    """A server on port 8765 (or any free port), or None if another launch just took over."""
    try:
        return Server(("127.0.0.1", 8765), Handler)
    except OSError:
        time.sleep(1.5)                  # two quick clicks: give the first copy time to register
        running = webscan_auth.find_running()
        if running:
            reopen(running)
            return None
        return Server(("127.0.0.1", 0), Handler)


def main():
    """Start WebScan (or reopen the copy already running), print the link and serve until Quit."""
    global SERVER, PORT
    # Clicking the shortcut again reopens the running copy instead of starting a hidden second one
    running = webscan_auth.find_running()
    if running:
        return reopen(running)
    SERVER = bind()
    if SERVER is None:
        return
    PORT = SERVER.server_address[1]
    webscan_auth.write_instance(PORT, ACCESS.key)
    print(f"{APP_NAME} is running on 127.0.0.1:{PORT}")
    print(f"Scans are saved in {SCANS_DIR}")
    print("To open it, use this link within 10 minutes (it works once):")
    print(webscan_auth.launch_url(ACCESS.key, PORT, webscan_auth.PRINT_TTL))
    print("For a new link, run this again. Press Ctrl+C to quit.", flush=True)
    if "--no-browser" not in sys.argv:
        url = webscan_auth.launch_url(ACCESS.key, PORT, webscan_auth.OPEN_TTL)
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        SERVER.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        webscan_auth.remove_instance(ACCESS.key)
        if JOB:
            JOB.stop.set()
            time.sleep(0.5)


def _load_ui():
    """Read ui.html from beside this file, or from inside the built program."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    return (base / "ui.html").read_text(encoding="utf-8")


UI_HTML = _load_ui()

if __name__ == "__main__":
    main()
