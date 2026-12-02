"""Headless Chrome / Edge screenshots."""
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlparse

from webscan_config import SCANS_DIR, SHOT_CODES


def parse_shot_codes(values):
    """The codes that can be pictured, from a list of numbers. 200 alone if none are usable."""
    got = set()
    for v in values if isinstance(values, (list, tuple)) else []:
        if str(v).isdigit() and int(v) in SHOT_CODES:
            got.add(int(v))
    return tuple(sorted(got)) or (200,)


def explain(error):
    """A capture error in words."""
    if error == "net::ERR_NAME_NOT_RESOLVED":
        return f"{error} (the name did not resolve, or the page led to another host, which is blocked)"
    if error == "net::ERR_INVALID_AUTH_CREDENTIALS":
        return ("the server asks for a browser sign-in box, so there is no page to picture "
                "(WebScan sends no credentials)")
    return error


def find_browser():
    """Locate an installed Chrome / Edge / Chromium for headless screenshots."""
    cands = []
    for var in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        base = os.environ.get(var)
        if base:
            cands += [Path(base) / "Google/Chrome/Application/chrome.exe",
                      Path(base) / "Microsoft/Edge/Application/msedge.exe",
                      Path(base) / "Chromium/Application/chrome.exe"]
    for c in cands:
        if c.is_file():
            return str(c)
    for n in ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge"):
        w = shutil.which(n)
        if w:
            return w
    return None


BROWSER = find_browser()
LAST_SHOT_ERROR = {}
SHOT_SLOTS = threading.Semaphore(4)  # browsers are heavy; cap concurrent captures


def shot_dir(scan_filename):
    """The folder for a scan's screenshots."""
    return SCANS_DIR / (Path(scan_filename).stem + "_shots")


def _name_part(name):
    """A domain as part of a file name. Long or odd ones are shortened and made unique by a hash."""
    if not name:
        return ""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    if safe != name or len(safe) > 60:
        safe = f"{safe[:40]}-{hashlib.sha256(name.encode()).hexdigest()[:12]}"
    return f"_{safe}"


def shot_path(folder, ip, port, scheme="http", name=""):
    """https and each domain get their own file, so no result overwrites another's picture."""
    return Path(folder) / f"{ip}_{port}{'_https' if scheme == 'https' else ''}{_name_part(name)}.png"


def find_shot(folder, ip, port, scheme="http", name=""):
    """Existing screenshot or None. Older scans saved https pictures without the suffix."""
    p = shot_path(folder, ip, port, scheme, name)
    if not p.is_file() and scheme == "https" and not name:
        p = shot_path(folder, ip, port)
    return p if p.is_file() else None


def take_screenshot(url, out_path, timeout=25, ip="", only_host=False):
    """Headless Chrome/Edge screenshot of url -> out_path (PNG). Returns True on success.
    If the URL uses a domain, ip keeps the browser on the scanned address for that domain.
    only_host stops the browser reaching any other host, for pages a redirect led to."""
    if not BROWSER:
        return False
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    prof = tempfile.mkdtemp(prefix="webscan_prof_")
    cmd = [BROWSER, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--ignore-certificate-errors",
           "--no-first-run", "--disable-extensions", "--mute-audio", f"--user-data-dir={prof}",
           # keep the browser's own services quiet; the page being pictured can still load what it links to
           "--disable-background-networking", "--disable-component-update", "--disable-sync",
           "--disable-default-apps", "--disable-domain-reliability", "--no-pings",
           "--window-size=1280,800", "--virtual-time-budget=6000", f"--screenshot={out_path}", url]
    host = urlparse(url).hostname or ""
    rules = [f"MAP {host} {ip}"] if ip and host and host != ip else []
    if only_host and host:
        # the first matching rule wins, so the page's own host keeps working
        rules += ["MAP * ~NOTFOUND"] if rules else ["MAP * ~NOTFOUND", f"EXCLUDE {host}"]
        cmd.insert(-1, "--no-proxy-server")          # a proxy would look names up itself
        out_path.unlink(missing_ok=True)
    if rules:
        cmd.insert(-1, "--host-resolver-rules=" + ", ".join(rules))
    try:
        with SHOT_SLOTS:
            r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            m = re.search(r"Page load failed: (net::\w+)", r.stderr.decode("utf-8", "replace"))
            LAST_SHOT_ERROR[str(out_path)] = m.group(1) if m else ""
    except subprocess.TimeoutExpired:
        LAST_SHOT_ERROR[str(out_path)] = "timed out"
    except Exception as e:
        LAST_SHOT_ERROR[str(out_path)] = str(e)
    finally:
        shutil.rmtree(prof, ignore_errors=True)
    if only_host and LAST_SHOT_ERROR.get(str(out_path)):
        out_path.unlink(missing_ok=True)             # a browser error page is not a picture of the site
    return out_path.is_file() and out_path.stat().st_size > 0
