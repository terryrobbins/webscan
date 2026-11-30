"""Headless Chrome / Edge screenshots."""
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

from webscan_config import SCANS_DIR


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
    return SCANS_DIR / (Path(scan_filename).stem + "_shots")


def shot_path(folder, ip, port, scheme="http"):
    """https gets its own name, so both schemes on one port keep their own picture."""
    return Path(folder) / f"{ip}_{port}{'_https' if scheme == 'https' else ''}.png"


def find_shot(folder, ip, port, scheme="http"):
    """Existing screenshot or None. Older scans saved https pictures without the suffix."""
    p = shot_path(folder, ip, port, scheme)
    if not p.is_file() and scheme == "https":
        p = shot_path(folder, ip, port)
    return p if p.is_file() else None


def take_screenshot(url, out_path, timeout=25):
    """Headless Chrome/Edge screenshot of url -> out_path (PNG). Returns True on success."""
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
    return out_path.is_file() and out_path.stat().st_size > 0
