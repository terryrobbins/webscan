"""WebScan Demo: one launch starts harmless test services on this computer, opens WebScan
with everything filled in, and runs the scan.

It reuses WebScan unchanged, with these differences:
  - it can only scan this computer (127.x addresses)
  - scans and settings are kept apart from the real app (WebScanDemo folder, own port)
"""
import json
import socket
import sys
import threading
from pathlib import Path

if not getattr(sys, "frozen", False):
    # run from source: find the WebScan modules and decoys.py from any folder.
    # The repo keeps the modules at its root; the share keeps them in WebScan/.
    _root = Path(__file__).resolve().parent.parent
    for _folder in (_root, _root / "WebScan", _root / "testservers_vuln"):
        if _folder.is_dir() and str(_folder) not in sys.path:
            sys.path.insert(0, str(_folder))

import webscan_config  # noqa: E402

# keep demo files away from the real ones; this must happen before the other modules are imported
webscan_config.DATA_DIR = webscan_config.Path.home() / "WebScanDemo"
webscan_config.SCANS_DIR = webscan_config.DATA_DIR / "scans"

import decoys                # noqa: E402
import webscan_app as app    # noqa: E402
import webscan_auth          # noqa: E402
import webscan_import        # noqa: E402
import webscan_job           # noqa: E402
import webscan_subdomains    # noqa: E402

DEMO_PORT = 18765            # not the real app's port, so the browser keeps separate settings
OFFSETS = range(0, 1000, 100)
SETTINGS_FILE = webscan_config.DATA_DIR / "demo_ports.json"


def start_decoys():
    """Start every decoy on the first free set of ports. Ports in use are left alone.
    Returns (web ports, greeting ports)."""
    for offset in OFFSETS:
        opened, threads = [], []
        try:
            for port, banner in decoys.WEB.items():
                server = decoys.Server(("127.0.0.1", port + offset),
                                       decoys.handler(banner, decoys.PAGES.get(port, decoys.PLAIN_PAGE),
                                                      decoys.STATUS.get(port, 200)))
                opened.append(server.server_close)
                threads.append(threading.Thread(target=server.serve_forever, daemon=True))
            for port, line in decoys.GREET.items():
                sock = socket.socket()
                opened.append(sock.close)
                sock.bind(("127.0.0.1", port + offset))
                sock.listen(16)
                threads.append(threading.Thread(target=decoys.greeter, args=(sock, line), daemon=True))
        except OSError:
            for close in opened:
                close()
            continue
        for t in threads:
            t.start()
        return [p + offset for p in decoys.WEB], [p + offset for p in decoys.GREET]
    raise OSError("No free set of ports was found for the demo services. Nothing was stopped or changed.")


# only this computer, whatever is typed or sent

def is_local(ip):
    """True if the address is on this computer (127.x)."""
    return str(ip).startswith("127.")


_scan_host, _fetch_banner, _screenshot = webscan_job.scan_host, app.fetch_banner, app.take_screenshot


def local_scan_host(ip, *args, **kwargs):
    """Scan a host like WebScan does, but refuse any address that is not on this computer."""
    if not is_local(ip):
        raise ValueError("the demo only scans this computer")
    return _scan_host(ip, *args, **kwargs)


def local_fetch_banner(ip, *args, **kwargs):
    """Fetch a banner like WebScan does, but only from this computer."""
    if not is_local(ip):
        return {"error": "The demo only contacts this computer.", "headers": [], "body": "", "tls": None}
    return _fetch_banner(ip, *args, **kwargs)


def local_screenshot(url, *args, **kwargs):
    """Take a screenshot like WebScan does, but only of pages on this computer."""
    return url.split("//", 1)[-1].startswith("127.") and _screenshot(url, *args, **kwargs)


_parse, _summary = webscan_import.parse, webscan_import.summary


def local_parse(data):
    """Import as usual, but keep only lines for this computer."""
    result = _parse(data)
    lines = [line for line in result["lines"] if is_local(line.split("//")[-1])]
    web = [line for line in lines if "//" in line]
    return dict(result, lines=lines, web_ports=len(web), bare_hosts=len(lines) - len(web),
                web_hosts=len({line.split("//")[1].rsplit(":", 1)[0] for line in web}),
                not_local=len(result["lines"]) - len(lines))


def local_summary(result):
    """WebScan's import summary, plus how many lines the demo left out for other computers."""
    left = result.get("not_local", 0)
    return _summary(result) + (f" The demo left out {left} line(s) for other computers." if left else "")


def local_expand_scope(scope_text, cert_logs=True):
    """Stand-in for the subdomain search: the demo never looks names up, so the scope is returned as it is."""
    return {"scope": scope_text, "count": 0, "notes": ["The demo does not search for subdomains."]}


# the page: fill everything in, and start the scan when opened from a fresh link

BEFORE = """<script>
const DEMO=__DEMO__;
const demoFresh=location.hash.startsWith("#launch=");
if(demoFresh){
  const off={on:false,ports:""};
  const save=(k,v)=>localStorage.setItem("webscan_"+k,v);
  save("scope","127.0.0.1"); save("excl",""); save("pweb",DEMO.web); save("allports","1"); save("codes","[200,403]");
  save("settings",JSON.stringify({shots:true,shot_codes:[200,403],greetings:true,per_host:1,
    groups:{common:off,ot:off,remote:off,database:off,custom:{on:true,ports:DEMO.greet}}}));
}
</script>
"""

AFTER = """<script>
(()=>{
  const bar=document.createElement("div");
  bar.id="demoBar";
  bar.textContent="DEMO: scans fake services on this computer only. Nothing here is actually vulnerable.";
  bar.style.cssText="padding:8px 16px;text-align:center;font-weight:700;background:#ffcc33;color:#111";
  document.querySelector("header").after(bar);
  const scope=document.querySelector("#scope"); scope.readOnly=true; scope.title="The demo only scans this computer";
  document.querySelector("#loadScope").hidden=true;
  scope.addEventListener("drop",e=>{e.preventDefault();e.stopImmediatePropagation()},true);
  if(!demoFresh)return;
  let tries=0;
  const timer=setInterval(()=>{
    if(++tries>100)return clearInterval(timer);
    if(TOKEN&&estOK&&(!lastState||lastState==="idle")){
      clearInterval(timer);
      api("/api/status?rows=0&logs=0").then(s=>{if(s.state==="idle")document.querySelector("#go").click()});
    }
  },300);
})();
</script>
</body>"""


def prepare_page(page, web, greet):
    """Add the demo's settings and scripts to WebScan's page. Stops if the page no longer has the expected marker."""
    demo = json.dumps({"web": ",".join(map(str, web)), "greet": ",".join(map(str, greet))})
    marker = '<script>\nlet TOKEN="";'
    if page.count(marker) != 1 or page.count("</body>") != 1:
        raise RuntimeError("the WebScan page has changed; update the demo")
    return page.replace(marker, BEFORE.replace("__DEMO__", demo) + marker).replace("</body>", AFTER)


def bind_demo():
    """Open the demo's server on its usual port, or on any free port if that one is taken."""
    try:
        return app.Server(("127.0.0.1", DEMO_PORT), app.Handler)
    except OSError:
        return app.Server(("127.0.0.1", 0), app.Handler)


def main():
    """Start the decoys, limit WebScan to this computer, and run it as WebScan Demo until Quit."""
    running = webscan_auth.find_running()
    if running:                      # second double-click: reopen the demo that is already running
        return app.reopen(running)
    web, greet = start_decoys()
    webscan_config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps({"web": web, "greet": greet}))
    webscan_job.scan_host = local_scan_host
    app.fetch_banner = local_fetch_banner
    app.take_screenshot = local_screenshot
    webscan_import.parse, webscan_import.summary = local_parse, local_summary
    webscan_job.shots_mod.take_screenshot = local_screenshot
    webscan_subdomains.expand_scope = local_expand_scope
    app.APP_NAME = "WebScan Demo"
    app.UI_HTML = prepare_page(app.UI_HTML, web, greet)
    app.bind = bind_demo
    app.main()                       # returns after Quit; the demo services stop with the program


if __name__ == "__main__":
    try:
        main()
    except Exception as e:           # a windowed program has no console to show this in
        if getattr(sys, "frozen", False) and sys.platform == "win32":
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, str(e), "WebScan Demo could not start", 0x10)
        else:
            raise
