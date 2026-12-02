"""Harmless decoys for testing WebScan's findings. 127.0.0.1 only.

NOTHING HERE IS VULNERABLE. Each service only announces an old (or patched) product name
and version. Web decoys serve one fixed page. Greeting decoys send one line, ignore what
they receive, and close. No files, commands or logins.   Stop with Ctrl+C.

    python decoys.py                ports 18101-18118 and 18121-18126
    python decoys.py --offset 100   the same decoys, every port moved up by 100
"""
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEB = {   # port: Server header
    18101: "Apache/2.4.49 (Unix)",
    18102: "Apache/2.4.51 (Unix)",
    18103: "nginx/1.18.0",
    18104: "nginx/1.21.0",
    18105: "OpenSSL/1.0.1f",
    18106: "OpenSSL/1.0.1g",
    18107: "PHP/8.1.0",
    18108: "PHP/8.1.29",
    18109: "Apache/2.4",                 # version too vague to compare
    18110: "nginx",                      # no version at all
    18111: "MysteryServer/9.9",          # a product WebScan does not know
    18112: "Apache-Coyote/1.1",          # stands for a Java app whose flaw never shows in a banner
}
# Fake device pages, to show page categories. They send no version. Each says it is not real,
# and the sign-in boxes are switched off, so nothing can be typed or sent.
_SIGN_IN = ('<p><input disabled placeholder="Username"></p><p><input type="password" disabled '
            'placeholder="Password"></p><p><button disabled>Log in</button></p>')
PAGES = {  # port: (page title, page content)
    18113: ("DECOY router - RouterOS Log In (not real)", "<h1>Router sign-in</h1>" + _SIGN_IN),
    18114: ("DECOY printer - LaserJet status (not real)",
            "<h1>Printer status</h1><p>Ready. Toner 62% (made up).</p>"),
    18115: ("DECOY network camera (not real)", "<h1>Camera</h1><p>No video. There is no camera.</p>"),
    18116: ("DECOY Synology storage (not real)", "<h1>Storage</h1><p>2 made-up drives, healthy.</p>"),
    18117: ("DECOY iDRAC9 - Log In (not real)", "<h1>Server management sign-in</h1>" + _SIGN_IN),
    18118: ("DECOY 403 Forbidden (not real)", "<h1>403 Forbidden</h1><p>Nothing is being protected.</p>"),
}
STATUS = {18118: 403}    # every other web decoy answers 200
WEB.update({port: "" for port in PAGES})
PLAIN_PAGE = ("DECOY (not vulnerable)", "<p>WebScan test decoy.</p>")
GREET = {  # port: first line
    18121: "220 (vsFTPd 2.3.4)",
    18122: "220 (vsFTPd 3.0.5)",
    18123: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3",
    18124: "SSH-2.0-OpenSSH_9.9p2",
    18125: "220 decoy ESMTP Exim 4.91",
    18126: "220 ProFTPD 1.3.5 Server (decoy)",
}


class Server(ThreadingHTTPServer):
    """A web server for one decoy that refuses a port something else is already using."""
    allow_reuse_address = False          # never share a port something else is using


def handler(banner, page=PLAIN_PAGE, status=200):
    """Make a request handler that answers every page with the given server banner, page and status code."""
    title, content = page
    if page != PLAIN_PAGE:
        content = "<p><b>DECOY: not a real device. WebScan test page on this computer only.</b></p>" + content
    class Decoy(BaseHTTPRequestHandler):
        """Answers like the device it imitates, with a DECOY notice on its page."""
        def version_string(self):
            """The Server header to send: the imitated product and version."""
            return banner

        def do_GET(self):
            """Send the decoy page."""
            body = f"<!doctype html><title>{title}</title>{content}".encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            """Keep the console quiet."""
            pass
    return Decoy


def greeter(sock, line):
    """Accept connections forever on a listening socket and send each one the greeting line."""
    def one(client):
        """Send one client the greeting, wait briefly for a reply, then close."""
        with client:
            try:
                client.sendall(line.encode() + b"\r\n")
                client.settimeout(3)
                client.recv(4096)
            except OSError:
                pass
    while True:
        client, _ = sock.accept()
        threading.Thread(target=one, args=(client,), daemon=True).start()


def how_to_scan(web, greet):
    """Text that tells the user which WebScan settings find every decoy."""
    return f"""
In WebScan, enter:
  Scope (target)      127.0.0.1
  Advanced settings > Web ports to probe:
      {", ".join(map(str, web))}
  Show all web ports  ON
  Settings tab:
      Custom ports        ON, with this list:  {", ".join(map(str, greet))}
      Service greetings   ON
      All other port groups OFF
Click Start scan, then open the Findings tab and pick that scan.
"""


def main():
    """Start every decoy (moved by --offset if given) and keep running until Ctrl+C."""
    try:
        offset = int(sys.argv[sys.argv.index("--offset") + 1]) if "--offset" in sys.argv else 0
    except (ValueError, IndexError):
        sys.exit("--offset needs a number")
    web = {port + offset: banner for port, banner in WEB.items()}
    greet = {port + offset: line for port, line in GREET.items()}
    if not all(1024 <= port <= 65535 for port in [*web, *greet]):
        sys.exit("--offset puts a port outside 1024-65535")
    running = []
    try:
        for port, banner in web.items():
            server = Server(("127.0.0.1", port), handler(banner, PAGES.get(port - offset, PLAIN_PAGE),
                                                      STATUS.get(port - offset, 200)))
            running.append(threading.Thread(target=server.serve_forever, daemon=True))
        for port, line in greet.items():
            sock = socket.socket()
            sock.bind(("127.0.0.1", port))
            sock.listen(16)
            running.append(threading.Thread(target=greeter, args=(sock, line), daemon=True))
    except OSError as e:
        print("A decoy port is already in use. The decoys may already be running, in the background or in another window.")
        print(f"Nothing was stopped or changed.  ({e})")
        print(how_to_scan(web, greet))
        sys.exit(1)
    for t in running:
        t.start()
    print(f"{len(web)} web and {len(greet)} greeting decoys are running on 127.0.0.1 only. Nothing here is vulnerable.")
    print(how_to_scan(web, greet))
    print("Keep this window open while you scan. Press Ctrl+C or close the window to stop the decoys.", flush=True)
    try:
        while True:                 # short waits, so Ctrl+C is noticed on Windows
            time.sleep(1)
    except KeyboardInterrupt:
        print("Decoys stopped.")


if __name__ == "__main__":
    main()
