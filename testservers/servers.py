"""Local test web servers on several ports, 127.0.0.1 only. Ctrl+C to stop."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# port: (status code, page title)
SITES = {
    80:   (200, "Main Website"),
    81:   (200, "Admin Panel"),
    3000: (200, "Dev App"),
    5000: (200, "API Service"),
    8001: (401, "Unauthorized"),
    8008: (403, "Forbidden"),
    8081: (404, "Not Found"),
    8888: (500, "Server Error"),
    9000: (200, "Monitoring Dashboard"),
}


def make_handler(port, status, title):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = (f"<!DOCTYPE html><html><head><title>{title}</title></head>"
                    f"<body><h1>{title}</h1><p>Test server on port {port}</p>"
                    "</body></html>").encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

    return Handler


for port, (status, title) in SITES.items():
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(port, status, title))
    except OSError as error:
        print(f"Port {port} failed: {error}", flush=True)
        continue
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"http://127.0.0.1:{port}  {status}  {title}", flush=True)

try:
    threading.Event().wait()
except KeyboardInterrupt:
    pass
