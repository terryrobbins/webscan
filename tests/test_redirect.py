"""Where a 3xx result points. Uses only 127.0.0.1."""
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_export  # noqa: E402
import webscan_net  # noqa: E402
from webscan_config import COLUMNS  # noqa: E402
from webscan_results import parse_scan_rows, rows_to_csv  # noqa: E402


class Target(unittest.TestCase):
    def test_full_and_relative_addresses(self):
        target = webscan_net.redirect_target
        self.assertEqual(target(301, "https://example.com/", "http://www.example.com/"), "https://example.com/")
        self.assertEqual(target(302, "/login", "http://a.test:8080/"), "http://a.test:8080/login")
        self.assertEqual(target(302, "//b.test/x", "https://a.test/"), "https://b.test/x")

    def test_only_for_redirects_and_made_safe(self):
        target = webscan_net.redirect_target
        self.assertEqual(target(200, "https://example.com/", "http://a.test/"), "")
        self.assertEqual(target(301, "", "http://a.test/"), "")
        self.assertEqual(target(301, "http://[bad", "http://a.test/"), "http://[bad")
        self.assertNotIn("\x1b", target(301, "/\x1b[2J", "http://a.test/"))
        self.assertEqual(len(target(301, "/" + "a" * 2000, "http://a.test/")), 500)


class Scanned(unittest.TestCase):
    def test_reported_saved_exported_and_not_followed(self):
        asked = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(301)
                self.send_header("Location", "/moved")
                self.end_headers()

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        rows = webscan_net.scan_host("127.0.0.1", 1, 3, threading.Event(), (200, 301), [(port, "http")])
        wanted = f"http://127.0.0.1:{port}/moved"
        self.assertEqual((rows[0]["redirect"], asked), (wanted, ["/"]))
        self.assertEqual(parse_scan_rows(rows_to_csv(rows))[0]["redirect"], wanted)
        self.assertIn("Redirects to", webscan_export.build_html_report("a.csv", rows, COLUMNS, Path("none")))

    def test_column_left_out_when_nothing_redirected(self):
        row = {c: "" for c in COLUMNS}
        row.update(ip="127.0.0.1", status=200)
        self.assertNotIn("Redirects to", webscan_export.build_html_report("a.csv", [row], COLUMNS, Path("none")))


if __name__ == "__main__":
    unittest.main()
