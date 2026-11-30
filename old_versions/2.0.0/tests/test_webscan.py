"""Run from the WebScan folder:  python -m unittest discover -s tests

Uses only 127.0.0.1, on ports picked by the operating system."""
import io
import sys
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from xml.dom import minidom

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_export
import webscan_net
from webscan_config import COLUMNS
from webscan_job import ScanJob, default_groups, parse_groups
from webscan_results import diff_scans, parse_scan_rows, rows_to_csv
from webscan_targets import iter_targets, parse_exclusions


def row(port, ip="127.0.0.1", scheme="http", **extra):
    r = {c: "" for c in COLUMNS}
    r.update(ip=ip, port=str(port), url=f"{scheme}://{ip}:{port}", status="200",
             title=f"t{port}", server="s", checked="common")
    r.update(extra)
    return r


class Site(BaseHTTPRequestHandler):
    requests = 0

    def do_GET(self):
        body = b"<title>Test page</title>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class CountingServer(ThreadingHTTPServer):
    connections = 0

    def get_request(self):
        CountingServer.connections += 1
        return super().get_request()


def serve():
    server = CountingServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Defaults(unittest.TestCase):
    def test_only_common_ports_are_on(self):
        self.assertEqual(list(default_groups()), ["common"])
        self.assertEqual(list(parse_groups(None)[0]), ["common"])

    def test_screenshots_off_by_default(self):
        self.assertFalse(ScanJob("127.0.0.1", "", 1, 1, 1, "").shots)

    def test_settings_choose_groups(self):
        groups, bad = parse_groups({"common": {"on": False}, "ot": {"on": True, "ports": "502"},
                                    "custom": {"on": True, "ports": ""}})
        self.assertEqual((groups, bad), ({"ot": [502]}, []))

    def test_bad_ports_are_reported(self):
        self.assertEqual(parse_groups({"ot": {"on": True, "ports": "abc"}})[1], ["abc"])


class Scanning(unittest.TestCase):
    def setUp(self):
        self.server = serve()
        self.port = self.server.server_address[1]
        CountingServer.connections = 0

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def scan(self, **kw):
        return webscan_net.scan_host("127.0.0.1", 1, 2, kw.pop("stop", threading.Event()),
                                     web=kw.pop("web", [(self.port, "http")]), **kw)

    def test_finds_page(self):
        r = self.scan()[0]
        self.assertEqual((r["status"], r["title"], r["checked"], r["ot_count"]), (200, "Test page", "none", ""))

    def test_one_connection_even_when_port_is_also_in_groups(self):
        r = self.scan(groups={"common": [self.port], "custom": [self.port]})[0]
        self.assertEqual(r["common_ports"], str(self.port))
        self.assertEqual(r["custom_ports"], str(self.port))
        self.assertEqual(CountingServer.connections, 1)

    def test_groups_that_are_off_are_never_contacted(self):
        asked = []
        with mock.patch.object(webscan_net, "tcp_open", lambda ip, p, t: asked.append(p) or False):
            self.scan(groups={"common": [1, 2]})
        self.assertEqual(asked, [1, 2])

    def test_stop_never_saves_a_half_checked_row(self):
        stop = threading.Event()
        real = webscan_net.probe_web

        def probe_then_stop(*a):
            out = real(*a)
            stop.set()
            return out

        for all_ports in (True, False):
            stop.clear()
            with mock.patch.object(webscan_net, "probe_web", probe_then_stop), \
                 mock.patch.object(webscan_net, "tcp_open", lambda *a: True):
                rows = self.scan(stop=stop, groups={"ot": [502]}, all_ports=all_ports,
                                 web=[(self.port, "http"), (1, "http")])
            self.assertEqual([(r["ot_ports"], r["ot_count"]) for r in rows], [("502", 1)])

    def test_parallel_port_checks_give_same_answer(self):
        ports = {"custom": [self.port, 1, 2, 3]}
        web = [(self.port, "http")]
        one = self.scan(groups=ports, web=web, per_host=1)
        four = self.scan(groups=ports, web=web, per_host=4)
        self.assertEqual(one, four)


class Targets(unittest.TestCase):
    def test_repeated_and_overlapping_lines_scan_once(self):
        got = list(iter_targets("192.0.2.2\n192.0.2.0/29\n192.0.2.2\n192.0.2.5/32", parse_exclusions("")))
        self.assertEqual(sorted(got), [f"192.0.2.{n}" for n in range(1, 7)])
        self.assertEqual(len(got), len(set(got)))


class Results(unittest.TestCase):
    def test_csv_round_trip(self):
        rows = [row(81), row(80, ot_ports="502", ot_count="1", checked="common ot")]
        back = parse_scan_rows(rows_to_csv(rows))
        self.assertEqual([r["port"] for r in back], ["80", "81"])
        self.assertEqual(back[0]["checked"], "common ot")

    def test_old_csv_counts_as_common_and_ot_checked(self):
        old = "ip,port,url,status,title,server,ot_ports,ot_count,common_ports\n127.0.0.1,80,u,200,a,b,,0,80\n"
        self.assertEqual(parse_scan_rows(old)[0]["checked"], "common ot")
        self.assertEqual(parse_scan_rows("ip,title\n127.0.0.1,a\n")[0]["checked"], "none")

    def test_group_checked_in_one_scan_only_is_not_a_change(self):
        d = diff_scans([row(80, checked="common ot", ot_ports="502")], [row(80)])
        self.assertEqual((d["changed"], d["unchanged"], d["not_compared"]), ([], 1, ["ot"]))

    def test_port_change_is_reported_when_both_checked(self):
        d = diff_scans([row(80, checked="ot")], [row(80, checked="ot", ot_ports="502")])
        self.assertEqual(d["changed"][0]["fields"], ["ot_ports"])

    def test_csv_without_port_column_has_no_false_change(self):
        text = "ip,url,title\n127.0.0.1,,t80\n"
        d = diff_scans([row(80), row(81)], parse_scan_rows(text))
        self.assertEqual((d["by_port"], d["changed"]), (False, []))

    def test_port_is_taken_from_url_when_missing(self):
        self.assertEqual(parse_scan_rows("ip,url\n127.0.0.1,http://127.0.0.1:81\n")[0]["port"], "81")

    def test_http_and_https_on_one_port_are_both_kept(self):
        both = [row(80), row(80, scheme="https", title="tls")]
        d = diff_scans(both, both)
        self.assertEqual((d["old_count"], d["unchanged"], d["changed"]), (2, 2, []))


class Exports(unittest.TestCase):
    def sheet(self, rows):
        data = webscan_export.build_xlsx(rows, COLUMNS)
        xml = zipfile.ZipFile(io.BytesIO(data)).read("xl/worksheets/sheet1.xml")
        minidom.parseString(xml)
        return xml.decode()

    def test_control_characters_keep_excel_file_valid(self):
        self.assertIn("badchar", self.sheet([row(80, title="bad\x01char")]))

    def test_unchecked_groups_are_left_out(self):
        xml = self.sheet([row(80)])
        self.assertNotIn("OT ports", xml)
        self.assertIn("Common ports", xml)

    def test_mixed_rows_say_not_checked(self):
        self.assertIn("not checked", self.sheet([row(80), row(81, checked="common ot")]))


if __name__ == "__main__":
    unittest.main()
