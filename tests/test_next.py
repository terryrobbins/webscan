"""Targets with names and ports, page categories, and resuming a stopped scan.

Uses only 127.0.0.0/8. Domain lookups are faked, so nothing is sent to a name server."""
import contextlib
import io
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_cli
import webscan_export
import webscan_job
import webscan_net
import webscan_resume
import webscan_shots
import webscan_targets
import webscan_vulns
from webscan_categories import categorize
from webscan_config import COLUMNS
from webscan_results import diff_scans, parse_scan_rows, rows_to_csv
from webscan_targets import estimate, iter_hosts, parse_exclusions
from test_webscan import row


def fake_dns(table):
    return mock.patch.object(webscan_targets, "resolve_domain", table.get)


def hosts(scope, excl="", stats=None):
    return list(iter_hosts(scope, parse_exclusions(excl), stats))


SHARED = {"a.example": "127.0.0.1", "b.example": "127.0.0.1"}


class VirtualHosts(BaseHTTPRequestHandler):
    """Answers with a title made from the Host header, and records each request."""
    seen = []

    def do_GET(self):
        VirtualHosts.seen.append(self.headers.get("Host"))
        body = f"<title>site {self.headers.get('Host').split(':')[0]}</title>".encode()
        self.send_response(200)
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), VirtualHosts)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class TargetLines(unittest.TestCase):
    def test_names_on_one_address_are_all_kept(self):
        with fake_dns(SHARED):
            self.assertEqual(hosts("a.example\nb.example\nA.Example"),
                             [("127.0.0.1", (("a.example", True, ()), ("b.example", True, ())))])
            self.assertEqual(estimate("a.example\nb.example", "")["targets"], 1)

    def test_every_line_format(self):
        with fake_dns(SHARED):
            for line, want in [
                    ("192.0.2.1", ("", True, ())),
                    ("192.0.2.1:8081", ("", False, ((8081, "http"),))),
                    ("192.0.2.1:8443", ("", False, ((8443, "https"),))),
                    ("http://192.0.2.1/", ("", True, ())),
                    ("https://192.0.2.1:81/a/b?x=1", ("", False, ((81, "https"),))),
                    ("a.example/path", ("a.example", True, ())),
                    ("a.example:8081", ("a.example", False, ((8081, "http"),))),
                    ("HTTPS://a.example:9000", ("a.example", False, ((9000, "https"),)))]:
                self.assertEqual(hosts(line)[0][1], (want,), line)

    def test_bad_lines_are_reported_not_guessed(self):
        for line in ("192.0.2.1:0", "192.0.2.1:70000", "192.0.2.1:abc", "192.0.2.0/30:80", "ftp://192.0.2.1",
                     "http://user:pw@192.0.2.1/", "http://192.0.2.0:80:80", "fe80::1"):
            stats = {}
            self.assertEqual(hosts(line, stats=stats), [], line)
            self.assertEqual(len(stats["invalid"]), 1, line)

    def test_ot_port_on_a_line_is_refused(self):
        for line in ("192.0.2.1:502", "http://192.0.2.1:44818"):
            stats = {}
            self.assertEqual(hosts(line, stats=stats), [])
            self.assertIn("OT port", stats["invalid"][0])

    def test_exclusions_apply_after_names_resolve_and_to_port_lines(self):
        with fake_dns(SHARED):
            for scope in ("a.example", "a.example:81", "http://b.example:82", "127.0.0.1:83"):
                self.assertEqual(hosts(scope, "127.0.0.1"), [], scope)

    def test_cidr_and_name_ask_for_both(self):
        with fake_dns({"a.example": "192.0.2.2"}):
            got = dict(hosts("192.0.2.0/30\na.example:81"))
        self.assertEqual(sorted(got), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(sorted(got["192.0.2.2"]), [("", True, ()), ("a.example", False, ((81, "http"),))])


class NamedScanning(unittest.TestCase):
    def setUp(self):
        self.a, self.b = serve(), serve()
        self.p1, self.p2 = self.a.server_address[1], self.b.server_address[1]
        VirtualHosts.seen = []

    def tearDown(self):
        for s in (self.a, self.b):
            s.shutdown()
            s.server_close()

    def scan(self, scope, **kw):
        with fake_dns(SHARED):
            ip, sites = hosts(scope)[0]
        return webscan_net.scan_host(ip, 1, 2, threading.Event(), web=[(self.p1, "http")], sites=sites, **kw)

    def test_each_name_gets_its_own_request_and_row(self):
        rows = self.scan("a.example\nb.example")
        self.assertEqual([(r["name"], r["title"], r["url"]) for r in rows],
                         [(n, f"site {n}", f"http://{n}:{self.p1}") for n in ("a.example", "b.example")])

    def test_port_checks_run_once_for_a_shared_address(self):
        asked = []
        with mock.patch.object(webscan_net, "tcp_open", lambda ip, p, t: asked.append(p) or True):
            rows = self.scan("a.example\nb.example", groups={"custom": [1, 2]})
        self.assertEqual(asked, [1, 2])
        self.assertEqual([r["custom_ports"] for r in rows], ["1 2", "1 2"])

    def test_port_on_a_line_is_the_only_one_tried(self):
        rows = self.scan(f"a.example:{self.p2}")
        self.assertEqual([r["port"] for r in rows], [self.p2])
        self.assertEqual(VirtualHosts.seen, [f"a.example:{self.p2}"])

    def test_two_port_lines_give_two_rows_without_all_ports(self):
        rows = self.scan(f"127.0.0.1:{self.p1}\n127.0.0.1:{self.p2}")
        self.assertEqual(sorted(r["port"] for r in rows), sorted([self.p1, self.p2]))

    def test_port_in_both_lists_is_asked_once(self):
        self.scan(f"127.0.0.1\n127.0.0.1:{self.p1}")
        self.assertEqual(len(VirtualHosts.seen), 1)

    def test_banner_uses_the_scanned_address_not_a_new_lookup(self):
        # .invalid never resolves, so this only works if the name is not looked up
        b = webscan_net.fetch_banner("127.0.0.1", self.p1, "http", name="x.invalid")
        self.assertEqual((b["status"], b["error"]), (200, None))
        self.assertEqual(VirtualHosts.seen, [f"x.invalid:{self.p1}"])

    def test_screenshot_keeps_the_browser_on_the_scanned_address(self):
        with mock.patch.object(webscan_shots, "BROWSER", "browser"), \
             mock.patch.object(webscan_shots.subprocess, "run") as run, tempfile.TemporaryDirectory() as d:
            webscan_shots.take_screenshot("http://a.example:81/", Path(d) / "x.png", ip="192.0.2.9")
        self.assertIn("--host-resolver-rules=MAP a.example 192.0.2.9", run.call_args[0][0])


class NamedResults(unittest.TestCase):
    def named(self, name, **kw):
        return row(80, name=name, url=f"http://{name}:80", **kw)

    def test_screenshot_files_differ_by_name(self):
        paths = {webscan_shots.shot_path("d", "192.0.2.1", 80, "http", n)
                 for n in ("", "a.example", "b.example", "x" * 200 + ".example", "x" * 201 + ".example")}
        self.assertEqual(len(paths), 5)
        self.assertEqual(webscan_shots.shot_path("d", "192.0.2.1", 80, "http", "../..\\q").parent, Path("d"))

    def test_new_columns_come_after_the_old_ones(self):
        self.assertEqual(COLUMNS[:9], ["ip", "port", "url", "status", "title", "server", "ot_ports",
                                       "ot_count", "common_ports"])
        back = parse_scan_rows(rows_to_csv([self.named("a.example", category="Printer")]))[0]
        self.assertEqual((back["name"], back["category"]), ("a.example", "Printer"))

    def test_compare_keeps_names_apart(self):
        old = [self.named("a.example"), self.named("b.example")]
        d = diff_scans(old, [self.named("a.example"), self.named("b.example", title="new")])
        self.assertEqual(([c["ip"] for c in d["changed"]], d["unchanged"], d["new"], d["dropped"]),
                         (["127.0.0.1 (b.example)"], 1, [], []))

    def test_compare_with_a_1_0_scan_matches_by_address(self):
        old = parse_scan_rows("ip,port,url,status,title,server\n127.0.0.1,80,http://127.0.0.1:80,200,t80,s\n")
        d = diff_scans(old, [self.named("a.example")])
        self.assertEqual((d["names_ignored"], d["unchanged"], d["changed"], d["new"], d["dropped"]),
                         (True, 1, [], [], []))

    def test_findings_say_which_name(self):
        rows = [self.named("a.example", server="nginx/1.18.0"), self.named("b.example", server="nginx/1.18.0")]
        result = webscan_vulns.analyze(rows)
        self.assertEqual(result["versions"][0]["places"], ["127.0.0.1:80 (a.example)", "127.0.0.1:80 (b.example)"])

    def test_export_shows_name_and_category_only_when_present(self):
        cols, _ = webscan_export.report_table([row(80)], COLUMNS)
        self.assertNotIn("name", cols)
        self.assertNotIn("category", cols)
        cols, _ = webscan_export.report_table([self.named("a.example", category="Camera")], COLUMNS)
        self.assertEqual(cols[:2], ["ip", "name"])
        self.assertEqual(cols[cols.index("title") + 1], "category")


class Categories(unittest.TestCase):
    def test_device_types(self):
        for title, server, want in [("HP LaserJet Pro M404", "", "Printer"), ("", "DNVRS-Webs", "Camera"),
                                    ("AXIS P3245 Network Camera", "", "Camera"), ("RouterOS", "", "Router"),
                                    ("Wireless Router", "", "Router"), ("MikroTik switch", "", "Network device"),
                                    ("How a router works", "", ""),
                                    ("iDRAC9", "", "Server management"), ("Synology DiskStation", "", "Storage"),
                                    ("Welcome to nginx!", "nginx/1.18.0", ""),
                                    ("Blog index", "Apache", ""), ("Axis of history", "", "")]:
            self.assertEqual(categorize(title, server), want, title or server)

    def test_login_pages(self):
        self.assertEqual(categorize(body=b'<input name=p type="password">'), "Login page")
        self.assertEqual(categorize("Sign in"), "Login page")
        self.assertEqual(categorize(realm='Basic realm="NETGEAR R7000"', status=401), "Network device; Login page")
        self.assertEqual(categorize("HP LaserJet - Log In"), "Printer; Login page")
        self.assertEqual(categorize(body=b"<p>Reset your password</p>"), "")

    def test_words_in_the_page_text_do_not_set_a_device_type(self):
        self.assertEqual(categorize("News", "", "", b"We bought a LaserJet and a MikroTik router"), "")


class Resume(unittest.TestCase):
    def setUp(self):
        self.server = serve()
        self.port = self.server.server_address[1]
        self.dir = tempfile.TemporaryDirectory()
        self.folder = Path(self.dir.name)
        self.patches = [mock.patch.object(webscan_job, "SCANS_DIR", self.folder),
                        mock.patch.object(webscan_cli, "SCANS_DIR", self.folder)]
        for p in self.patches:
            p.start()
        VirtualHosts.seen = []

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.server.shutdown()
        self.server.server_close()
        self.dir.cleanup()

    def job(self, scope="127.0.0.1\n127.0.0.2\n127.0.0.3", excl=""):
        return webscan_job.ScanJob(scope, excl, 1, 1, 2, "t", web=[(self.port, "http")], groups={})

    def run_stopping_at(self, job, stop_at):
        """Run job, pressing Stop while the address stop_at is being scanned. Returns those asked."""
        asked = []

        def fake(ip, *a):
            asked.append(ip)
            if ip == stop_at:
                job.stop.set()
            return [dict(row(self.port, ip=ip), name="")]

        with mock.patch.object(webscan_job, "scan_host", fake):
            job.run()
        return asked

    def state(self, job):
        return webscan_resume.state_path(self.folder, job.filename)

    def saved_ips(self, job):
        return [r["ip"] for r in parse_scan_rows((self.folder / job.filename).read_text())]

    def test_resume_skips_finished_addresses_and_does_not_duplicate_rows(self):
        first = self.job()
        self.assertEqual(self.run_stopping_at(first, "127.0.0.2"), ["127.0.0.1", "127.0.0.2"])
        self.assertTrue(self.state(first).is_file())
        again = webscan_job.ScanJob.resume(first.filename)
        # .2 was being scanned when Stop was pressed, so it is done again
        self.assertEqual(self.run_stopping_at(again, None), ["127.0.0.2", "127.0.0.3"])
        self.assertEqual(self.saved_ips(again), ["127.0.0.1", "127.0.0.2", "127.0.0.3"])
        self.assertEqual((again.state, again.checked, again.total, again.skipped), ("done", 3, 3, 1))
        self.assertFalse(self.state(first).is_file())
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), [first.filename])

    def test_part_finished_row_is_kept_if_the_host_stops_answering(self):
        first = self.job()
        self.run_stopping_at(first, "127.0.0.2")
        again = webscan_job.ScanJob.resume(first.filename)
        with mock.patch.object(webscan_job, "scan_host", lambda *a: []):
            again.run()
        self.assertEqual(self.saved_ips(again), ["127.0.0.1", "127.0.0.2"])

    def test_stopping_twice_loses_nothing(self):
        first = self.job()
        self.run_stopping_at(first, "127.0.0.2")
        second = webscan_job.ScanJob.resume(first.filename)
        self.run_stopping_at(second, "127.0.0.2")
        self.assertEqual(self.saved_ips(second), ["127.0.0.1", "127.0.0.2"])
        third = webscan_job.ScanJob.resume(first.filename)
        self.assertEqual(self.run_stopping_at(third, None), ["127.0.0.2", "127.0.0.3"])

    def test_settings_and_exclusions_are_the_saved_ones(self):
        first = webscan_job.ScanJob("127.0.0.0/29", "127.0.0.4", 1, 3, 7, "x", (200, 401), [(81, "https")],
                                    {"custom": [5]}, False, True, 2, True)
        self.run_stopping_at(first, "127.0.0.2")
        again = webscan_job.ScanJob.resume(first.filename)
        self.assertEqual(again.settings, first.settings)
        self.assertNotIn("127.0.0.4", self.run_stopping_at(again, None))

    def test_real_scan_can_be_stopped_and_resumed(self):
        with fake_dns(SHARED):
            first = self.job("a.example\nb.example")
            real = webscan_net.probe_web

            def probe_then_stop(*a):
                out = real(*a)
                first.stop.set()
                return out

            with mock.patch.object(webscan_net, "probe_web", probe_then_stop):
                first.run()
            self.assertEqual([r["name"] for r in first.rows], ["a.example"])
            again = webscan_job.ScanJob.resume(first.filename)
            again.run()
        self.assertEqual(sorted(r["name"] for r in again.rows), ["a.example", "b.example"])

    def test_a_scan_in_use_cannot_be_resumed(self):
        first = self.job()
        self.run_stopping_at(first, "127.0.0.1")
        holder = webscan_job.ScanJob.resume(first.filename)
        with self.assertRaisesRegex(ValueError, "already running"):
            webscan_job.ScanJob.resume(first.filename)
        holder.file_lock.release()

    def test_bad_or_missing_details_are_explained(self):
        first = self.job()
        self.run_stopping_at(first, None)
        with self.assertRaisesRegex(ValueError, "nothing to resume"):
            webscan_job.ScanJob.resume(first.filename)
        self.state(first).write_text("{not json")
        with self.assertRaisesRegex(ValueError, "Could not read"):
            webscan_job.ScanJob.resume(first.filename)

    def test_command_line_refuses_settings_with_resume(self):
        parser = webscan_cli.build_parser()
        for extra in (["192.0.2.1"], ["-e", "x.txt"], ["--greetings"]):
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                webscan_cli.make_job(parser.parse_args(["--resume", "s.csv"] + extra), parser)
            self.assertIn("uses the saved settings", err.getvalue())

    def test_finished_list_stays_small_and_exact(self):
        done = webscan_resume.Finished()
        for n in (1, 3, 5, 2, 4, 9, 8, 7):
            done.add(f"192.0.2.{n}", [""])
        self.assertEqual(len(done.ranges), 2)
        back = webscan_resume.Finished(**done.to_json())
        self.assertEqual([n for n in range(0, 11) if back.names(f"192.0.2.{n}")], [1, 2, 3, 4, 5, 7, 8, 9])
        back.add("192.0.2.1", ["a.example"])
        self.assertEqual(back.names("192.0.2.1"), {"", "a.example"})
        self.assertEqual(back.remaining("192.0.2.1", (("b.example", True, ()),)), (("b.example", True, ()),))


if __name__ == "__main__":
    unittest.main()
