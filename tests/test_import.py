"""Importing Nmap XML and .nessus files, and long scope lists. The sample files are made up."""
import contextlib
import http.client
import io
import json
import random
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_app
import webscan_cli
import webscan_import
from webscan_targets import _take, estimate, iter_hosts, parse_exclusions


def nmap_port(number, name=None, state="open", protocol="tcp", **service):
    attrs = "".join(f' {k}="{v}"' for k, v in service.items())
    svc = "" if name is None else f'<service name="{name}"{attrs}/>'
    return f'<port protocol="{protocol}" portid="{number}"><state state="{state}"/>{svc}</port>'


def nmap_host(ip, ports=None, state="up", kind="ipv4", extra=""):
    body = "" if ports is None else f"<ports>{''.join(ports)}</ports>"
    return f'<host><status state="{state}"/><address addr="{ip}" addrtype="{kind}"/>{extra}{body}</host>'


def nmap(*hosts):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner="nmap">'
            + "".join(hosts) + "</nmaprun>").encode()


def item(port, svc, plugin="0", protocol="tcp", output=""):
    out = f"<plugin_output>{output}</plugin_output>" if output else ""
    return f'<ReportItem port="{port}" svc_name="{svc}" protocol="{protocol}" pluginID="{plugin}">{out}</ReportItem>'


def report_host(name, items, ip=None):
    tag = f'<HostProperties><tag name="host-ip">{ip}</tag></HostProperties>' if ip else ""
    return f'<ReportHost name="{name}">{tag}{"".join(items)}</ReportHost>'


def nessus(*hosts):
    return ('<?xml version="1.0" ?><NessusClientData_v2><Report name="t">' + "".join(hosts)
            + "</Report></NessusClientData_v2>").encode()


class Nmap(unittest.TestCase):
    def lines(self, *hosts):
        return webscan_import.parse(nmap(*hosts))["lines"]

    def test_web_ports_become_lines_with_the_right_scheme(self):
        got = self.lines(nmap_host("192.0.2.1", [
            nmap_port(80, "http", method="probed"),
            nmap_port(443, "http", method="probed", tunnel="ssl"),
            nmap_port(8000, "https-alt", method="table"),
            nmap_port(8443, "http", method="probed"),          # probed and found without TLS
            nmap_port(9443, "http-alt", method="table"),       # only guessed from the number
            nmap_port(8080),                                   # no service information
            nmap_port(22, "ssh"), nmap_port(135, "ncacn_http"), nmap_port(593, "http-rpc-epmap"),
        ]))
        self.assertEqual(got, ["http://192.0.2.1:80", "https://192.0.2.1:443", "https://192.0.2.1:8000",
                               "http://192.0.2.1:8080", "http://192.0.2.1:8443", "https://192.0.2.1:9443"])

    def test_only_open_tcp_ports_count(self):
        result = webscan_import.parse(nmap(nmap_host("192.0.2.1", [
            nmap_port(80, "http", state="closed"), nmap_port(81, "http", state="filtered"),
            nmap_port(82, "http", state="open|filtered"), nmap_port(83, "http", protocol="udp")])))
        self.assertEqual((result["lines"], result["no_web_hosts"]), ([], 1))

    def test_hosts_left_out_are_counted(self):
        result = webscan_import.parse(nmap(
            nmap_host("192.0.2.3", [nmap_port(22, "ssh")]),
            nmap_host("192.0.2.4", [nmap_port(80, "http")], state="down"),
            nmap_host("2001:db8::1", [nmap_port(80, "http")], kind="ipv6"),
            nmap_host("192.0.2.6", []),                        # ports looked at, none open
            nmap_host("192.0.2.5")))                           # ping sweep: nothing known
        self.assertEqual(result["lines"], ["192.0.2.5"])
        self.assertEqual((result["no_web_hosts"], result["down_hosts"], result["no_ipv4_hosts"],
                          result["bare_hosts"]), (2, 1, 1, 1))
        for words in ("2 host(s) with no open web port", "1 host(s) that were down", "no IPv4"):
            self.assertIn(words, webscan_import.summary(result))

    def test_web_service_on_an_ot_port_is_left_out_and_said(self):
        result = webscan_import.parse(nmap(nmap_host("192.0.2.1", [nmap_port(502, "http"), nmap_port(80, "http")]),
                                           nmap_host("192.0.2.2", [nmap_port(44818, "http")])))
        self.assertEqual((result["lines"], result["ot_skipped"], result["no_web_hosts"]),
                         (["http://192.0.2.1:80"], 2, 1))

    def test_host_names_are_not_imported(self):
        got = self.lines(nmap_host("192.0.2.1", [nmap_port(80, "http")],
                                   extra='<hostnames><hostname name="a.example" type="user"/></hostnames>'))
        self.assertEqual(got, ["http://192.0.2.1:80"])

    def test_hosts_are_sorted_and_repeats_merged(self):
        got = self.lines(nmap_host("192.0.2.10", [nmap_port(80, "http")]),
                         nmap_host("192.0.2.9", [nmap_port(80, "http")]),
                         nmap_host("192.0.2.10", [nmap_port(80, "http"), nmap_port(81, "http")]))
        self.assertEqual(got, ["http://192.0.2.9:80", "http://192.0.2.10:80", "http://192.0.2.10:81"])


class Nessus(unittest.TestCase):
    def test_web_ports_and_tls(self):
        result = webscan_import.parse(nessus(report_host("web1.example", [
            item(0, "general"), item(80, "www"),
            item(443, "www"), item(443, "www", plugin="56984"),
            item(8000, "www", plugin="22964", output="A web server is running on this port through TLSv1.2."),
            item(8001, "www", plugin="22964", output="A web server is running on this port."),
            item(9000, "https?"), item(8443, "www"),
            item(22, "ssh"), item(161, "www", protocol="udp"), item(3389, "msrdp", plugin="56984")],
            ip="192.0.2.7")))
        self.assertEqual(result["lines"], ["http://192.0.2.7:80", "https://192.0.2.7:443",
                                           "https://192.0.2.7:8000", "http://192.0.2.7:8001",
                                           "http://192.0.2.7:8443", "https://192.0.2.7:9000"])

    def test_address_comes_from_host_ip_or_the_report_name(self):
        result = webscan_import.parse(nessus(
            report_host("192.0.2.8", [item(80, "www")]),
            report_host("only-a-name.example", [item(80, "www")]),
            report_host("192.0.2.9", [item(0, "general")]),
            report_host("192.0.2.10", [item(22, "ssh")])))
        self.assertEqual(result["lines"], ["http://192.0.2.8:80", "192.0.2.9"])
        self.assertEqual((result["no_ipv4_hosts"], result["no_web_hosts"]), (1, 1))


class UntrustedFiles(unittest.TestCase):
    def refused(self, data, words):
        with self.assertRaisesRegex(ValueError, words):
            webscan_import.parse(data)

    def test_other_and_broken_files_are_refused(self):
        self.refused(b"<html><body/></html>", "not Nmap XML")
        self.refused(b"192.0.2.1\n", "not readable XML")
        self.refused(b"", "not readable XML")
        self.refused(nmap(nmap_host("192.0.2.1"))[:-12], "not readable XML")     # cut off part way

    def test_entity_definitions_are_refused(self):
        bomb = (b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa">'
                b'<!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>')
        self.refused(bomb, "entities")
        self.refused(bomb.decode().encode("utf-16"), "entities")

    def test_too_large(self):
        old = webscan_import.MAX_BYTES
        webscan_import.MAX_BYTES = 10
        try:
            self.refused(nmap(), "larger than")
        finally:
            webscan_import.MAX_BYTES = old

    def test_bad_values_never_reach_the_scope(self):
        got = webscan_import.parse(nmap(
            nmap_host("10.0.0.0/8", [nmap_port(80, "http")]),
            nmap_host("192.0.2.1&#10;10.0.0.0/8", [nmap_port(80, "http")]),
            nmap_host("evil.example", [nmap_port(80, "http")]),
            nmap_host("192.0.2.2", [nmap_port("80-90", "http"), nmap_port(70000, "http"),
                                    nmap_port("0", "http")])))
        self.assertEqual(got["lines"], [])

    def test_file_name_cannot_add_a_target(self):
        block = webscan_import.scope_block({"lines": ["192.0.2.1"]}, "x.xml\n10.0.0.0/8\r10.1.0.0/16")
        self.assertEqual([ip for ip, _ in iter_hosts(block, parse_exclusions(""))], ["192.0.2.1"])


class SameRulesAsTypedLines(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.file = Path(self.dir.name) / "n.xml"
        self.file.write_bytes(nmap(*[nmap_host(f"192.0.2.{n}", [nmap_port(81, "http")]) for n in (1, 2)]))

    def tearDown(self):
        self.dir.cleanup()

    def job(self, *argv):
        parser = webscan_cli.build_parser()
        with contextlib.redirect_stdout(io.StringIO()):
            return webscan_cli.make_job(parser.parse_args(list(argv)), parser)

    def refused(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            self.job(*argv)
        return err.getvalue()

    def test_exclusions_apply(self):
        exclude = Path(self.dir.name) / "x.txt"
        exclude.write_text("192.0.2.2\n")
        job = self.job("--import", str(self.file), "-e", str(exclude))
        got = list(iter_hosts(job.scope, parse_exclusions(job.exclude)))
        self.assertEqual(got, [("192.0.2.1", (("", False, ((81, "http"),)),))])

    def test_large_imports_need_confirmation(self):
        self.file.write_bytes(nmap(*[nmap_host(f"10.{n // 65536}.{n // 256 % 256}.{n % 256}")
                                     for n in range(webscan_cli.MAX_UNCONFIRMED + 1)]))
        self.assertIn("add --yes", self.refused("--import", str(self.file)))
        self.assertTrue(self.job("--import", str(self.file), "--yes"))

    def test_import_is_refused_with_resume_and_bad_files_stop_the_scan(self):
        self.assertIn("uses the saved settings", self.refused("--resume", "s.csv", "--import", str(self.file)))
        self.file.write_text("nope")
        self.assertIn("cannot import", self.refused("192.0.2.1", "--import", str(self.file)))

    def test_page_request_needs_the_token(self):
        server = webscan_app.Server(("127.0.0.1", 0), webscan_app.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def post(body, headers):
            c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            c.request("POST", "/api/import", json.dumps(body), headers)
            r = c.getresponse()
            out = r.status, r.read().decode()
            c.close()
            return out

        try:
            good = {"name": "n.xml", "text": self.file.read_text()}
            self.assertEqual(post(good, {})[0], 403)
            token = {"X-Token": webscan_app.ACCESS.token}
            status, data = post(good, token)
            self.assertEqual((status, json.loads(data)["count"]), (200, 2))
            self.assertEqual(post({"name": "n", "text": "nope"}, token)[0], 400)
        finally:
            server.shutdown()
            server.server_close()


class LongLists(unittest.TestCase):
    def test_range_tracking_matches_a_simple_version(self):
        random.seed(7)
        for _ in range(300):
            seen, covered = [], set()
            for _ in range(25):
                lo = random.randint(0, 200)
                hi = lo + random.choice((0, 0, 1, 5, 40))
                got = [n for a, b in _take(lo, hi, seen) for n in range(a, b + 1)]
                self.assertEqual(got, [n for n in range(lo, hi + 1) if n not in covered])
                covered.update(range(lo, hi + 1))
                self.assertEqual(seen, sorted(seen))
                self.assertTrue(all(x[1] + 1 < y[0] for x, y in zip(seen, seen[1:])))

    def test_many_single_lines_are_quick(self):
        scope = "\n".join(f"10.{i // 250}.{i % 250}.1:80" for i in range(20000))
        started = time.monotonic()
        self.assertEqual(estimate(scope, "")["targets"], 20000)
        self.assertLess(time.monotonic() - started, 5)      # took about a minute before


if __name__ == "__main__":
    unittest.main()
