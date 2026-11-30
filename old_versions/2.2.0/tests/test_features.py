"""Local access, missing-result reasons, greetings, HTTPS and the command line.

Uses only 127.0.0.1, on ports picked by the operating system. The HTTPS tests make a
throwaway certificate and need the "cryptography" package; they are skipped without it."""
import contextlib
import datetime
import http.client
import io
import ipaddress
import json
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_app
import webscan_auth
import webscan_cli
import webscan_job
import webscan_net
from test_webscan import Site, serve

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
except ImportError:
    x509 = None


def talker(greeting):
    """A tiny TCP service that sends greeting (may be empty), records what it receives,
    and closes. Returns (socket, port, received)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    received = []

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with c:
                if greeting:
                    c.sendall(greeting)
                c.settimeout(0.5)
                try:
                    received.append(c.recv(4096))     # read it all, or closing resets the connection
                except OSError:
                    received.append(b"")

    threading.Thread(target=loop, daemon=True).start()
    return s, s.getsockname()[1], received


class AccessCodes(unittest.TestCase):
    def setUp(self):
        self.a = webscan_auth.Access()

    def test_code_works_once(self):
        code = webscan_auth.make_code(self.a.key, 8765, 60)
        self.assertEqual(self.a.redeem(code, 8765), self.a.token)
        self.assertIsNone(self.a.redeem(code, 8765))

    def test_bad_codes_are_refused(self):
        good = webscan_auth.make_code(self.a.key, 8765, 60)
        for bad in (webscan_auth.make_code(self.a.key, 8765, -5),          # expired
                    webscan_auth.make_code(self.a.key, 8765, 86400),       # lives too long
                    webscan_auth.make_code(b"x" * 32, 8765, 60),           # wrong key
                    good[:-1] + ("0" if good[-1] != "0" else "1"),         # altered
                    "", None, 5, "a.b.c"):
            self.assertIsNone(self.a.redeem(bad, 8765), bad)
        self.assertIsNone(self.a.redeem(good, 9999))                       # another port


class LocalAccessServer(unittest.TestCase):
    def setUp(self):
        self.server = webscan_app.Server(("127.0.0.1", 0), webscan_app.Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        return r.status, data

    def test_page_holds_no_secret(self):
        status, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn(webscan_app.ACCESS.token, page)
        self.assertNotIn(webscan_app.ACCESS.key.hex(), page)

    def test_api_needs_the_token(self):
        self.assertEqual(self.request("GET", "/api/history")[0], 403)
        self.assertEqual(self.request("POST", "/api/quit", "{}")[0], 403)
        self.assertEqual(self.request("GET", "/api/history", headers={"X-Token": "guess"})[0], 403)

    def test_refused_post_with_a_body_still_gets_its_reply(self):
        for i in range(60):
            self.assertEqual(self.request("POST", "/api/start", "x" * (500, 30000)[i % 2])[0], 403)

    def test_launch_code_gives_a_working_token_once(self):
        body = json.dumps({"code": webscan_auth.make_code(webscan_app.ACCESS.key, self.port, 60)})
        status, data = self.request("POST", "/api/session", body)
        self.assertEqual(status, 200)
        token = json.loads(data)["token"]
        self.assertEqual(self.request("GET", "/api/history", headers={"X-Token": token})[0], 200)
        self.assertEqual(self.request("POST", "/api/session", body)[0], 403)

    def test_findings_export_needs_the_token_and_valid_input(self):
        body = json.dumps({"name": "x.csv", "fmt": "csv"})
        self.assertEqual(self.request("POST", "/api/findings-export", body)[0], 403)
        auth = {"X-Token": webscan_app.ACCESS.token}
        for bad in ({"name": "x.csv", "fmt": "exe"}, {"name": "x.csv", "fmt": "csv", "ids": "all"},
                    {"name": "x.csv", "fmt": "csv", "ids": [1]}, [1]):
            self.assertEqual(self.request("POST", "/api/findings-export", json.dumps(bad), auth)[0], 400, bad)
        missing = json.dumps({"name": "../../no-such-scan.csv", "fmt": "csv"})
        self.assertEqual(self.request("POST", "/api/findings-export", missing, auth)[0], 404)

    def test_foreign_host_name_is_refused(self):
        body = json.dumps({"code": webscan_auth.make_code(webscan_app.ACCESS.key, self.port, 60)})
        self.assertEqual(self.request("POST", "/api/session", body, {"Host": "evil.example"})[0], 403)

    def test_running_copy_is_recognised_only_with_the_right_key(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "instance.json"
            webscan_auth.write_instance(self.port, webscan_app.ACCESS.key, f)
            self.assertEqual(webscan_auth.find_running(f), (self.port, webscan_app.ACCESS.key))
            webscan_auth.write_instance(self.port, b"y" * 32, f)      # server cannot prove this key
            self.assertIsNone(webscan_auth.find_running(f))

    def test_another_program_on_the_port_is_not_trusted(self):
        other = serve()
        try:
            with tempfile.TemporaryDirectory() as d:
                f = Path(d) / "instance.json"
                webscan_auth.write_instance(other.server_address[1], b"k" * 32, f)
                self.assertIsNone(webscan_auth.find_running(f))
        finally:
            other.shutdown()
            other.server_close()


class MissingResults(unittest.TestCase):
    def probe(self, port, scheme="http", codes=(200,), http_to=1):
        return webscan_net.probe_web("127.0.0.1", port, scheme, 1, http_to, codes)

    def test_reason_for_non_http_service(self):
        s, port, _ = talker(b"SSH-2.0-Test\r\n")
        with s:
            is_open, result, reason = self.probe(port)
        self.assertEqual((is_open, result), (True, None))
        self.assertIn("not valid HTTP", reason)

    def test_reason_for_unselected_status(self):
        server = serve()
        try:
            self.assertIn("status 200, which is not selected",
                          self.probe(server.server_address[1], codes=(401,))[2])
        finally:
            server.shutdown()
            server.server_close()

    def test_reason_for_silent_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            self.assertIn("within the HTTP timeout", self.probe(s.getsockname()[1])[2])

    def test_reason_for_closed_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        is_open, _, reason = self.probe(port)
        self.assertFalse(is_open)
        self.assertRegex(reason, "refused|connect timeout")

    def test_job_keeps_room_for_open_ports(self):
        job = webscan_job.ScanJob("127.0.0.1", "", 1, 1, 1, "")
        for i in range(webscan_job.MAX_MISSES * 2):
            job._miss("192.0.2.1", i, "http", "closed", False)
        job._miss("192.0.2.1", 1, "http", "bad reply", True)
        self.assertTrue(job.misses[-1]["open"])
        self.assertEqual(job.miss_total, webscan_job.MAX_MISSES * 2 + 1)


class Greetings(unittest.TestCase):
    def setUp(self):
        self.web = serve()
        self.sock, self.port, self.received = talker(b"220 test\x1b[31m FTP ready\r\nsecond line\r\n")

    def tearDown(self):
        self.web.shutdown()
        self.web.server_close()
        self.sock.close()

    def scan(self, **kw):
        return webscan_net.scan_host("127.0.0.1", 1, 2, threading.Event(),
                                     web=[(self.web.server_address[1], "http")], **kw)[0]

    def test_off_by_default(self):
        self.assertEqual(self.scan(groups={"custom": [self.port]})["greetings"], "")

    def test_records_one_clean_line_and_sends_nothing(self):
        r = self.scan(groups={"custom": [self.port]}, greetings=True)
        self.assertEqual(r["greetings"], f"{self.port}: 220 test[31m FTP ready")
        self.assertEqual(r["custom_ports"], str(self.port))
        for _ in range(40):
            if self.received:
                break
            threading.Event().wait(0.05)
        self.assertEqual(self.received, [b""])

    def test_never_listens_on_an_ot_port(self):
        with mock.patch.object(webscan_net, "read_greeting") as listen:
            r = self.scan(groups={"custom": [self.port], "ot": [self.port]}, greetings=True)
        listen.assert_not_called()
        self.assertEqual((r["greetings"], r["ot_ports"]), ("", str(self.port)))


@unittest.skipIf(x509 is None, "needs the cryptography package to make a test certificate")
class Https(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "webscan-test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as d:            # deleted as soon as it is loaded
            pem = Path(d) / "test.pem"
            pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pem)

        class TlsServer(ThreadingHTTPServer):
            def get_request(self):
                sock, addr = self.socket.accept()
                return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

            def handle_error(self, request, client_address):
                pass

        cls.server = TlsServer(("127.0.0.1", 0), Site)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_https_page_with_self_signed_certificate(self):
        is_open, result, reason = webscan_net.probe_web("127.0.0.1", self.port, "https", 2, 4)
        self.assertEqual((is_open, result[:2], reason), (True, (200, "Test page"), ""))

    def test_row_has_https_url(self):
        r = webscan_net.scan_host("127.0.0.1", 2, 4, threading.Event(), web=[(self.port, "https")])[0]
        self.assertEqual(r["url"], f"https://127.0.0.1:{self.port}")

    def test_plain_http_to_https_port_suggests_https(self):
        self.assertIn("may need HTTPS", webscan_net.probe_web("127.0.0.1", self.port, "http", 2, 4)[2])

    def test_banner_includes_certificate(self):
        b = webscan_net.fetch_banner("127.0.0.1", self.port, "https")
        self.assertEqual((b["status"], b["error"]), (200, None))
        self.assertIn("webscan-test", b["tls"]["subject"])
        self.assertEqual(len(b["tls"]["sha256"]), 64)

    def test_https_to_plain_port_explains_the_failure(self):
        server = serve()
        try:
            self.assertIn("TLS handshake failed",
                          webscan_net.probe_web("127.0.0.1", server.server_address[1], "https", 2, 4)[2])
        finally:
            server.shutdown()
            server.server_close()


class CommandLine(unittest.TestCase):
    def job(self, *argv):
        parser = webscan_cli.build_parser()
        return webscan_cli.make_job(parser.parse_args(list(argv)), parser)

    def refused(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as e:
            self.job(*argv)
        self.assertEqual(e.exception.code, 2)
        return err.getvalue()

    def test_safe_defaults(self):
        j = self.job("127.0.0.1")
        self.assertEqual((list(j.groups), j.want_shots, j.greetings, j.all_ports, j.codes),
                         (["common"], False, False, False, (200,)))

    def test_options(self):
        j = self.job("127.0.0.1", "--checks", "ot,custom", "--ports", "custom=81", "--codes", "401",
                     "--all-ports", "--greetings", "--per-host", "3")
        self.assertEqual((list(j.groups), j.groups["custom"], j.codes, j.all_ports, j.greetings, j.per_host),
                         (["ot", "custom"], [81], (200, 401), True, True, 3))
        self.assertEqual(self.job("127.0.0.1", "--checks", "none").groups, {})

    def test_mistakes_stop_the_scan(self):
        self.assertIn("no targets", self.refused())
        self.assertIn("unknown check group", self.refused("127.0.0.1", "--checks", "oops"))
        self.assertIn("invalid port", self.refused("127.0.0.1", "--web-ports", "abc"))
        self.assertIn("--threads must be", self.refused("127.0.0.1", "-p", "0"))
        self.assertIn("not in --checks", self.refused("127.0.0.1", "--ports", "ot=502"))
        self.assertIn("add --yes", self.refused("198.18.0.0/15"))

    def test_findings_file_type_is_checked_before_scanning(self):
        self.assertIn("must end in", self.refused("127.0.0.1", "--findings-out", "x.pdf"))

    def test_mistyped_exclusion_is_never_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "exclude.txt"
            f.write_text("192.0.2.30O\n")
            self.assertIn("invalid scope or exclusion", self.refused("192.0.2.0/24", "-e", str(f)))

    def test_terminal_output_has_no_control_codes(self):
        self.assertEqual(webscan_cli.printable("a\x1b[2Jb\r"), "a?[2Jb?")

    def test_scan_writes_output_file(self):
        server = serve()
        try:
            with tempfile.TemporaryDirectory() as d:
                out = Path(d) / "r.csv"
                with mock.patch.object(webscan_job, "SCANS_DIR", Path(d)), \
                     mock.patch.object(webscan_cli, "SCANS_DIR", Path(d)), \
                     contextlib.redirect_stdout(io.StringIO()) as text:
                    code = webscan_cli.main(["127.0.0.1", "--web-ports", str(server.server_address[1]),
                                             "--checks", "none", "-o", str(out)])
                self.assertEqual(code, 0)
                self.assertIn("Test page", out.read_text())
                self.assertIn("1 web endpoint(s)", text.getvalue())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
