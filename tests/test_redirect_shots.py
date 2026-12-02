"""Which redirect destinations may be pictured. No browser is started; DNS is replaced."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_job  # noqa: E402
import webscan_shots  # noqa: E402
import webscan_targets  # noqa: E402
from webscan_targets import parse_exclusions, redirect_destination  # noqa: E402

DNS = {"example.com": "192.0.2.1", "www.example.com": "192.0.2.2", "api.example.com": "192.0.2.3", "other.test": "198.51.100.9"}
WEB = [(80, "http"), (443, "https")]
SCOPE = "example.com\nwww.example.com\napi.example.com:8443\n203.0.113.0/24"


class Rules(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(webscan_targets, "resolve_domain", DNS.get)
        patch.start()
        self.addCleanup(patch.stop)

    def check(self, url, excl="", scope=SCOPE):
        return redirect_destination(url, scope, parse_exclusions(excl), WEB)

    def test_allowed(self):
        self.assertEqual(self.check("https://Example.com/login"), ("192.0.2.1", ""))
        self.assertEqual(self.check("http://203.0.113.5/"), ("203.0.113.5", ""))

    def test_refused(self):
        cases = {"https://other.test/": "not in your scope", "https://sub.example.com/": "not in your scope",
                 "http://192.0.2.1/": "not in your scope",        # only the name is listed, not the address
                 "https://example.com:8443/": "port 8443", "https://api.example.com/": "port 443",
                 "http://203.0.113.5:502/": "OT port", "ftp://example.com/": "plain http",
                 "https://example.com@other.test/": "plain http", "https://example.com:99999/": "usable",
                 "http://[::1]/": "not in your scope"}
        for url, reason in cases.items():
            with self.subTest(url=url):
                address, why = self.check(url)
                self.assertIsNone(address)
                self.assertIn(reason, why)

    def test_wildcard_covers_its_own_domain_only(self):
        for scope in ("*.example.com", "# *.example.com: 1 subdomain(s) found. Delete any.\nwww.example.com"):
            with self.subTest(scope=scope):
                self.assertEqual(self.check("https://example.com/", scope=scope), ("192.0.2.1", ""))
                self.assertEqual(self.check("https://api.example.com/", scope=scope), ("192.0.2.3", ""))
                self.assertIn("not in your scope", self.check("https://other.test/", scope=scope)[1])
                self.assertIn("port 8443", self.check("https://example.com:8443/", scope=scope)[1])
                self.assertIn("excluded", self.check("https://example.com/", "192.0.2.1", scope)[1])

    def test_lookalikes_and_commented_lines_give_nothing(self):
        names = {"notexample.com": "198.51.100.9", "example.com.other.test": "198.51.100.9",
                 "example.com": "192.0.2.1"}
        with mock.patch.object(webscan_targets, "resolve_domain", names.get):
            for url in ("https://notexample.com/", "https://example.com.other.test/"):
                self.assertIsNone(self.check(url, scope="*.example.com")[0])
            for scope in ("# *.example.com", "# *.example.com is off limits", "192.0.2.9  # *.example.com"):
                self.assertIsNone(self.check("https://example.com/", scope=scope)[0], scope)

    def test_the_search_writes_a_heading_that_is_recognised(self):
        import webscan_subdomains
        with mock.patch.object(webscan_subdomains, "find", return_value={"found": [], "notes": []}):
            scope = webscan_subdomains.expand_scope("*.Example.com")["scope"]
        self.assertEqual(webscan_targets.wildcard_domains(scope), {"example.com"})

    def test_excluded_address(self):
        self.assertEqual(self.check("https://example.com/", excl="192.0.2.1"), (None, "its address is excluded"))

    def test_job_pictures_only_in_scope_destinations(self):
        job = webscan_job.ScanJob(SCOPE, "", 1, 1, 1, "t", (200, 301), WEB, {}, False, shot_codes=(301,))
        row = {"ip": "192.0.2.2", "port": 80, "url": "http://www.example.com:80", "status": 301,
               "name": "www.example.com", "redirect": "https://example.com/"}
        with mock.patch.object(webscan_shots, "take_screenshot", return_value=True) as shot:
            job._picture(row)
            job._picture(dict(row, redirect="https://other.test/"))
            job._picture(dict(row, redirect=""))
        shot.assert_called_once()
        self.assertEqual(shot.call_args.args[0], "https://example.com/")
        self.assertEqual(shot.call_args.kwargs, {"ip": "192.0.2.1", "only_host": True})
        log = " ".join(job.logs)
        self.assertIn("saved of https://example.com/", log)
        self.assertIn("not in your scope", log)
        self.assertIn("did not say where", log)


if __name__ == "__main__":
    unittest.main()
