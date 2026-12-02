"""CVEs arranged by scan result. Uses the database that ships with the source; sends nothing."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import webscan_vulns  # noqa: E402


class ByResult(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = Path(cls.dir.name) / "vulndb.sqlite"
        shutil.copy(HERE / "vulndb.sqlite", cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def run_rows(self, *rows):
        base = {"url": "", "server": "", "greetings": "", "name": "", "checked": "none"}
        return webscan_vulns.by_result([{**base, **r} for r in rows], paths=[self.db])

    def names(self, got, entry, where):
        return [(got["software"][p["key"]]["name"], p["port"]) for p in entry[where]]

    def test_server_header_stays_with_its_own_result(self):
        got = self.run_rows(
            {"ip": "192.0.2.1", "port": 80, "url": "http://a.test:80", "name": "a.test", "server": "Apache/2.4.49"},
            {"ip": "192.0.2.1", "port": 80, "url": "http://b.test:80", "name": "b.test", "server": "nginx/1.18.0"},
            {"ip": "192.0.2.2", "port": 80, "url": "http://192.0.2.2:80"})
        a, b, none = got["results"]
        self.assertEqual([n for n, _ in self.names(got, a, "here")], ["Apache HTTP Server 2.4.49"])
        self.assertNotIn("Apache HTTP Server 2.4.49", [n for n, _ in self.names(got, b, "here")])
        self.assertEqual((none["here"], none["elsewhere"]), ([], []))
        apache = got["software"][a["here"][0]["key"]]
        self.assertIn("CVE-2021-41773", [c["id"] for c in apache["cves"]])
        self.assertTrue(apache["cves"][0]["kev"])      # known exploited are listed first

    def test_every_cve_has_a_short_title(self):
        got = self.run_rows({"ip": "192.0.2.1", "port": 80, "url": "http://a.test:80", "server": "Apache/2.4.49"})
        cves = next(iter(got["software"].values()))["cves"]
        self.assertTrue(all(0 < len(c["title"]) <= webscan_vulns.TITLE_MAX + 3 for c in cves))
        self.assertEqual(next(c for c in cves if c["id"] == "CVE-2021-41773")["title"], "Path traversal")

    def test_title_from_the_description_when_the_type_says_nothing(self):
        title = webscan_vulns.short_title
        self.assertEqual(title("CWE-20", "A flaw was found in Thing 1.2.3. It does more."), "Flaw in Thing 1.2.3")
        self.assertEqual(title("", ""), "No description")
        long = title("NVD-CWE-noinfo", "word " * 60)
        self.assertTrue(long.endswith("...") and len(long) <= webscan_vulns.TITLE_MAX + 3)
        self.assertEqual(title("NVD-CWE-Other CWE-787", "x"), "Out-of-bounds write")

    def test_greeting_belongs_to_its_port_not_the_web_page(self):
        greeting = "22: SSH-2.0-OpenSSH_7.4"
        got = self.run_rows(
            {"ip": "192.0.2.1", "port": 80, "url": "http://192.0.2.1:80", "greetings": greeting},
            {"ip": "192.0.2.1", "port": 443, "url": "https://192.0.2.1:443", "greetings": greeting},
            {"ip": "192.0.2.9", "port": 80, "url": "http://192.0.2.9:80"})
        for entry in got["results"][:2]:
            self.assertEqual(entry["here"], [])
            self.assertEqual(self.names(got, entry, "elsewhere"), [("OpenSSH 7.4", "22")])
        self.assertEqual(got["results"][2]["elsewhere"], [])       # another address gets nothing

    def test_unrecognised_banner_is_reported_not_called_safe(self):
        got = self.run_rows({"ip": "192.0.2.1", "port": 80, "url": "http://192.0.2.1:80", "server": "MysteryBox"})
        self.assertEqual(got["results"][0]["unread"], ["MysteryBox"])

    def test_without_a_database(self):
        got = webscan_vulns.by_result([], paths=[Path(self.dir.name) / "missing.sqlite"])
        self.assertFalse(got["available"])


if __name__ == "__main__":
    unittest.main()
