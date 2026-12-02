"""Assessment reports. Uses the database that ships with the source; sends nothing."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import webscan_report  # noqa: E402

BASE = {"url": "", "server": "", "greetings": "", "name": "", "checked": "common", "title": "", "category": "",
        "common_ports": "", "status": 200, "port": 80}
ROWS = [
    {**BASE, "ip": "192.0.2.1", "url": "http://192.0.2.1:80", "server": "Apache/2.4.49", "common_ports": "23 80"},
    {**BASE, "ip": "192.0.2.2", "url": "http://192.0.2.2:80", "title": "Router <script>x</script>",
     "category": "Login page", "server": "<b>odd</b>"},
]


class Reports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        shutil.copy(HERE / "vulndb.sqlite", Path(cls.dir.name) / "vulndb.sqlite")
        cls.paths = [Path(cls.dir.name) / "vulndb.sqlite"]

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def build(self, audience, rows=ROWS):
        return webscan_report.build("scan_20261201_120000.csv", rows, audience, self.paths)

    def test_executive_is_plain(self):
        page = self.build("executive")
        self.assertIn('class="lvl High"', page)
        self.assertIn("weaknesses attackers are actively using", page)
        self.assertIn("send passwords without encryption", page)
        self.assertNotIn("CVE-", page)                 # no technical identifiers for leadership
        self.assertIn("did not cover", page)

    def test_technical_has_the_details(self):
        page = self.build("technical")
        for text in ("CVE-2021-41773", "192.0.2.1:80", "T1040", "Appendix", "not verified", "Path traversal"):
            self.assertIn(text, page)

    def test_banners_are_escaped(self):
        page = self.build("technical")
        self.assertNotIn("<script>x</script>", page)
        self.assertNotIn("<b>odd</b>", page)

    def test_nothing_found_is_low_and_still_lists_limits(self):
        page = self.build("executive", [{**BASE, "ip": "192.0.2.9", "url": "http://192.0.2.9:80"}])
        self.assertIn('class="lvl Low"', page)
        self.assertIn("did not cover", page)

    def test_plextrac_csv(self):
        import csv
        import io
        text = webscan_report.plextrac_csv("s.csv", ROWS, self.paths)
        found = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(list(found[0]), webscan_report.PLEXTRAC_COLUMNS)
        apache = next(f for f in found if "Apache" in f["title"])
        self.assertEqual((apache["severity"], apache["status"], apache["affected_assets"]),
                         ("Critical", "Open", "192.0.2.1"))
        self.assertIn("CVE-2021-41773", apache["cve"])
        self.assertTrue(all(f["severity"] in ("Informational", "Low", "Medium", "High", "Critical") for f in found))
        self.assertTrue(all(f["title"] and f["description"] for f in found))

    def test_dark_by_default_light_when_asked(self):
        self.assertIn('<html lang="en" class="dark">', self.build("executive"))
        light = webscan_report.build("s.csv", ROWS, "technical", self.paths, dark=False)
        self.assertNotIn('class="dark"', light)
        self.assertIn("@media print", light)

    def test_unknown_audience_is_refused(self):
        with self.assertRaises(ValueError):
            self.build("everyone")


if __name__ == "__main__":
    unittest.main()
