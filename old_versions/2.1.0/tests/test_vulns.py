"""Version matching and findings. Matching tests use a tiny made-up database (IDs that
cannot be real CVEs), so they do not change when the real one is rebuilt. A few checks
on the shipped database are skipped if it is not there."""
import contextlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import build_vulndb
import webscan_vulns as v

REAL = ROOT / "vulndb.sqlite"


def tiny_db(path, built="2000-01-01", schema="1"):
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.executescript(build_vulndb.SCHEMA)
        db.executemany("INSERT INTO meta VALUES(?,?)", [("schema", schema), ("built", built), ("attack_version", "t"),
                                                        ("kev_version", "t"), ("epss_date", "t")])
        net, local = "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:L/AC:L"
        for cve, cvss, vector, kev, epss in [("TEST-1", 5.0, net, 0, 0.1), ("TEST-2", 9.0, net, 1, 0.5),
                                             ("TEST-3", 7.0, local, 0, 0.9)]:
            db.execute("INSERT INTO cves VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (cve, "made up <script>", cvss, "x", vector, "", "", "", kev, "", epss, 0))
        rows = [("TEST-1", "nginx", None, "1.0.0", None, None, "1.2.0", 0),
                ("TEST-2", "nginx", "1.1.5", None, None, None, None, 0),
                ("TEST-3", "nginx", None, None, None, "1.1.5", None, 1)]
        db.executemany("INSERT INTO ranges VALUES(?,?,?,?,?,?,?,?)", rows)
        for t in ("T1190", "T1210", "T1021.004", "T0883"):
            db.execute("INSERT INTO techniques VALUES(?,?,?,?,?)", (t, "name " + t, "x", "", "javascript:alert(1)"))
        db.commit()
    return path


def row(**kw):
    base = {"ip": "192.0.2.10", "port": "80", "url": "http://192.0.2.10:80", "server": "", "greetings": "",
            "checked": "none"}
    return {**base, **kw}


class Versions(unittest.TestCase):
    def test_order(self):
        order = ["1.0.9", "1.1.0-rc1", "1.1", "1.1.1", "1.1.1a", "1.1.1k", "1.1.2", "1.10.0"]
        keys = [v.version_key(x) for x in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(v.version_key("2.0"), v.version_key("2.0.0"))
        self.assertLess(v.version_key("9.0.0-milestone1"), v.version_key("9.0.0"))

    def test_range_edges(self):
        r = (None, "1.0.0", None, None, "1.2.0")          # from 1.0.0 up to, not including, 1.2.0
        self.assertEqual([v.in_range(x, *r) for x in ("0.9.9", "1.0.0", "1.1.9", "1.2.0")], [False, True, True, False])
        r = (None, None, "1.0.0", "1.2.0", None)
        self.assertEqual([v.in_range(x, *r) for x in ("1.0.0", "1.0.1", "1.2.0", "1.2.1")], [False, True, True, False])

    def test_openssh_patch_level_that_changes_the_answer_is_borderline(self):
        upto = (None, "8.6", None, "9.8", None)
        self.assertEqual(v.match_range("openssh", "9.8p1", upto), "borderline")
        self.assertEqual(v.match_range("openssh", "9.5p1", upto), "yes")
        self.assertIsNone(v.match_range("openssh", "9.9p1", upto))
        self.assertEqual(v.match_range("openssh", "8.5p1", ("8.5-p1", None, None, None, None)), "yes")


class Banners(unittest.TestCase):
    def test_identify(self):
        cases = {"Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3": {("apache", "2.4.49"), ("openssl", "1.1.1k"), ("php", "7.4.3")},
                 "SSH-2.0-OpenSSH_for_Windows_9.5": {("openssh", "9.5")},
                 "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3": {("openssh", "8.9p1")},
                 "220 (vsFTPd 3.0.3)": {("vsftpd", "3.0.3")},
                 "Microsoft-IIS/10.0": {("iis", "10.0")},
                 "nginx": set(), "Apache-Coyote/1.1": set(), "BaseHTTP/0.6 Python/3.12.10": set()}
        for text, want in cases.items():
            self.assertEqual(set(v.identify(text)), want, text)


class Findings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = tiny_db(Path(self.dir.name) / "t.sqlite")

    def tearDown(self):
        self.dir.cleanup()

    def analyze(self, *rows):
        return v.analyze(list(rows), [self.db])

    def test_matches_are_ordered_and_labelled(self):
        f = self.analyze(row(server="nginx/1.1.5"))["versions"][0]
        self.assertEqual([c["id"] for c in f["cves"]], ["TEST-2", "TEST-1", "TEST-3"])    # KEV, then clear, then doubtful
        self.assertEqual((f["confidence"], f["cve_count"], f["kev_count"], f["places"]),
                         ("medium", 3, 1, ["192.0.2.10:80"]))
        self.assertTrue(f["cves"][2]["conditional"])
        self.assertEqual(f["attack"]["technique"]["id"], "T1190")

    def test_distro_build_is_low_confidence(self):
        f = self.analyze(row(server="nginx/1.1.5 (Ubuntu)"))["versions"][0]
        self.assertEqual(f["confidence"], "low")
        self.assertIn("back-ported", " ".join(f["caveats"]))

    def test_vague_version_is_not_compared(self):
        f = self.analyze(row(server="nginx/1.1"))["versions"][0]
        self.assertEqual((f["compared"], f["cve_count"]), (False, 0))

    def test_unknown_banner_is_reported_not_hidden(self):
        r = self.analyze(row(server="MysteryServer 1.0"))
        self.assertEqual((r["versions"], r["unrecognised_count"]), ([], 1))

    def test_greeting_uses_its_own_port(self):
        f = self.analyze(row(greetings="2222: nginx/1.1.5"))["versions"][0]
        self.assertEqual((f["places"], f["attack"]["technique"]["id"]), (["192.0.2.10:2222"], "T1210"))

    def test_exposures_only_from_checked_groups(self):
        r = self.analyze(row(checked="common ot", common_ports="22", ot_ports="502", remote_ports="3389"))
        titles = [e["title"] for e in r["exposures"]]
        self.assertEqual(titles, ["OT / ICS port open", "SSH port open", "Web service answered"])

    def test_untrusted_attack_url_is_dropped(self):
        self.assertEqual(self.analyze(row())["exposures"][0]["technique"]["url"], "")

    def test_csv_neutralises_formulas(self):
        r = self.analyze(row(greetings='21: =HYPERLINK("x") nginx/1.1.5'))
        r["versions"][0]["evidence"] = ["=1+1"]
        self.assertIn("'=1+1", v.findings_csv(r))

    def test_newest_usable_database_wins(self):
        d = Path(self.dir.name)
        new = tiny_db(d / "new.sqlite", built="2001-01-01")
        wrong = tiny_db(d / "wrong.sqlite", built="2999-01-01", schema="99")
        broken = d / "broken.sqlite"
        broken.write_text("not a database")
        db, meta = v.open_db([self.db, broken, wrong, new, d / "missing"])
        db.close()
        self.assertEqual(meta["built"], "2001-01-01")

    def test_no_database(self):
        self.assertFalse(v.analyze([row()], [Path(self.dir.name) / "none"])["available"])

    def test_result_is_json_safe(self):
        json.dumps(self.analyze(row(server="nginx/1.1.5")))


@unittest.skipUnless(REAL.is_file(), "vulndb.sqlite has not been built")
class ShippedDatabase(unittest.TestCase):
    def ids(self, product, version):
        db, _ = v.open_db([REAL])
        with contextlib.closing(db):
            return {c["id"] for c in v.cve_matches(db, product, version)}

    def test_well_known_cases(self):
        self.assertIn("CVE-2021-41773", self.ids("apache", "2.4.49"))
        self.assertNotIn("CVE-2021-41773", self.ids("apache", "2.4.48"))
        self.assertIn("CVE-2011-2523", self.ids("vsftpd", "2.3.4"))
        self.assertNotIn("CVE-2011-2523", self.ids("vsftpd", "3.0.3"))
        self.assertIn("CVE-2021-23017", self.ids("nginx", "1.18.0"))
        self.assertNotIn("CVE-2021-23017", self.ids("nginx", "1.21.0"))

    def test_rules_agree_with_attack(self):
        db, _ = v.open_db([REAL])
        with contextlib.closing(db):
            build_vulndb.check_rules(db)


if __name__ == "__main__":
    unittest.main()
