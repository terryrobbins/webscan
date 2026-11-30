"""Version matching and findings. Matching tests use a tiny made-up database (IDs that
cannot be real CVEs), so they do not change when the real one is rebuilt. A few checks
on the shipped database are skipped if it is not there."""
import contextlib
import csv
import io
import json
import sqlite3
import sys
import tempfile
import unittest
import xml.dom.minidom
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import build_vulndb
import webscan_export as x
import webscan_vulns as v

REAL = ROOT / "vulndb.sqlite"


def tiny_db(path, built="2000-01-01", schema="2"):
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.executescript(build_vulndb.SCHEMA)
        db.executemany("INSERT INTO meta VALUES(?,?)", [("schema", schema), ("built", built), ("attack_version", "t"),
                                                        ("kev_version", "t"), ("epss_date", "t")])
        net = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        local = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        for cve, cvss, vector, kev, epss in [("TEST-1", 5.0, net, 0, 0.1), ("TEST-2", 9.0, net, 1, 0.5),
                                             ("TEST-3", 7.0, local, 0, 0.9)]:
            db.execute("INSERT INTO cves VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (cve, "made up <script>", cvss, "x", vector, "", "", "", kev, "", epss, 0))
        rows = [("TEST-1", "nginx", None, "1.0.0", None, None, "1.2.0", 0),
                ("TEST-2", "nginx", "1.1.5", None, None, None, None, 0),
                ("TEST-3", "nginx", None, None, None, "1.1.5", None, 1)]
        db.executemany("INSERT INTO ranges VALUES(?,?,?,?,?,?,?,?)", rows)
        for pos, (short, name) in enumerate([("initial-access", "Initial Access"), ("lateral-movement", "Lateral Movement"),
                                             ("privilege-escalation", "Privilege Escalation")]):
            db.execute("INSERT INTO tactics VALUES(?,?,?,?,?)", ("x", short, f"TA-{pos}", name, pos))
        for t, tactic in [("T1190", "initial-access"), ("T1210", "lateral-movement"), ("T1068", "privilege-escalation"),
                          ("T1133", "initial-access"), ("T1021.004", "lateral-movement"), ("T0883", "initial-access")]:
            db.execute("INSERT INTO techniques VALUES(?,?,?,?,?)", (t, "name " + t, "x", tactic, "javascript:alert(1)"))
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


class Access(unittest.TestCase):
    def check(self, vector, want):
        self.assertEqual(v.access_of(vector)[0], want, vector)

    def v3(self, av="N", pr="N", ui="N", c="H", i="H", a="H"):
        return f"CVSS:3.1/AV:{av}/AC:L/PR:{pr}/UI:{ui}/S:U/C:{c}/I:{i}/A:{a}"

    def test_initial_access_needs_all_of_it(self):
        self.check(self.v3(), "initial")
        self.check(self.v3(a="N"), "initial")
        self.check(self.v3(pr="L"), "lateral")                  # needs an account
        self.check(self.v3(av="A"), "lateral")                  # needs to be on the same segment
        self.check(self.v3(ui="R"), "unmapped")                 # needs a user to act
        self.check(self.v3(i="N"), "unmapped")                  # reads data only
        self.check(self.v3(c="L", i="L", a="L"), "unmapped")
        self.check(self.v3(av="P"), "unmapped")

    def test_denial_of_service_is_impact_not_access(self):
        self.check(self.v3(c="N", i="N"), "impact")
        self.check(self.v3(c="N", i="N", a="N"), "unmapped")

    def test_local_flaw_is_privilege_escalation(self):
        self.check(self.v3(av="L", pr="L"), "privesc")
        self.check(self.v3(av="L", pr="L", i="N"), "privesc")

    def test_old_and_new_score_versions(self):
        self.check("AV:N/AC:L/Au:N/C:C/I:C/A:C", "initial")
        self.check("AV:N/AC:L/Au:N/C:P/I:P/A:P", "unmapped")    # too coarse to tell
        self.check("AV:N/AC:L/Au:S/C:C/I:C/A:C", "lateral")
        self.check("AV:N/AC:L/Au:N/C:N/I:N/A:P", "impact")
        self.check("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "initial")
        self.check("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", "impact")

    def test_client_side_openssh_flaws_are_spotted(self):
        # shortened from real NVD descriptions
        for text in ("ssh in OpenSSH before 10.4 can have a use-after-free (This outcome occurs only on the client side.)",
                     "In OpenSSH before 10.3, a file downloaded by scp may be installed setuid or setgid",
                     "The PKCS#11 feature in ssh-agent in OpenSSH has an untrustworthy search path"):
            self.assertTrue(v.looks_client_side("openssh", text), text)
        for text in ("There is a race condition which can lead sshd to handle some signals unsafely",
                     "sshd in OpenSSH lacks a workaround; scp is not affected",
                     "OpenSSH before 10.3 mishandles the authorized_keys principals option"):
            self.assertFalse(v.looks_client_side("openssh", text), text)
        self.assertFalse(v.looks_client_side("nginx", "a client-side problem"))

    def test_no_score_is_never_guessed(self):
        self.check("", "unmapped")
        self.check("nonsense", "unmapped")


class Findings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = tiny_db(Path(self.dir.name) / "t.sqlite")

    def tearDown(self):
        self.dir.cleanup()

    def analyze(self, *rows):
        return v.analyze(list(rows), [self.db])

    def cves(self, result):
        return [i for i in result["items"] if i["type"] == "cve"]

    def test_items_are_ordered_and_tied_to_tactics(self):
        r = self.analyze(row(server="nginx/1.1.5"))
        cves = self.cves(r)
        self.assertEqual([(i["name"], i["cvss"]) for i in cves], [("TEST-2", 9.0), ("TEST-3", 7.0), ("TEST-1", 5.0)])
        self.assertEqual([i["access"] for i in cves], ["initial", "privesc", "initial"])
        self.assertEqual((cves[0]["techniques"], cves[0]["tactics"]),
                         (["T1190", "T1210"], ["x:initial-access", "x:lateral-movement"]))
        self.assertEqual(cves[1]["tactics"], ["x:privilege-escalation"])
        self.assertEqual([t["name"] for t in r["tactics"]], ["Initial Access", "Lateral Movement", "Privilege Escalation"])
        self.assertEqual([i["order"] for i in r["items"]], list(range(1, len(r["items"]) + 1)))
        self.assertEqual(r["locations"][cves[0]["group"]], ["192.0.2.10:80"])
        self.assertTrue(cves[1]["conditional"])
        self.assertTrue(all(i["type"] == "exposure" for i in r["items"][3:]))          # no score: last

    def test_default_order_is_cvss_then_epss(self):
        def item(name, cvss, epss, access="unmapped", kev=False):
            return {"name": name, "software": "", "cvss": cvss, "epss": epss, "access": access, "kev": kev}
        items = [item("port", None, None, "initial"), item("low-likely", 5.0, 0.99, "initial", True),
                 item("high-rare", 9.8, 0.01), item("high-likely", 9.8, 0.90), item("high-noepss", 9.8, None),
                 item("zero", 0.0, 0.5)]
        self.assertEqual([i["name"] for i in sorted(items, key=v.default_order)],
                         ["high-likely", "high-rare", "high-noepss", "low-likely", "zero", "port"])

    def test_vendor_caution_names_the_word_that_triggered_it(self):
        r = self.analyze(row(server="nginx/1.1.5 (Ubuntu)"))
        self.assertIn('the banner contains "Ubuntu"', " ".join(r["versions"][0]["caveats"]))

    def test_every_address_is_kept(self):
        r = self.analyze(*[row(ip=f"198.51.100.{n}", server="nginx/1.1.5") for n in range(1, 251)])
        first = self.cves(r)[0]
        self.assertEqual((first["count"], len(r["locations"][first["group"]])), (250, 250))

    def test_distro_build_is_low_confidence(self):
        r = self.analyze(row(server="nginx/1.1.5 (Ubuntu)"))
        self.assertEqual((r["versions"][0]["confidence"], self.cves(r)[0]["confidence"]), ("low", "low"))
        self.assertIn("Vendor build", " ".join(r["versions"][0]["caveats"]))

    def test_vague_version_is_not_compared(self):
        r = self.analyze(row(server="nginx/1.1"))
        self.assertEqual((r["versions"][0]["compared"], self.cves(r)), (False, []))

    def test_unknown_banner_is_reported_not_hidden(self):
        r = self.analyze(row(server="MysteryServer 1.0"))
        self.assertEqual((r["versions"], r["unrecognised_count"]), ([], 1))

    def test_greeting_uses_its_own_port(self):
        r = self.analyze(row(greetings="2222: nginx/1.1.5"))
        self.assertEqual(r["locations"][self.cves(r)[0]["group"]], ["192.0.2.10:2222"])

    def test_exposures_only_from_checked_groups(self):
        r = self.analyze(row(checked="common ot", common_ports="22", ot_ports="502", remote_ports="3389"))
        found = {i["name"]: i["access"] for i in r["items"]}
        self.assertEqual(found, {"OT / ICS port open": "initial",
                                 "Remote login port open (a way in if exposed outside)": "initial",
                                 "SSH port open": "lateral", "Web service answered": "initial"})
        self.assertNotIn("192.0.2.10:3389", sum(r["locations"], []))

    def test_untrusted_attack_url_is_dropped(self):
        self.assertTrue(all(t["url"] == "" for t in self.analyze(row())["techniques"].values()))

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


class Exports(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        db = tiny_db(Path(self.dir.name) / "t.sqlite")
        self.result = v.analyze([row(server="nginx/1.1.5"), row(greetings='21: =HYPERLINK("x") <b>')], [db])
        self.items = x.select_findings(self.result)

    def tearDown(self):
        self.dir.cleanup()

    def table(self, items):
        return list(csv.reader(io.StringIO(x.findings_csv(self.result, items))))

    def test_selection_keeps_the_order_on_screen(self):
        ids = [i["id"] for i in self.items][::-1]
        got = x.select_findings(self.result, ids + ["no such finding", ids[0]])
        self.assertEqual([i["id"] for i in got], ids)

    def test_csv_is_one_row_per_finding_with_the_screen_columns(self):
        t = self.table(self.items)
        self.assertEqual(t[0], [h for h, _ in x.FINDING_COLUMNS])
        self.assertEqual(t[0][:x.SHOWN_COLUMNS], ["#", "What it could give", "ATT&CK tactic", "Technique", "Finding",
                                                  "Software", "Where", "CVSS", "EPSS %", "Flags"])
        self.assertEqual(len(t) - 1, len(self.items))
        self.assertIn("Initial Access (TA-0)", t[1][2])

    def test_csv_neutralises_formulas(self):
        cells = self.table([dict(self.items[0], evidence=["=1+1"], about="@x")])[1]
        self.assertIn("'=1+1", cells)
        self.assertIn("'@x", cells)

    def test_xlsx_is_valid_with_two_sheets_and_no_formulas(self):
        data = x.findings_xlsx(self.result, self.items, "scan\x01<&>.csv", "none")
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for part in z.namelist():
                xml.dom.minidom.parseString(z.read(part))
            sheet = z.read("xl/worksheets/sheet1.xml").decode()
            self.assertIn("xl/worksheets/sheet2.xml", z.namelist())
        self.assertNotIn("<f>", sheet)
        self.assertEqual(sheet.count("<row "), len(self.items) + 1)

    def test_html_escapes_everything(self):
        page = x.findings_html(self.result, self.items, "<script>alert(1)</script>", "<img src=x>")
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("made up <script>", page)

    def test_long_address_list_is_shortened_only_where_cells_are_limited(self):
        places = [f"198.51.{n // 250}.{n % 250}:80" for n in range(3000)]
        result = dict(self.result, locations=[places] * len(self.result["locations"]))
        self.assertIn("and 2800 more", x.finding_cells(result, self.items[0], limit=200)[6])
        self.assertEqual(x.finding_cells(result, self.items[0])[6].count(":80"), 3000)

    def test_column_letters_past_z(self):
        self.assertEqual([x._col(n) for n in (0, 25, 26, 27, 51, 52)], ["A", "Z", "AA", "AB", "AZ", "BA"])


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

    def test_client_side_flaw_is_not_called_a_way_in(self):
        r = v.analyze([row(greetings="22: SSH-2.0-OpenSSH_9.5")], [REAL])
        access = {i["name"]: i["access"] for i in r["items"]}
        self.assertEqual((access.get("CVE-2026-60002"), access.get("CVE-2026-35385"), access.get("CVE-2024-6387")),
                         ("unmapped", "unmapped", "initial"))

    def test_rules_agree_with_attack(self):
        db, _ = v.open_db([REAL])
        with contextlib.closing(db):
            build_vulndb.check_rules(db)


if __name__ == "__main__":
    unittest.main()
