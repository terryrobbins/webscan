"""*.domain lines. DNS and crt.sh are replaced, so nothing leaves this computer."""
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webscan_subdomains as subs  # noqa: E402
import webscan_targets as targets  # noqa: E402

DNS = {"www.example.com": ("192.0.2.1",), "vpn.example.com": ("192.0.2.2",),
       "odd-name.example.com": ("192.0.2.3",)}


def fake_dns(table, catch_all=()):
    return lambda name: table.get(name, catch_all)


def reply(entries):
    return mock.patch("urllib.request.urlopen", return_value=io.BytesIO(json.dumps(entries).encode()))


class WildcardLines(unittest.TestCase):
    def test_accepted_forms(self):
        self.assertEqual(targets.split_wildcard("*.Example.com"), ("example.com", None, None))
        self.assertEqual(targets.split_wildcard("*.example.com:8081"), ("example.com", 8081, "http"))
        self.assertEqual(targets.split_wildcard("https://*.example.com"), ("example.com", None, "https"))
        self.assertIsNone(targets.split_wildcard("example.com"))
        self.assertIsNone(targets.split_wildcard("http://example.com/a*b"))
        self.assertIsNone(targets.split_wildcard("example.com/a*b"))

    def test_refused_forms(self):
        for line in ("*", "*.com", "*example.com", "a.*.example.com", "*.*.example.com", "*.co.uk",
                     "*.192.0.2.1", "*.example.com:502", "ftp://*.example.com"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                targets.split_wildcard(line)

    def test_preview_looks_nothing_up(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("looked up")), \
             mock.patch("urllib.request.urlopen", side_effect=AssertionError("sent")):
            info = targets.estimate("*.example.com\n*.Example.com:8443\n192.0.2.9", "")
        self.assertEqual((info["targets"], info["wildcards"], info["invalid"]), (1, ["*.example.com"], []))

    def test_bad_wildcard_is_invalid(self):
        info = targets.estimate("*.com", "")
        self.assertEqual(info["wildcards"], [])
        self.assertEqual(len(info["invalid"]), 1)


class Finding(unittest.TestCase):
    def test_log_names_keeps_only_names_under_the_domain(self):
        entries = [{"name_value": "*.a.example.com\nB.example.com\nexample.com\nevil-example.com",
                    "common_name": "c.example.com.attacker.test"},
                   {"name_value": "x@example.com\n d.example.com#\n", "common_name": None}]
        with reply(entries):
            self.assertEqual(subs.log_names("example.com"), {"a.example.com", "b.example.com"})

    def test_both_sources(self):
        with reply([{"name_value": "odd-name.example.com\ngone.example.com"}]), \
             mock.patch.object(subs, "resolve_all", fake_dns(DNS)):
            result = subs.find("example.com")
        self.assertEqual([f[0] for f in result["found"]],
                         ["odd-name.example.com", "vpn.example.com", "www.example.com"])
        self.assertIn("no IPv4 address", " ".join(result["notes"]))

    def test_logs_off_sends_nothing(self):
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("sent")), \
             mock.patch.object(subs, "resolve_all", fake_dns(DNS)):
            result = subs.find("example.com", cert_logs=False)
        self.assertEqual([f[0] for f in result["found"]], ["vpn.example.com", "www.example.com"])

    def test_log_failure_is_reported_and_guesses_still_run(self):
        for failure in (OSError("502 Bad Gateway"), ValueError("not JSON")):
            with mock.patch("urllib.request.urlopen", side_effect=failure), \
                 mock.patch.object(subs, "resolve_all", fake_dns(DNS)):
                result = subs.find("example.com")
            self.assertEqual(len(result["found"]), 2)
            self.assertIn("could not be searched", result["notes"][0])

    def test_answers_for_any_name(self):
        table = {"vpn.example.com": ("192.0.2.2",), "mail.example.com": ("203.0.113.7",)}
        with reply([{"name_value": "shop.example.com"}]), \
             mock.patch.object(subs, "resolve_all", fake_dns(table, ("203.0.113.7",))):
            result = subs.find("example.com")
        # a different answer is kept, and so is a certificate name with the catch-all answer
        self.assertEqual([f[0] for f in result["found"]], ["shop.example.com", "vpn.example.com"])
        self.assertIn("answers for any name", " ".join(result["notes"]))


class Expanding(unittest.TestCase):
    def expand(self, scope):
        with mock.patch.object(subs, "resolve_all", fake_dns(DNS)):
            return subs.expand_scope(scope, cert_logs=False)

    def test_other_lines_are_kept_and_port_and_scheme_carry_over(self):
        result = self.expand("# mine\n192.0.2.9\n*.example.com:8443  # note\nhttp://*.example.com")
        lines = result["scope"].splitlines()
        self.assertEqual(lines[:2], ["# mine", "192.0.2.9"])
        clean = list(targets._clean_lines(result["scope"]))
        self.assertEqual(clean, ["192.0.2.9", "https://vpn.example.com:8443", "https://www.example.com:8443",
                                 "http://vpn.example.com", "http://www.example.com"])
        self.assertEqual(result["count"], 4)

    def test_nothing_found_leaves_no_target(self):
        result = self.expand("*.nothing.test")
        self.assertEqual(list(targets._clean_lines(result["scope"])), [])
        self.assertEqual(result["count"], 0)

    def test_too_many_domains_stay_as_wildcards(self):
        result = self.expand("\n".join(f"*.d{i}.test" for i in range(subs.MAX_WILDCARDS + 2)))
        self.assertEqual(len(targets.estimate(result["scope"], "")["wildcards"]), 2)


if __name__ == "__main__":
    unittest.main()
