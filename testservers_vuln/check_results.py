"""Compare WebScan's findings for the decoys with what should be there.
Expected results come from the published affected versions of each flaw.
usage: check_results.py <WebScan source folder> <scan.csv>"""
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import webscan_results
import webscan_vulns

result = webscan_vulns.analyze(webscan_results.parse_scan_rows(Path(sys.argv[2]).read_text(encoding="utf-8")))
at = {}
for item in result["items"]:
    if item["type"] == "cve":
        for place in result["locations"][item["group"]]:
            at.setdefault(int(place.rsplit(":", 1)[1]), {})[item["name"]] = item
fails = []


def check(ok, text, info=""):
    """Print PASS or FAIL for one expectation and remember the failures."""
    print(("PASS  " if ok else "FAIL  ") + text + (f"   [{info}]" if info else ""))
    if not ok:
        fails.append(text)


def found(port, cve, label, access=None, kev=None, conf=None):
    """Check that a CVE is listed for a port, with the expected access, known-exploited flag and confidence."""
    i = at.get(port, {}).get(cve)
    if not i:
        return check(False, f"{port} {label}: {cve} should be listed", "missing")
    got = f"access={i['access']}, kev={i['kev']}, confidence={i['confidence']}"
    ok = ((access is None or i["access"] == access) and (kev is None or i["kev"] == kev)
          and (conf is None or i["confidence"] == conf))
    want = ", ".join(f"{k} {v}" for k, v in (("access", access), ("known exploited", kev), ("confidence", conf)) if v is not None)
    check(ok, f"{port} {label}: {cve} listed" + (f" ({want})" if want else ""), got)


def absent(port, cve, label):
    """Check that a CVE is not listed for a port (the decoy's version is already fixed)."""
    check(cve not in at.get(port, {}), f"{port} {label}: {cve} must NOT be listed (fixed in this version)")


print("--- vulnerable versions must be found")
found(18101, "CVE-2021-41773", "Apache 2.4.49 path traversal", access="initial", kev=True)
found(18101, "CVE-2021-42013", "Apache 2.4.49 follow-up flaw", access="initial", kev=True)
found(18103, "CVE-2021-23017", "nginx 1.18.0 resolver flaw", access="initial")
found(18105, "CVE-2014-0160", "OpenSSL 1.0.1f Heartbleed (leaks data; not by itself a way in)", access="unmapped", kev=True)
found(18107, "CVE-2024-4577", "PHP 8.1.0 CGI argument injection", access="initial", kev=True)
found(18121, "CVE-2011-2523", "vsftpd 2.3.4 backdoor", access="initial")
found(18123, "CVE-2024-6387", "OpenSSH 8.9p1 Ubuntu regreSSHion", access="initial", conf="low")
found(18125, "CVE-2019-10149", "Exim 4.91 remote command execution", access="initial", kev=True)
found(18126, "CVE-2015-3306", "ProFTPD 1.3.5 mod_copy", access="initial")
print("--- patched versions must not show the fixed flaw")
absent(18102, "CVE-2021-41773", "Apache 2.4.51")
absent(18102, "CVE-2021-42013", "Apache 2.4.51")
absent(18104, "CVE-2021-23017", "nginx 1.21.0")
absent(18106, "CVE-2014-0160", "OpenSSL 1.0.1g")
absent(18108, "CVE-2024-4577", "PHP 8.1.29")
absent(18122, "CVE-2011-2523", "vsftpd 3.0.5")
i = at.get(18124, {}).get("CVE-2024-6387")
check(i is None, "18124 OpenSSH 9.9p2: CVE-2024-6387 must NOT be listed (fixed in this version)")
print("--- things WebScan cannot judge must be admitted, not guessed")
check(18109 not in at and any(v["version"] == "2.4" and not v["compared"] for v in result["versions"]),
      "18109 'Apache/2.4' is marked not compared")
unknown = {x["text"] for x in result["unrecognised"]}
for port, banner in [(18110, "nginx"), (18111, "MysteryServer/9.9"), (18112, "Apache-Coyote/1.1")]:
    check(port not in at and banner in unknown, f"{port} '{banner}' is listed as not checked for CVEs")

print(f"\n{len(result['items'])} findings from {len(at)} banners with CVEs. Failed checks: {len(fails)}")
for f in fails:
    print("   -", f)
