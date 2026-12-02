"""Page categories, worked out from the one response a scan already has. Nothing is sent.

A category is a hint for sorting through results, read from what the page says about itself.
It can be wrong, and a blank one only means no rule matched. These rules are WebScan's own.
"""
import re

LOGIN = "Login page"

# Device types, first match wins. Matched against the title, the Server header and the
# sign-in realm only: words in the page text are too often about some other device.
DEVICES = [
    ("Printer", r"laserjet|officejet|pagewide|deskjet|jetdirect|hp-chaisoe|\blexmark\b|\bkyocera\b|\bricoh\b"
                r"|web image monitor|\bxerox\b|centreware|konica ?minolta|pagescope|epsonnet|epson_linux"
                r"|\bbrother (?:hl|mfc|dcp)-|\bcups/\d"),
    ("Camera", r"hikvision|dnvrs-webs|\bdahua\b|net ?surveillance|\bvivotek\b|\bamcrest\b|\breolink\b"
               r"|\baxis [mpqf]\d{4}|\b(?:network|ip) ?camera\b|\bipcam(?:era)?\b|\bwebcamxp\b"),
    ("Server management", r"\bidrac\d?\b|integrated dell remote access|\bilo ?\d\b|\bhpe? ilo\b|integrated lights-out"
                          r"|\bipmi\b|\bvmware esxi\b|proxmox virtual environment"),
    ("Storage", r"\bsynology\b|\bdiskstation\b|\bqnap\b|\btruenas\b|\bfreenas\b"),
    ("Router", r"routeros|cisco[- ]router|\b(?:wireless|wi-?fi) router\b"
               r"|\brouter (?:log ?in|sign[ -]?in|admin|configuration|setup)\b"),
    ("Network device", r"mikrotik|ubiquiti|\bunifi\b|\bairos\b|\bedgeos\b|cisco[- ](?:asa|ios|switch)"
                       r"|fortigate|fortios|\bpfsense\b|\bopnsense\b|sonicwall|\bnetgear\b|\btp-link\b|\bd-link\b"
                       r"|\blinksys\b|\bjuniper\b|\bj-web\b|\baruba\b|watchguard|globalprotect|\bzyxel\b|\bopenwrt\b"
                       r"|\bluci\b"),
]
_DEVICES = [(label, re.compile(pattern, re.I)) for label, pattern in DEVICES]
_LOGIN_TITLE = re.compile(r"\b(?:log[ -]?in|log[ -]?on|sign[ -]?in)\b", re.I)
_PASSWORD_BOX = re.compile(rb"<input\b[^>]*?\btype\s*=\s*[\"']?password\b", re.I)


def categorize(title="", server="", realm="", body=b"", status=0):
    """Labels joined with "; ", for example "Printer; Login page", or ""."""
    found = []
    text = "\n".join((title or "", server or "", realm or ""))
    for label, pattern in _DEVICES:
        if pattern.search(text):
            found.append(label)
            break
    # A password box, a title that says so, or the server asking for a sign-in
    if _PASSWORD_BOX.search(body or b"") or _LOGIN_TITLE.search(title or "") or (status == 401 and realm):
        found.append(LOGIN)
    return "; ".join(found)
