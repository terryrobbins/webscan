"""Shared settings and defaults for WebScan.

CHECK_GROUPS is the list of optional port checks. To add one, add an entry here;
the scanner, CSV, exports, comparison and Settings page all read this list.
"""
from pathlib import Path

APP_NAME = "WebScan"
VERSION = "1.1"
# Status codes that can be pictured. A redirect has no page of its own, so its destination is
# pictured, and only when that is in the scope (see redirect_destination).
SHOT_CODES = (200, 301, 302, 303, 307, 308, 401, 403, 404, 500, 503)
DATA_DIR = Path.home() / "WebScan"
SCANS_DIR = DATA_DIR / "scans"

WEB = [(80, "http"), (443, "https"), (8080, "http"), (8443, "https")]
TLS_PORTS = {443, 4443, 8443, 9443, 10443}

COMMON = [21, 22, 23, 25, 80, 110, 139, 443, 445, 3389]
OT = [102, 502, 1911, 2404, 4840, 9600, 18245, 20000, 34964, 44818]

# "on" is the default state. "names" label ports in the UI.
CHECK_GROUPS = [
    {"id": "common", "label": "Common ports", "on": True, "ports": COMMON,
     "help": "Everyday services: FTP, SSH, Telnet, mail, web, file sharing, RDP.",
     "names": {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3",
               139: "NetBIOS", 443: "HTTPS", 445: "SMB", 3389: "RDP"}},
    {"id": "ot", "label": "OT / ICS ports", "on": False, "ports": OT,
     "help": "Industrial control protocols. Turn on only if your authorization covers OT equipment.",
     "names": {102: "Siemens S7", 502: "Modbus", 1911: "Niagara Fox", 2404: "IEC-104", 4840: "OPC UA",
               9600: "OMRON FINS", 18245: "GE SRTP", 20000: "DNP3", 34964: "PROFINET", 44818: "EtherNet/IP"}},
    {"id": "remote", "label": "Remote access ports", "on": False,
     "ports": [22, 23, 3389, 5900, 5985, 5986],
     "help": "SSH, Telnet, RDP, VNC and Windows remote management.",
     "names": {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM TLS"}},
    {"id": "database", "label": "Database ports", "on": False,
     "ports": [1433, 1521, 3306, 5432, 6379, 9200, 27017],
     "help": "Common database and search servers.",
     "names": {1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
               9200: "Elasticsearch", 27017: "MongoDB"}},
    {"id": "custom", "label": "Custom ports", "on": False, "ports": [],
     "help": "Your own list. Does nothing until you enter ports.", "names": {}},
]
GROUP_IDS = [g["id"] for g in CHECK_GROUPS]

# The first nine columns keep their original order so older tools can still read the CSV.
# "checked" lists the groups that were really checked, so blank never has to mean "not checked".
COLUMNS = (["ip", "port", "url", "status", "title", "server", "ot_ports", "ot_count", "common_ports"]
           + [f"{g}_ports" for g in GROUP_IDS if g not in ("ot", "common")] + ["greetings", "checked", "name", "category", "redirect"])
LEGACY_CHECKED = "common ot"   # older CSVs have no "checked" column and always checked these two

MAX_PER_HOST = 10
GREETING_WAIT = 2.0     # seconds to listen for a service greeting; nothing is sent
