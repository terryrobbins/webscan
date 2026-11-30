"""What WebScan can recognise, and its exposure rules.

PRODUCTS and RULES are WebScan's own choices. CVE records, version ranges, T codes,
M codes and which mitigation applies to which technique come from the official data
that tools/build_vulndb.py downloads.
"""

# id: (name, [NVD CPE vendor:product], [patterns for a Server header or greeting],
#      fewest version numbers needed to compare, note)
_V = r"(\d+(?:\.\d+)+[a-z0-9]*)"
PRODUCTS = {
    "openssh": ("OpenSSH", ["openbsd:openssh"], [r"\bOpenSSH[_/](?:for_Windows_)?" + _V], 2, ""),
    "dropbear": ("Dropbear SSH", ["dropbear_ssh_project:dropbear_ssh", "matt_johnston:dropbear_ssh_server"],
                 [r"\bdropbear[_/]" + _V], 2, ""),
    "nginx": ("nginx", ["f5:nginx", "nginx:nginx"], [r"\bnginx/" + _V], 3, ""),
    "openresty": ("OpenResty", ["openresty:openresty"], [r"\bopenresty/" + _V], 3, ""),
    "apache": ("Apache HTTP Server", ["apache:http_server"], [r"\bApache/" + _V], 3, ""),
    "tomcat": ("Apache Tomcat", ["apache:tomcat"], [r"\bApache[ -]Tomcat/" + _V], 3, ""),
    "iis": ("Microsoft IIS", ["microsoft:internet_information_services", "microsoft:internet_information_server"],
            [r"\bMicrosoft-IIS/" + _V], 2,
            "IIS is patched through Windows updates, so this version does not show the patch level."),
    "php": ("PHP", ["php:php"], [r"\bPHP/" + _V], 3, ""),
    "openssl": ("OpenSSL", ["openssl:openssl"], [r"\bOpenSSL/" + _V], 3, ""),
    "lighttpd": ("lighttpd", ["lighttpd:lighttpd"], [r"\blighttpd/" + _V], 3, ""),
    "jetty": ("Eclipse Jetty", ["eclipse:jetty"], [r"\bJetty\(" + _V, r"\bJetty/" + _V], 3, ""),
    "werkzeug": ("Werkzeug", ["palletsprojects:werkzeug"], [r"\bWerkzeug/" + _V], 3, ""),
    "squid": ("Squid", ["squid-cache:squid"], [r"\bsquid/" + _V], 2, ""),
    "webmin": ("Webmin (MiniServ)", ["webmin:webmin"], [r"\bMiniServ/" + _V], 2,
               "The MiniServ number may not equal the installed Webmin version."),
    "goahead": ("GoAhead", ["embedthis:goahead"], [r"\bGoAhead(?:-Webs)?/" + _V], 3, ""),
    "boa": ("Boa", ["boa:boa"], [r"\bBoa/" + _V], 2, ""),
    "mini_httpd": ("mini_httpd", ["acme:mini_httpd"], [r"\bmini_httpd/" + _V], 2, ""),
    "thttpd": ("thttpd", ["acme:thttpd"], [r"\bthttpd/" + _V], 2, ""),
    "vsftpd": ("vsftpd", ["vsftpd_project:vsftpd", "beasts:vsftpd"], [r"\bvsFTPd " + _V], 3, ""),
    "proftpd": ("ProFTPD", ["proftpd:proftpd"], [r"\bProFTPD " + _V], 3, ""),
    "pureftpd": ("Pure-FTPd", ["pureftpd:pure-ftpd"], [r"\bPure-FTPd " + _V], 3, ""),
    "filezilla": ("FileZilla Server", ["filezilla-project:filezilla_server"],
                  [r"\bFileZilla Server (?:version )?" + _V], 3, ""),
    "exim": ("Exim", ["exim:exim"], [r"\bExim " + _V], 2, ""),
}

# Text showing that a distributor or vendor built the software and may have back-ported fixes
VENDOR_BUILD = (r"ubuntu|debian|raspbian|red ?hat|rhel|centos|fedora|rocky|alma|suse|amazon|oracle linux|"
                r"freebsd|for_Windows|\.el\d|\+deb\d")

# Exposure rules: open port -> technique, with the mitigations WebScan shows for it.
# Every pair is checked against ATT&CK's own "mitigates" links when the database is built.
RULES = [
    {"id": "remote-external", "ports": [22, 23, 3389, 5900, 5985, 5986], "technique": "T1133",
     "mitigations": ["M1032", "M1035", "M1030", "M1042"], "title": "Remote login port open (a way in if exposed outside)",
     "needs": "A way in only if it can be reached from outside your network and an attacker has or guesses a working "
              "login. The scan cannot tell either. Based on the port number only."},
    {"id": "rdp", "ports": [3389], "technique": "T1021.001", "mitigations": ["M1032", "M1035", "M1030"],
     "title": "Remote Desktop port open"},
    {"id": "ssh", "ports": [22], "technique": "T1021.004", "mitigations": ["M1032", "M1018", "M1042"],
     "title": "SSH port open"},
    {"id": "smb", "ports": [445, 139], "technique": "T1021.002", "mitigations": ["M1037", "M1035", "M1027"],
     "title": "SMB / NetBIOS port open"},
    {"id": "vnc", "ports": [5900], "technique": "T1021.005", "mitigations": ["M1037", "M1033", "M1042"],
     "title": "VNC port open"},
    {"id": "winrm", "ports": [5985, 5986], "technique": "T1021.006", "mitigations": ["M1030", "M1026", "M1042"],
     "title": "Windows Remote Management port open"},
    {"id": "cleartext", "ports": [21, 23], "technique": "T1040", "mitigations": ["M1041", "M1032", "M1030"],
     "title": "Port normally used by an unencrypted login service"},
    {"id": "telnet", "ports": [23], "technique": "T1021", "mitigations": ["M1032", "M1018"],
     "title": "Telnet port open (remote login)"},
]
OT_RULE = {"id": "ot", "technique": "T0883", "mitigations": ["M0930"],
           "title": "OT / ICS port open",
           "needs": "Applies only if this is reachable from the internet. The scan cannot tell that."}
WEB_RULE = {"id": "web", "technique": "T1190", "mitigations": ["M1051", "M1030", "M1016"],
            "title": "Web service answered",
            "needs": "Applies if the application is reachable by an attacker, for example from the internet."}

# What a CVE could give an attacker. WebScan estimates this from the CVSS vector; NVD and
# MITRE do not map these CVEs to techniques. "techniques" are (T code, M codes) pairs.
ACCESS = {
    "initial": {"label": "Could give initial access", "techniques": [
        ("T1190", ["M1051", "M1030", "M1016"]),     # reached from outside
        ("T1210", ["M1051", "M1030", "M1042"])]},   # reached from inside the network
    "lateral": {"label": "Could allow lateral movement", "techniques": [("T1210", ["M1051", "M1030", "M1042"])]},
    "privesc": {"label": "Could raise privileges", "techniques": [("T1068", ["M1051", "M1038", "M1048"])]},
    "credential": {"label": "Could expose credentials", "techniques": []},     # used by exposure rules
    "impact": {"label": "Could disrupt service", "techniques": [("T1499.004", ["M1037"])]},
    "unmapped": {"label": "Not mapped: needs review", "techniques": []},
}
ACCESS_ORDER = list(ACCESS)     # most urgent first
