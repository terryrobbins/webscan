"""Finding subdomains for a *.domain scope line.

Two sources: public certificate logs (crt.sh, which is sent the domain name) and DNS lookups
of common names, which use this computer's usual DNS. Neither can find every subdomain.
What is found is written back into the scope as ordinary lines, to be checked before a scan.
"""
import http.client
import json
import secrets
import socket
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from webscan_targets import clean_line, found_heading, split_wildcard, valid_name

CRTSH_URL = "https://crt.sh/?"
CRTSH_TIMEOUT = 45
CRTSH_MAX_BYTES = 50_000_000
MAX_LOG_NAMES = 3000      # names from the logs that are looked up, per domain
MAX_WILDCARDS = 10        # different domains in one search
LOOKUP_THREADS = 20

COMMON_NAMES = tuple("""
www www1 www2 web web1 web2 mail mail1 mail2 webmail smtp pop pop3 imap mx mx1 mx2 email exchange owa
autodiscover ns ns1 ns2 ns3 dns dns1 dns2 ftp sftp files file share upload download downloads
vpn vpn1 vpn2 remote access gateway gw rdp citrix ssl sslvpn portal secure login sso auth id idp
adfs api api1 api2 apis rest graphql ws app app1 app2 apps mobile m admin administrator manage
management manager console panel cpanel whm dashboard control dev dev1 dev2 develop test test1
test2 testing qa uat stage staging preprod prod demo sandbox beta alpha lab labs old new backup
intranet extranet internal corp office staff partners partner client clients customer customers
support help helpdesk desk service services status monitor monitoring nagios zabbix grafana
kibana logs log syslog git gitlab github svn repo code jenkins ci build deploy docker registry
k8s kube cloud server server1 server2 host node db db1 db2 database sql mysql postgres redis
elastic search cache proxy lb edge cdn static assets img images media video docs doc wiki kb
blog news forum community shop store pay payments billing invoice crm erp hr jira confluence
chat meet voip sip pbx phone printer print nas storage router switch firewall fw wifi guest
""".split())


def resolve_all(name):
    """Every IPv4 address a name has, first one first. Empty if it does not resolve."""
    try:
        found = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return ()
    return tuple(dict.fromkeys(item[4][0] for item in found))


def under(name, base):
    """True if name is a valid subdomain of base."""
    return name.endswith("." + base) and valid_name(name)


def log_names(base, timeout=CRTSH_TIMEOUT):
    """Names under base that appear in public certificates. Raises ValueError with a reason."""
    url = CRTSH_URL + urllib.parse.urlencode({"q": "%." + base, "output": "json"})
    request = urllib.request.Request(url, headers={"User-Agent": "WebScan"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            data = reply.read(CRTSH_MAX_BYTES + 1)
        if len(data) > CRTSH_MAX_BYTES:
            raise ValueError("the reply was too large")
        names = set()
        for entry in json.loads(data):
            for field in ("name_value", "common_name"):
                for name in str(entry.get(field) or "").lower().split():
                    if name.startswith("*."):
                        name = name[2:]
                    if under(name, base):
                        names.add(name)
    except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException) as e:
        raise ValueError(str(e) or type(e).__name__)
    return names


def find(base, cert_logs=True):
    """{"found": [(name, ip, sources)], "notes": [text]} for one domain.
    Only names that resolve to an IPv4 address are returned."""
    notes, logged = [], set()
    if cert_logs:
        try:
            logged = log_names(base)
        except ValueError as e:
            notes.append(f"Certificate logs could not be searched ({e}). Only common names were tried, "
                         "so try again later for a fuller list.")
    else:
        notes.append("Certificate logs are off. Only common names were tried.")
    if len(logged) > MAX_LOG_NAMES:
        notes.append(f"Certificate logs held {len(logged):,} names; only {MAX_LOG_NAMES:,} were looked up.")
        logged = set(sorted(logged)[:MAX_LOG_NAMES])
    guesses = {f"{label}.{base}" for label in COMMON_NAMES}
    names = sorted(logged | guesses)
    # random names that should not exist: if they resolve, the domain answers for any name
    probes = [f"ws-{secrets.token_hex(8)}.{base}" for _ in range(3)]
    with ThreadPoolExecutor(LOOKUP_THREADS) as pool:
        catch_all = {ip for ips in pool.map(resolve_all, probes) for ip in ips}
        answers = list(pool.map(resolve_all, names))
    found, dropped, gone = [], 0, 0
    for name, ips in zip(names, answers):
        if not ips:
            gone += name in logged
            continue
        if name not in logged and catch_all and set(ips) <= catch_all:
            dropped += 1
            continue
        sources = ", ".join(s for s, has in (("certificate logs", name in logged),
                                             ("common name", name in guesses)) if has)
        found.append((name, ips[0], sources))
    if catch_all:
        notes.append(f"This domain answers for any name ({', '.join(sorted(catch_all)[:4])}). "
                     f"{dropped} guessed name(s) with only that answer were left out.")
    if gone:
        notes.append(f"{gone:,} name(s) from certificate logs have no IPv4 address now and were left out.")
    return {"found": found, "notes": notes}


def expand_scope(scope_text, cert_logs=True):
    """Replace each *.domain line with the lines found for it. Other lines are kept as typed.
    Returns {"scope": text, "count": names found, "notes": [text]}."""
    out, notes, searched, count = [], [], {}, 0
    for raw in (scope_text or "").splitlines():
        try:
            wild = split_wildcard(clean_line(raw))
        except ValueError:
            wild = None                      # left in place, and reported as an invalid line
        if not wild:
            out.append(raw)
            continue
        base, port, scheme = wild
        if base not in searched:
            if len(searched) >= MAX_WILDCARDS:
                out.append(raw)
                notes.append(f"Only {MAX_WILDCARDS} domains are searched at once. Press Start again for the rest.")
                continue
            searched[base] = find(base, cert_logs)
            notes += [f"*.{base}: {note}" for note in searched[base]["notes"]]
        found = searched[base]["found"]
        count += len(found)
        out.append(found_heading(base, len(found)))
        for name, ip, sources in found:
            if scheme:                       # split_line fills in a scheme whenever there is a port
                target = f"{scheme}://{name}" + (f":{port}" if port else "")
            else:
                target = name
            out.append(f"{target}  # {ip} ({sources})")
    return {"scope": "\n".join(out), "count": count, "notes": list(dict.fromkeys(notes))}
