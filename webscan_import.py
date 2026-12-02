"""Turn an Nmap XML or Nessus (.nessus) file into ordinary scope lines.

Nothing is sent. The result is text for the scope, so it can be read before scanning and goes
through the same exclusions, OT port rule, target count and resume as lines typed by hand.
The files are untrusted: only addresses and port numbers that check out are written.

For each host:
  open ports that look like web services   -> one line each, such as https://192.0.2.1:8443
  open ports, none of them web             -> left out
  no port information (for example nmap -sn) -> the bare address, so the web port list is tried
Addresses are used, not host names, so nothing depends on a new name lookup.
"""
import io
import ipaddress
import re
import xml.etree.ElementTree as ET
from xml.parsers import expat

from webscan_config import TLS_PORTS, WEB
from webscan_targets import OT_PORTS

MAX_BYTES = 200 * 1024 * 1024
USUAL_WEB = {port for port, _ in WEB}
# Named like web services, but they are not websites
NOT_WEB = ("ncacn_http", "http-rpc-epmap")
# Nessus plugins that show a port speaks TLS
NESSUS_TLS_PLUGINS = {"10863", "56984"}       # certificate details; TLS versions supported
NESSUS_SERVICE_PLUGIN = "22964"               # service detection, which says "through TLS..." in its output


class _Host:
    """What an imported file says about one host's open ports."""
    def __init__(self):
        """Start with no ports known."""
        self.ports = {}           # port -> {"web": bool, "tls": bool}
        self.has_ports = False    # the file said something about this host's ports

    def port(self, number):
        """The record for one port, made if new."""
        return self.ports.setdefault(number, {"web": False, "tls": False})


def _refuse_entities(data):
    """Entity definitions have no place in these files and can be used to exhaust memory."""
    def refuse(*_):
        """Stop the import: the file defines XML entities."""
        raise ValueError("the file defines XML entities, which is not accepted")

    parser = expat.ParserCreate()
    parser.EntityDeclHandler = refuse
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        raise ValueError(f"not readable XML (is the file complete?): {e}")


def _port_number(text):
    """The port as a number if the text is a valid port, otherwise None."""
    return int(text) if re.fullmatch(r"\d{1,5}", text or "") and 0 < int(text) <= 65535 else None


def _ipv4(text):
    """The text as a normal IPv4 address, or None if it is not one."""
    try:
        return str(ipaddress.IPv4Address((text or "").strip()))
    except ValueError:
        return None


def _looks_web(service, port):
    """True if the service name, or a usual web port with no name, suggests a web server."""
    service = service.lower().rstrip("?")
    if service in NOT_WEB:
        return False
    if "http" in service or service == "www":
        return True
    # a usual web port that the file could not put a name to
    return service in ("", "unknown") and port in USUAL_WEB


def _nmap_host(el, hosts, skipped):
    """Add one Nmap <host> to hosts, counting why it was skipped if it was."""
    status = el.find("status")
    if status is not None and status.get("state") != "up":
        skipped["down"] += 1
        return
    ip = None
    for a in el.findall("address"):
        if a.get("addrtype") == "ipv4":
            ip = _ipv4(a.get("addr"))
    if ip is None:
        skipped["no_ipv4"] += 1
        return
    host = hosts.setdefault(ip, _Host())
    ports = el.find("ports")
    if ports is None:
        return
    # nmap lists ports it did not see as open only as a count, which still means it looked
    host.has_ports = True
    for p in ports.findall("port"):
        number = _port_number(p.get("portid"))
        state = p.find("state")
        if number is None or p.get("protocol") != "tcp" or state is None or state.get("state") != "open":
            continue
        service = p.find("service")
        name = service.get("name", "") if service is not None else ""
        if _looks_web(name, number):
            info = host.port(number)
            info["web"] = True
            # "https" by name, or any web service nmap reached through TLS
            info["tls"] |= name.lower().startswith("https") or (service is not None and service.get("tunnel") == "ssl")
            # nmap only guessed from the port number, so fall back to the usual TLS ports
            if service is None or service.get("method") == "table":
                info["tls"] |= number in TLS_PORTS
        else:
            host.port(number)


def _nessus_host(el, hosts, skipped):
    """Add one Nessus ReportHost to hosts, counting why it was skipped if it was."""
    ip = None
    for tag in el.findall("HostProperties/tag"):
        if tag.get("name") == "host-ip":
            ip = _ipv4(tag.text)
    ip = ip or _ipv4(el.get("name"))
    if ip is None:
        skipped["no_ipv4"] += 1
        return
    host = hosts.setdefault(ip, _Host())
    for item in el.findall("ReportItem"):
        number = _port_number(item.get("port"))      # port 0 is information about the host
        if number is None or item.get("protocol") != "tcp":
            continue
        host.has_ports = True
        info = host.port(number)
        service = item.get("svc_name", "")
        plugin = item.get("pluginID", "")
        if _looks_web(service, number):
            info["web"] = True
        if service.lower().startswith("https") or plugin in NESSUS_TLS_PLUGINS:
            info["tls"] = True
        elif plugin == NESSUS_SERVICE_PLUGIN:
            if re.search(r"through (?:TLS|SSL)", item.findtext("plugin_output") or "", re.I):
                info["tls"] = True


FORMATS = {"nmaprun": ("Nmap XML", "host", _nmap_host),
           "NessusClientData_v2": ("Nessus", "ReportHost", _nessus_host)}


def parse(data):
    """What a file holds, as {"format", "lines", "counts"...}. data is bytes.
    Raises ValueError with a message that can be shown."""
    if len(data) > MAX_BYTES:
        raise ValueError(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")
    _refuse_entities(data)
    hosts, skipped = {}, {"down": 0, "no_ipv4": 0}
    kind = None
    root = None
    for event, el in ET.iterparse(io.BytesIO(data), events=("start", "end")):
        if root is None:
            root = el
            if el.tag not in FORMATS:
                raise ValueError("this is not Nmap XML (-oX) or a .nessus file")
            kind, host_tag, read_host = FORMATS[el.tag]
        elif event == "end" and el.tag == host_tag:
            read_host(el, hosts, skipped)
            el.clear()                   # large reports: do not keep what has been read
    lines, with_web, bare, no_web, ot = [], 0, 0, 0, 0
    for ip in sorted(hosts, key=lambda a: int(ipaddress.IPv4Address(a))):
        host = hosts[ip]
        web = sorted(p for p, info in host.ports.items() if info["web"])
        ot += sum(p in OT_PORTS for p in web)
        web = [p for p in web if p not in OT_PORTS]
        if web:
            with_web += 1
            lines += [f"{'https' if host.ports[p]['tls'] else 'http'}://{ip}:{p}" for p in web]
        elif not host.has_ports:
            bare += 1
            lines.append(ip)
        else:
            no_web += 1
    return {"format": kind, "lines": lines, "web_hosts": with_web, "web_ports": len(lines) - bare,
            "bare_hosts": bare, "no_web_hosts": no_web, "ot_skipped": ot, "down_hosts": skipped["down"],
            "no_ipv4_hosts": skipped["no_ipv4"]}


def summary(result):
    """One or two plain sentences about what was and was not imported."""
    parts = [f"{result['format']}: {result['web_ports']:,} web port(s) on {result['web_hosts']:,} host(s)"]
    if result["bare_hosts"]:
        parts.append(f"{result['bare_hosts']:,} host(s) with no port information, added by address")
    left = [(result["no_web_hosts"], "host(s) with no open web port found"),
            (result["ot_skipped"], "web service(s) on OT ports (not sent a web request)"),
            (result["down_hosts"], "host(s) that were down"),
            (result["no_ipv4_hosts"], "host(s) with no IPv4 address")]
    text = "; ".join(parts) + "."
    skipped = [f"{n:,} {what}" for n, what in left if n]
    return text + (" Left out: " + "; ".join(skipped) + "." if skipped else "")


def scope_block(result, filename):
    """The lines, headed by a comment naming the file."""
    label = re.sub(r"[^\w .()-]", "_", str(filename))[:80]      # the name must stay on its comment line
    return "\n".join([f"# imported from {label}"] + result["lines"])
