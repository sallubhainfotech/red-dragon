"""Parsers for scanner XML: Nmap, Nessus (.nessus v2) and a heuristic generic parser."""
import ipaddress
import re

try:  # safer XML parsing for uploaded files if defusedxml is installed
    from defusedxml import ElementTree as ET  # type: ignore
except ImportError:  # pragma: no cover
    import xml.etree.ElementTree as ET

from .models import Service

# Banner regexes: (regex, product name as Nmap would print it). Group 1 = version.
BANNERS = [
    (r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", "OpenSSH"),
    (r"SSH-[\d.]+-dropbear[_-]([\d.]+)", "Dropbear sshd"),
    (r"Server:\s*Apache/(\d+(?:\.\d+)+)", "Apache httpd"),
    (r"Server:\s*nginx/(\d+(?:\.\d+)+)", "nginx"),
    (r"Microsoft-IIS/(\d+(?:\.\d+)+)", "Microsoft IIS httpd"),
    (r"Apache[- ]Tomcat/(\d+(?:\.\d+)+)", "Apache Tomcat"),
    (r"lighttpd/(\d+(?:\.\d+)+)", "lighttpd"),
    (r"OpenSSL/(\d+(?:\.\d+)+[a-z]?)", "OpenSSL"),
    (r"PHP/(\d+(?:\.\d+)+)", "PHP"),
    (r"\(vsFTPd (\d+(?:\.\d+)+)\)|vsFTPd (\d+(?:\.\d+)+)", "vsftpd"),
    (r"ProFTPD (\d+(?:\.\d+)+\w*)", "ProFTPD"),
    (r"Exim (\d+(?:\.\d+)+)", "Exim smtpd"),
    (r"(\d+(?:\.\d+)+)-MariaDB", "MariaDB"),
    (r"Jetty\((\d+(?:\.\d+)+)", "Jetty"),
]


def _local(tag: str) -> str:
    return tag.split("}")[-1]


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address((s or "").strip())
        return True
    except ValueError:
        return False


def banner_services(text: str):
    """Yield (product, version) found in free text (HTTP headers, SSH banners, ...)."""
    for rx, product in BANNERS:
        for m in re.finditer(rx, text or "", re.IGNORECASE):
            version = next((g for g in m.groups() if g), "")
            if version:
                yield product, version


# --------------------------------------------------------------------- Nmap
def parse_nmap(root):
    services = []
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        ip = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr", "")
                break
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name", "") if hn is not None else ""
        for port in host.findall("ports/port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            s = Service(host=ip or hostname, port=port.get("portid", ""),
                        protocol=port.get("protocol", "tcp"), hostname=hostname, source="nmap")
            if svc is not None:
                s.service = svc.get("name", "")
                s.product = svc.get("product", "")
                s.version = svc.get("version", "")
                s.extrainfo = svc.get("extrainfo", "")
                s.cpes = [c.text.strip() for c in svc.findall("cpe") if c.text]
            # Version from NSE script output (e.g. http-server-header) if service had none
            if not s.version:
                for script in port.findall("script"):
                    for product, ver in banner_services(script.get("output", "")):
                        if not s.product or product.lower().split()[0] in s.product.lower():
                            s.product, s.version = s.product or product, ver
                            break
            services.append(s)
    return services


# ------------------------------------------------------------------- Nessus
def parse_nessus(root):
    services, seen = [], set()

    def add(s):
        k = (s.host, s.port, s.product.lower(), s.version)
        if k not in seen:
            seen.add(k)
            services.append(s)

    for rh in root.iter("ReportHost"):
        ip, hostname = rh.get("name", ""), ""
        props = rh.find("HostProperties")
        if props is not None:
            for tag in props.findall("tag"):
                if tag.get("name") == "host-ip" and tag.text:
                    ip = tag.text.strip()
                elif tag.get("name") in ("host-fqdn", "hostname") and tag.text and not hostname:
                    hostname = tag.text.strip()
        host_cpes = []
        for item in rh.findall("ReportItem"):
            port, proto = item.get("port", "0"), item.get("protocol", "tcp")
            svc_name = item.get("svc_name", "")
            out = item.findtext("plugin_output") or ""
            if item.get("pluginID") == "45590":           # "Common Platform Enumeration (CPE)"
                host_cpes += re.findall(r"(cpe:/a:[^\s]+)", out)
                continue
            for product, ver in banner_services(out):
                add(Service(host=ip, port=port, protocol=proto, service=svc_name, product=product,
                            version=ver, hostname=hostname, source="nessus"))
        # CPEs with a version that no banner already covered
        from .cpe import parse_cpe  # local import to avoid cycle
        for c in host_cpes:
            pc = parse_cpe(c)
            if not pc or pc["version"] in ("*", "-", ""):
                continue
            if any(pc["product"].replace("_", " ") in s.product.lower() or s.product.lower() in pc["product"]
                   for s in services if s.host == ip):
                continue
            ver = pc["version"] + (pc["update"] if pc["update"] not in ("*", "-", "") else "")
            add(Service(host=ip, port="-", protocol="", product=pc["product"], version=ver,
                        cpes=[c], hostname=hostname, source="nessus-cpe"))
    return services


# ------------------------------------------------------------------ Generic
PORT_KEYS = {"port", "portid", "port_number", "portnum", "portnumber", "dport"}
PRODUCT_KEYS = {"product", "service_product", "software", "application", "app", "product_name", "vendor_product"}
VERSION_KEYS = {"version", "service_version", "ver", "product_version", "software_version"}
SERVICE_KEYS = {"service", "name", "service_name", "svc_name", "protocol_name"}
HOST_KEYS = {"ip", "addr", "address", "host", "ipaddress", "ip_address", "ipaddr", "target", "host_ip", "hostip"}


def _fields(el):
    f = {k.lower(): (v or "").strip() for k, v in el.attrib.items()}
    for child in el:
        if len(child) == 0 and child.text and child.text.strip():
            f.setdefault(_local(child.tag).lower(), child.text.strip())
    return f


def parse_generic(root):
    parent = {c: p for p in root.iter() for c in p}
    services, seen = [], set()

    def host_for(el):
        cur = el
        while cur is not None:
            f = _fields(cur)
            for k in HOST_KEYS:
                if _is_ip(f.get(k, "")):
                    return f[k]
            for child in cur:          # e.g. <address addr="1.2.3.4"/>
                cf = _fields(child)
                for k in HOST_KEYS:
                    if _is_ip(cf.get(k, "")):
                        return cf[k]
            cur = parent.get(cur)
        return ""

    def add(s):
        k = (s.host, s.port, s.product.lower(), s.version)
        if k not in seen and s.host:
            seen.add(k)
            services.append(s)

    for el in root.iter():
        f = _fields(el)
        port = next((f[k] for k in PORT_KEYS if k in f and re.fullmatch(r"\d{1,5}", f[k])), "")
        product = next((f[k] for k in PRODUCT_KEYS if f.get(k)), "")
        version = next((f[k] for k in VERSION_KEYS if f.get(k)), "")
        cpes = [v for v in f.values() if v.lower().startswith("cpe:")]
        if port and (product or version or cpes):
            add(Service(host=host_for(el), port=port, protocol=f.get("protocol", "tcp"),
                        service=next((f[k] for k in SERVICE_KEYS if f.get(k)), ""),
                        product=product, version=version, cpes=cpes, source="generic"))
            continue
        if port:
            text = " ".join(f.values())
            for product, ver in banner_services(text):
                add(Service(host=host_for(el), port=port, product=product, version=ver, source="generic-banner"))
    return services


# --------------------------------------------------- Advanced Port Scanner
# This tool (and some similar ones) put product AND version together in one
# "version" attribute, e.g. "OpenSSH 8.9p1 Ubuntu 3ubuntu0.13" or
# "Microsoft IIS httpd 10.0". We split the leading product name from the version.
WELL_KNOWN_PORTS = {
    "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "domain", "80": "http",
    "110": "pop3", "111": "rpcbind", "135": "msrpc", "139": "netbios-ssn", "143": "imap",
    "389": "ldap", "443": "https", "445": "microsoft-ds", "465": "smtps", "514": "syslog",
    "554": "rtsp", "587": "submission", "593": "http-rpc-epmap", "636": "ldapssl",
    "993": "imaps", "995": "pop3s", "1433": "ms-sql", "1521": "oracle", "2049": "nfs",
    "3268": "globalcat", "3306": "mysql", "3389": "ms-wbt-server", "5060": "sip",
    "5432": "postgresql", "5900": "vnc", "5985": "wsman", "6379": "redis", "8000": "http-alt",
    "8080": "http-proxy", "8443": "https-alt", "9389": "adws", "27017": "mongodb",
}
_TUNNEL = re.compile(r"^Tunnel is [^:]*:\s*", re.IGNORECASE)


def split_product_version(raw):
    """'Microsoft IIS httpd 10.0' -> ('Microsoft IIS httpd', '10.0'); no number -> ('name', '')."""
    s = _TUNNEL.sub("", (raw or "").strip())
    if not s or "unknown service" in s.lower():
        return "", ""
    main = s.split(";")[0].strip()                 # drop nmap-style "; protocol 2.0" tail
    m = re.search(r"\d+\.\d", main)                 # first version-looking token
    if m:
        return main[:m.start()].strip(" ,"), main[m.start():].strip()
    return main.strip(" ,"), ""                     # product name only, no version to match


def parse_advanced_port_scanner(root):
    services, seen = [], set()
    for row in root.iter("row"):
        ip = row.get("ip") or row.get("name") or ""
        if not ip:
            continue
        name = row.get("name", "")
        hostname = name if name and name != ip else ""
        for svc in row.findall("service"):
            port = svc.get("port", "")
            if not port:
                continue
            raw = svc.get("version", "") or ""
            product, version = split_product_version(raw)
            # fall back to row-level TLS/RDP banners when the service line names no product
            if not product and port == "443" and row.get("https_version"):
                product, version = split_product_version(row.get("https_version"))
            if not product and port == "3389" and row.get("rdp_version"):
                product, version = split_product_version(row.get("rdp_version"))
            key = (ip, port)
            if key in seen:
                continue
            seen.add(key)
            services.append(Service(
                host=ip, port=port, protocol="tcp", service=WELL_KNOWN_PORTS.get(port, ""),
                product=product, version=version, hostname=hostname,
                source="advanced_port_scanner"))
    return services


# ------------------------------------------------------------------- Entry
def parse_file(path_or_bytes):
    """Auto-detect format and return (format_name, [Service])."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        root = ET.fromstring(path_or_bytes)
    else:
        root = ET.parse(path_or_bytes).getroot()
    tag = _local(root.tag)
    if tag == "nmaprun":
        return "nmap", parse_nmap(root)
    if tag.startswith("NessusClientData"):
        return "nessus", parse_nessus(root)
    if tag.lower() == "advanced_port_scanner":
        return "advanced-port-scanner", parse_advanced_port_scanner(root)
    return "generic", parse_generic(root)
