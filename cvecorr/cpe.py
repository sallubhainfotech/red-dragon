"""CPE parsing and product -> NVD vendor:product resolution."""
import re

# Scanner product name (lower case) -> NVD (vendor, product) candidates.
# Several vendors are listed where NVD changed naming over the years.
ALIASES = {
    "openssh": [("openbsd", "openssh")],
    "apache httpd": [("apache", "http_server")],
    "apache http server": [("apache", "http_server")],
    "apache tomcat": [("apache", "tomcat")],
    "nginx": [("f5", "nginx"), ("nginx", "nginx")],
    "vsftpd": [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")],
    "proftpd": [("proftpd", "proftpd")],
    "pure-ftpd": [("pureftpd", "pure-ftpd")],
    "filezilla ftpd": [("filezilla-project", "filezilla_server")],
    "microsoft iis httpd": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "microsoft-iis": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "mysql": [("oracle", "mysql"), ("mysql", "mysql")],
    "mariadb": [("mariadb", "mariadb")],
    "postgresql": [("postgresql", "postgresql")],
    "samba smbd": [("samba", "samba")],
    "isc bind": [("isc", "bind")],
    "exim smtpd": [("exim", "exim")],
    "exim": [("exim", "exim")],
    "postfix smtpd": [("postfix", "postfix")],
    "dovecot": [("dovecot", "dovecot")],
    "openssl": [("openssl", "openssl")],
    "php": [("php", "php")],
    "unrealircd": [("unrealircd", "unrealircd")],
    "lighttpd": [("lighttpd", "lighttpd")],
    "squid http proxy": [("squid-cache", "squid")],
    "squid": [("squid-cache", "squid")],
    "redis key-value store": [("redis", "redis")],
    "redis": [("redis", "redis")],
    "mongodb": [("mongodb", "mongodb")],
    "elasticsearch": [("elastic", "elasticsearch")],
    "openldap": [("openldap", "openldap")],
    "dropbear sshd": [("dropbear_ssh_project", "dropbear_ssh")],
    "webmin httpd": [("webmin", "webmin")],
    "jetty": [("eclipse", "jetty")],
    "oracle weblogic": [("oracle", "weblogic_server")],
    "realvnc": [("realvnc", "realvnc")],
    "tightvnc": [("tightvnc", "tightvnc")],
    "grafana": [("grafana", "grafana")],
    "jenkins": [("jenkins", "jenkins")],
    "gitlab": [("gitlab", "gitlab")],
    "node.js": [("nodejs", "node.js")],
    "werkzeug": [("palletsprojects", "werkzeug")],
    "microsoft exchange": [("microsoft", "exchange_server")],
    "haproxy": [("haproxy", "haproxy")],
    "memcached": [("memcached", "memcached")],
    "rabbitmq": [("vmware", "rabbitmq"), ("pivotal_software", "rabbitmq")],
    "zabbix": [("zabbix", "zabbix")],
}


def _unescape(s: str) -> str:
    return s.replace("\\", "")


def parse_cpe(s: str):
    """Parse CPE 2.2 ('cpe:/a:v:p:ver') or 2.3 ('cpe:2.3:a:v:p:ver:upd:...')."""
    if not s:
        return None
    s = s.strip()
    if s.lower().startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", s[8:])
    elif s.lower().startswith("cpe:/"):
        parts = s[5:].split(":")
        parts = [p.replace("%7e", "~").replace("%2b", "+") for p in parts]
    else:
        return None
    parts += ["*"] * (6 - len(parts)) if len(parts) < 6 else []
    part, vendor, product, version, update = (parts + ["*"] * 5)[:5]
    return {
        "part": (part or "a").lower(),
        "vendor": _unescape(vendor).lower(),
        "product": _unescape(product).lower(),
        "version": _unescape(version) if version else "*",
        "update": _unescape(update) if update else "*",
    }


def to_match_string(part: str, vendor: str, product: str) -> str:
    return f"cpe:2.3:{part or 'a'}:{vendor}:{product}:*:*:*:*:*:*:*:*"


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9.+-]+", "_", _norm(s)).strip("_")


# Product strings that contain an alias keyword but are a different component
# with its own version numbering (Nmap: "Apache Tomcat/Coyote JSP engine 1.1").
ALIAS_EXCLUDE = ("coyote", "jserv")


def alias_candidates(product: str):
    p = _norm(product)
    if not p or any(x in p for x in ALIAS_EXCLUDE):
        return []
    if p in ALIASES:
        return list(ALIASES[p])
    # longest alias contained in the product string ("Apache httpd 2.4 (Ubuntu)")
    for key in sorted(ALIASES, key=len, reverse=True):
        if re.search(r"(?<![a-z0-9])" + re.escape(key) + r"(?![a-z0-9])", p):
            return list(ALIASES[key])
    return []


def candidate_tiers(service):
    """Tiers of (part, vendor, product) to query in NVD, most trusted first.

    1. CPEs reported by the scanner   2. known aliases   3. slug of the product name
    The matcher uses the first tier that NVD knows, so a scanner CPE is never mixed
    with a looser alias guess.
    """
    seen, tiers = set(), []

    def tier(items):
        t = [x for x in items if x and x not in seen]
        seen.update(t)
        if t:
            tiers.append(t)

    scanner = []
    for c in service.cpes:
        pc = parse_cpe(c)
        if pc and pc["vendor"] and pc["product"] and pc["part"] == "a":
            scanner.append(("a", pc["vendor"], pc["product"]))
    tier(scanner)
    tier([("a", v, p) for v, p in alias_candidates(service.product)])
    if service.product and not tiers:
        s = slug(service.product.split()[0])
        tier([("a", s, s)])
    return tiers


def candidates(service):
    return [t for tier in candidate_tiers(service) for t in tier]


def version_from_cpes(service) -> str:
    for c in service.cpes:
        pc = parse_cpe(c)
        if pc and pc["part"] == "a" and pc["version"] not in ("*", "-", ""):
            v = pc["version"]
            if pc["update"] not in ("*", "-", ""):
                v += pc["update"]
            return v
    return ""
