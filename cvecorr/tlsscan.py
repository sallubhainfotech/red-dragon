"""SSL/TLS scanning: run sslscan or testssl.sh against endpoints, then turn the raw
output into plain-English findings (weak protocols, weak ciphers, known TLS
vulnerabilities and certificate problems) with an impact and a fix for each.

Engines (both standard in Kali, both with stable machine-readable output):
  sslscan      fast; stable XML (--xml). The default — best for a list of hosts.
  testssl.sh   thorough; JSON (--jsonfile) with CVE references. Slower per host.

As in scanner.py, tools are run with argument lists (never a shell), and endpoints
are validated, so target text cannot inject a command. The caller is responsible for
being authorised to scan; the web UI requires that to be confirmed.
"""
import concurrent.futures
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

from .scanner import valid_target, ScanError

PROTO_ORDER = ["SSLv2", "SSLv3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
RATINGS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
MAX_ENDPOINTS = 2048


# Ports that speak TLS directly (not STARTTLS). Used to spot TLS services in a scan file.
TLS_PORTS = {443, 8443, 9443, 4443, 10443, 8834, 993, 995, 465, 990, 989, 992, 636, 3269,
             5061, 5986, 6514, 853, 563, 614, 8883, 2376, 5986}
RDP_PORTS = {3389}
_TLS_KW = re.compile(r"\b(ssl|tls|https|schannel)\b", re.IGNORECASE)
_TLS_SVC = re.compile(r"https|imaps|pop3s|ldaps|smtps|ssl|tls|ms-wbt", re.IGNORECASE)


def tls_endpoints_from_services(services):
    """From parsed scan services, pick the ones that look like TLS/SSL and say why.

    Returns a de-duplicated list of dicts: host, port, service, product, reason.
    """
    out, seen = [], set()
    for s in services:
        try:
            port = int(str(s.port))
        except (TypeError, ValueError):
            continue
        banner = " ".join(filter(None, [s.product, s.version, s.extrainfo]))
        reason = ""
        if port in TLS_PORTS:
            reason = f"TLS port {port}"
        elif _TLS_KW.search(banner):
            kw = _TLS_KW.search(banner).group(0).upper()
            reason = f"banner mentions {kw}"
        elif s.service and _TLS_SVC.search(s.service):
            reason = f"service: {s.service}"
        elif port in RDP_PORTS:
            reason = "RDP (negotiates TLS)"
        if not reason:
            continue
        key = (s.host, port)
        if key in seen:
            continue
        seen.add(key)
        out.append({"host": s.host, "port": port, "service": s.service or "",
                    "product": s.product or "", "reason": reason})
    out.sort(key=lambda e: (e["host"], e["port"]))
    return out


def available_tls_tools():
    """{'sslscan': path|None, 'testssl': path|None}. testssl may be testssl.sh or testssl."""
    return {
        "sslscan": shutil.which("sslscan"),
        "testssl": shutil.which("testssl.sh") or shutil.which("testssl"),
    }


# --------------------------------------------------------------------- endpoints
def _valid_port(p):
    return p.isdigit() and 0 < int(p) <= 65535


def _split_hostport(tok, default_ports):
    """Return list of (host, port). Supports host, host:port, [ipv6]:port, bare ipv6, CIDR."""
    tok = tok.strip()
    if not tok:
        return []
    # [ipv6]:port
    m = re.match(r"^\[([0-9A-Fa-f:]+)\]:(\d+)$", tok)
    if m and _valid_port(m.group(2)):
        return [(m.group(1), int(m.group(2)))] if valid_target(m.group(1)) else []
    # host:port / ip:port  (only when exactly one colon or clearly host:port)
    if tok.count(":") == 1:
        host, _, port = tok.partition(":")
        if _valid_port(port) and valid_target(host):
            return [(host, int(port))]
    # CIDR -> expand (capped)
    try:
        net = ipaddress.ip_network(tok, strict=False)
        if net.num_addresses > 1:
            hosts = list(net.hosts()) or [net.network_address]
            return [(str(ip), p) for ip in hosts[:MAX_ENDPOINTS] for p in default_ports]
    except ValueError:
        pass
    # plain host / single ip / bare ipv6
    if valid_target(tok):
        return [(tok, p) for p in default_ports]
    return []


def parse_ports(text):
    out = []
    for tok in re.split(r"[\s,]+", (text or "443").strip()):
        if _valid_port(tok) and int(tok) not in out:
            out.append(int(tok))
    return out or [443]


def parse_endpoints(text, ports_text="443"):
    """(list[(host,port)], rejected_tokens), de-duplicated and capped."""
    default_ports = parse_ports(ports_text)
    good, bad, seen = [], [], set()
    for tok in re.split(r"[\s,\n]+", (text or "").strip()):
        if not tok:
            continue
        eps = _split_hostport(tok, default_ports)
        if not eps:
            bad.append(tok)
            continue
        for ep in eps:
            if ep not in seen:
                seen.add(ep)
                good.append(ep)
    return good[:MAX_ENDPOINTS], bad


# --------------------------------------------------------------------- model
@dataclass
class Endpoint:
    host: str
    port: int
    reachable: bool = True
    error: str = ""
    protocols: dict = field(default_factory=dict)      # name -> bool
    ciphers: list = field(default_factory=list)        # {name, protocol, bits, dhebits}
    vulns: dict = field(default_factory=dict)          # heartbleed/ccs/... -> bool|None
    cert: dict = field(default_factory=dict)
    source: str = ""

    @property
    def target(self):
        return f"{self.host}:{self.port}"


@dataclass
class TlsFinding:
    host: str
    port: int
    rating: str
    category: str                 # protocol | cipher | vuln | certificate | info
    issue: str
    impact: str
    fix: str
    cve: list = field(default_factory=list)
    evidence: str = ""

    @property
    def target(self):
        return f"{self.host}:{self.port}"

    def to_dict(self):
        d = asdict(self)
        d["target"] = self.target
        return d


# --------------------------------------------------------------------- sslscan XML -> model
_PROTO_MAP = {("ssl", "2"): "SSLv2", ("ssl", "3"): "SSLv3", ("tls", "1.0"): "TLS1.0",
              ("tls", "1.1"): "TLS1.1", ("tls", "1.2"): "TLS1.2", ("tls", "1.3"): "TLS1.3"}


def parse_sslscan_xml(data, host, port):
    ep = Endpoint(host=host, port=port, source="sslscan")
    try:
        root = ET.fromstring(data) if isinstance(data, (bytes, str)) else ET.parse(data).getroot()
    except ET.ParseError as e:
        ep.reachable = False
        ep.error = f"could not parse sslscan output: {e}"
        return ep
    test = root.find(".//ssltest")
    if test is None:
        ep.reachable = False
        ep.error = "sslscan returned no results (host may be down or not speaking TLS)"
        return ep
    for pr in test.findall("protocol"):
        key = (pr.get("type", "").lower(), pr.get("version", ""))
        name = _PROTO_MAP.get(key)
        if name:
            ep.protocols[name] = pr.get("enabled") == "1"
    for c in test.findall("cipher"):
        if c.get("status") in ("accepted", "preferred"):
            ep.ciphers.append({
                "name": c.get("cipher", ""),
                "protocol": c.get("sslversion", ""),
                "bits": int(c.get("bits") or 0),
                "dhebits": int(c.get("dhebits") or 0),
                "strength": c.get("strength", ""),
            })
    hb = test.findall("heartbleed")
    if hb:
        ep.vulns["heartbleed"] = any(h.get("vulnerable") == "1" for h in hb)
    reneg = test.find("renegotiation")
    if reneg is not None and reneg.get("supported") == "1":
        ep.vulns["insecure_reneg"] = reneg.get("secure") != "1"
    comp = test.find("compression")
    if comp is not None:
        ep.vulns["compression"] = comp.get("supported") == "1"
    fb = test.find("fallback")
    if fb is not None:
        ep.vulns["no_fallback_scsv"] = fb.get("supported") != "1"
    cert = test.find("certificate")
    if cert is None:
        cert = test.find(".//certificate")
    if cert is not None:
        sig = cert.findtext("signature-algorithm") or ""
        pk = cert.find("pk")
        ep.cert = {
            "sig_alg": sig,
            "key_type": (pk.get("type") if pk is not None else ""),
            "key_bits": int(pk.get("bits")) if pk is not None and pk.get("bits") else 0,
            "self_signed": (cert.findtext("self-signed") == "true"),
            "expired": (cert.findtext("expired") == "true"),
            "not_after": cert.findtext("not-valid-after") or "",
        }
    return ep


# --------------------------------------------------------------------- testssl JSON -> findings
# testssl id -> (category, issue title, impact, fix). Severity comes from the record.
TESTSSL_INFO = {
    "heartbleed": ("vuln", "Heartbleed", "The server can be made to leak memory, which may include private keys, session cookies and other secrets.", "Update OpenSSL to 1.0.1g or later, then replace the certificate and revoke the old one."),
    "CCS": ("vuln", "OpenSSL CCS injection", "An attacker positioned on the network can force a weak key and decrypt or alter the traffic.", "Update OpenSSL to a patched version (1.0.1h+)."),
    "ticketbleed": ("vuln", "Ticketbleed", "The server can leak chunks of memory to a remote attacker.", "Update the F5 BIG-IP software to a fixed version."),
    "ROBOT": ("vuln", "ROBOT", "An attacker can decrypt captured traffic or sign with the server's key by exploiting an RSA padding oracle.", "Disable RSA key-exchange cipher suites, or patch the TLS stack."),
    "secure_renego": ("vuln", "Insecure renegotiation", "An attacker can inject data into the start of a session (CVE-2009-3555).", "Enable secure (RFC 5746) renegotiation and disable insecure renegotiation."),
    "secure_client_renego": ("vuln", "Client-initiated renegotiation", "A single client can force repeated renegotiations and exhaust server CPU (denial of service).", "Disable client-initiated renegotiation."),
    "CRIME_TLS": ("vuln", "CRIME (TLS compression)", "TLS-level compression lets an attacker recover secrets such as session cookies.", "Disable TLS compression."),
    "POODLE_SSL": ("vuln", "POODLE", "SSLv3 with CBC ciphers lets an attacker recover plaintext a byte at a time.", "Disable SSLv3 entirely."),
    "SWEET32": ("vuln", "SWEET32", "64-bit block ciphers (3DES) allow recovery of data from long-lived connections.", "Disable 3DES and other 64-bit-block cipher suites."),
    "FREAK": ("vuln", "FREAK", "The server accepts weak export-grade RSA, which an attacker can break and use for a downgrade attack.", "Disable all export cipher suites."),
    "DROWN": ("vuln", "DROWN", "Supporting SSLv2 (even elsewhere with the same key) lets an attacker decrypt TLS sessions.", "Disable SSLv2 everywhere and do not reuse the key/cert on SSLv2 servers."),
    "LOGJAM": ("vuln", "LOGJAM", "Weak Diffie-Hellman parameters allow a network attacker to downgrade and read the connection.", "Use 2048-bit or stronger DH parameters and disable export DHE ciphers."),
    "BEAST": ("vuln", "BEAST", "TLS 1.0 with CBC ciphers can expose small amounts of plaintext; largely mitigated in modern clients.", "Prefer TLS 1.2+ and prioritise non-CBC (GCM) ciphers."),
    "LUCKY13": ("vuln", "Lucky13", "A timing side-channel in CBC ciphers can leak plaintext.", "Prefer AEAD ciphers (AES-GCM, ChaCha20) over CBC."),
    "fallback_SCSV": ("vuln", "No TLS_FALLBACK_SCSV", "Without downgrade protection, an attacker can force the client onto a weaker protocol.", "Enable TLS_FALLBACK_SCSV support."),
    "RC4": ("cipher", "RC4 ciphers offered", "RC4 is broken; parts of the encrypted traffic can be recovered.", "Disable all RC4 cipher suites."),
    "cipherlist_NULL": ("cipher", "NULL ciphers offered", "NULL ciphers provide no encryption at all.", "Disable all NULL cipher suites."),
    "cipherlist_aNULL": ("cipher", "Anonymous ciphers offered", "Anonymous ciphers skip authentication, allowing man-in-the-middle attacks.", "Disable anonymous (aNULL) cipher suites."),
    "cipherlist_EXPORT": ("cipher", "Export ciphers offered", "Export-grade ciphers are trivially broken.", "Disable all export cipher suites."),
    "cipherlist_LOW": ("cipher", "Low-strength ciphers offered", "Ciphers below 128-bit can be broken with feasible effort.", "Disable low-strength (<128-bit) cipher suites."),
    "cipherlist_3DES_IDEA": ("cipher", "3DES / IDEA ciphers offered", "64-bit block ciphers are vulnerable to SWEET32.", "Disable 3DES and IDEA cipher suites."),
    "SSLv2": ("protocol", "SSLv2 supported", "SSLv2 is fundamentally broken and enables DROWN.", "Disable SSLv2."),
    "SSLv3": ("protocol", "SSLv3 supported", "SSLv3 is broken (POODLE).", "Disable SSLv3."),
    "TLS1": ("protocol", "TLS 1.0 supported", "TLS 1.0 is deprecated (RFC 8996) and fails PCI DSS.", "Disable TLS 1.0 and require TLS 1.2 or higher."),
    "TLS1_1": ("protocol", "TLS 1.1 supported", "TLS 1.1 is deprecated (RFC 8996).", "Disable TLS 1.1 and require TLS 1.2 or higher."),
    "cert_signatureAlgorithm": ("certificate", "Weak certificate signature", "A weak signature algorithm (MD5/SHA-1) can let an attacker forge a certificate.", "Reissue the certificate with SHA-256 or stronger."),
    "cert_keySize": ("certificate", "Weak certificate key", "A short key can be factored, breaking authentication and encryption.", "Reissue with a 2048-bit+ RSA key or an ECDSA P-256 key."),
    "cert_expirationStatus": ("certificate", "Certificate expiry", "An expired certificate breaks trust and interrupts service.", "Renew the certificate."),
    "cert_notAfter": ("certificate", "Certificate expiry", "An expired or soon-to-expire certificate breaks trust.", "Renew the certificate before it expires."),
    "cert_chain_of_trust": ("certificate", "Certificate chain not trusted", "Clients will warn or refuse to connect.", "Install the full certificate chain from a trusted CA."),
}
_SEV_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "WARN": "LOW"}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def _testssl_records(data):
    """testssl --jsonfile is a flat array; --jsonfile-pretty wraps it. Return the flat list."""
    obj = json.loads(data) if isinstance(data, (bytes, str)) else data
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        if isinstance(obj.get("scanResult"), list):
            recs = []
            for host in obj["scanResult"]:
                for key, val in host.items():
                    if isinstance(val, list):
                        recs += val
            return recs
    return []


def parse_testssl_json(data):
    """Return {(host,port): [TlsFinding]} plus an Endpoint per target for the protocol summary."""
    findings = {}
    endpoints = {}
    for rec in _testssl_records(data):
        ip = (rec.get("ip") or "").split("/")[0] or rec.get("fqdn") or ""
        host = ip or (rec.get("ip") or "")
        port = str(rec.get("port") or "443")
        try:
            port = int(port)
        except ValueError:
            port = 443
        key = (host, port)
        ep = endpoints.setdefault(key, Endpoint(host=host, port=port, source="testssl"))
        rid = rec.get("id", "")
        sev = (rec.get("severity") or "").upper()
        finding_text = rec.get("finding", "")
        # protocol offered/not-offered summary
        pmap = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLS1.0", "TLS1_1": "TLS1.1",
                "TLS1_2": "TLS1.2", "TLS1_3": "TLS1.3"}
        if rid in pmap:
            ep.protocols[pmap[rid]] = "not offered" not in finding_text.lower()
        if sev not in _SEV_MAP:
            continue
        rating = _SEV_MAP[sev]
        cves = _CVE_RE.findall(rec.get("cve", "") or "")
        base = TESTSSL_INFO.get(rid)
        if base:
            cat, issue, impact, fix = base
        else:
            cat = "cipher" if "cipher" in rid.lower() else ("certificate" if rid.startswith("cert") else "vuln")
            issue = rid.replace("_", " ")
            impact = finding_text or "See the scanner's finding."
            fix = "Review this item and harden the server's TLS configuration accordingly."
        findings.setdefault(key, []).append(TlsFinding(
            host=host, port=port, rating=rating, category=cat, issue=issue,
            impact=impact, fix=fix, cve=cves, evidence=finding_text))
    return findings, endpoints


# --------------------------------------------------------------------- analyzer (sslscan model -> findings)
def _f(ep, rating, category, issue, impact, fix, cve=None, evidence=""):
    return TlsFinding(host=ep.host, port=ep.port, rating=rating, category=category, issue=issue,
                      impact=impact, fix=fix, cve=cve or [], evidence=evidence)


def _classify_ciphers(ep):
    buckets = {}      # issue_key -> list of cipher names
    for c in ep.ciphers:
        n = (c.get("name") or "").upper()
        bits = c.get("bits") or 0
        dhe = c.get("dhebits") or 0
        tags = []
        if "NULL" in n:
            tags.append("null")
        if "ADH" in n or "AECDH" in n or "ANON" in n:
            tags.append("anon")
        if "EXP" in n:
            tags.append("export")
        if "RC4" in n:
            tags.append("rc4")
        if "DES-CBC3" in n or "3DES" in n or "DES_CBC3" in n:
            tags.append("3des")
        elif re.search(r"\bDES\b|DES-CBC-", n):
            tags.append("des")
        if bits and bits < 112:
            tags.append("weakbits")
        if dhe and dhe < 1024:
            tags.append("weakdh")
        elif dhe and dhe < 2048:
            tags.append("mediumdh")
        for t in tags:
            buckets.setdefault(t, []).append(c.get("name"))
    return buckets


_CIPHER_RULES = {
    "null": ("CRITICAL", "NULL ciphers offered", "NULL ciphers provide no encryption — traffic is sent in the clear.", "Disable all NULL cipher suites.", []),
    "anon": ("HIGH", "Anonymous ciphers offered", "Anonymous ciphers skip server authentication, allowing man-in-the-middle attacks.", "Disable anonymous (ADH/AECDH) cipher suites.", []),
    "export": ("HIGH", "Export-grade ciphers offered", "Export ciphers are deliberately weak and broken in seconds (FREAK/LOGJAM).", "Disable all export cipher suites.", ["CVE-2015-0204"]),
    "rc4": ("HIGH", "RC4 ciphers offered", "RC4 is cryptographically broken; parts of the encrypted stream can be recovered.", "Disable all RC4 cipher suites.", ["CVE-2013-2566", "CVE-2015-2808"]),
    "des": ("HIGH", "Single-DES ciphers offered", "56-bit DES can be brute-forced quickly.", "Disable single-DES cipher suites.", []),
    "3des": ("MEDIUM", "3DES ciphers offered", "64-bit block ciphers like 3DES are vulnerable to SWEET32 on long-lived connections.", "Disable 3DES cipher suites.", ["CVE-2016-2183"]),
    "weakbits": ("HIGH", "Weak (<112-bit) ciphers offered", "Keys this short can be broken with feasible effort.", "Disable cipher suites below 128-bit.", []),
    "weakdh": ("HIGH", "Weak Diffie-Hellman (<1024-bit)", "Small DH groups can be broken, enabling LOGJAM downgrade and decryption.", "Use 2048-bit or stronger DH parameters.", ["CVE-2015-4000"]),
    "mediumdh": ("MEDIUM", "Diffie-Hellman below 2048-bit", "DH groups under 2048-bit are below current guidance.", "Use 2048-bit or stronger DH parameters.", []),
}


def analyze(ep):
    """Turn a (sslscan-derived) Endpoint into a list of TlsFinding, newest-risk first."""
    out = []
    if not ep.reachable:
        return [_f(ep, "INFORMATIONAL", "info", f"Not scanned: {ep.host}:{ep.port}",
                   ep.error or "The endpoint could not be scanned.", "Check the host is up and serving TLS on this port.")]
    p = ep.protocols
    if p.get("SSLv2"):
        out.append(_f(ep, "CRITICAL", "protocol", "SSLv2 supported",
                      "SSLv2 is fundamentally broken and enables the DROWN attack, which can decrypt TLS sessions.",
                      "Disable SSLv2 in the server's TLS configuration.", ["CVE-2016-0800"]))
    if p.get("SSLv3"):
        out.append(_f(ep, "HIGH", "protocol", "SSLv3 supported",
                      "SSLv3 is broken; the POODLE attack recovers plaintext from CBC cipher suites.",
                      "Disable SSLv3 entirely.", ["CVE-2014-3566"]))
    if p.get("TLS1.0"):
        out.append(_f(ep, "MEDIUM", "protocol", "TLS 1.0 supported",
                      "TLS 1.0 is deprecated (RFC 8996), fails PCI DSS, and is exposed to BEAST.",
                      "Disable TLS 1.0 and require TLS 1.2 or higher."))
    if p.get("TLS1.1"):
        out.append(_f(ep, "LOW", "protocol", "TLS 1.1 supported",
                      "TLS 1.1 is deprecated (RFC 8996).",
                      "Disable TLS 1.1 and require TLS 1.2 or higher."))
    if p and not p.get("TLS1.2") and not p.get("TLS1.3"):
        out.append(_f(ep, "HIGH", "protocol", "No modern TLS (1.2/1.3)",
                      "The server offers no modern protocol, so clients must fall back to weak, deprecated ones.",
                      "Enable TLS 1.2 and TLS 1.3."))
    elif p and not p.get("TLS1.3"):
        out.append(_f(ep, "INFORMATIONAL", "protocol", "TLS 1.3 not enabled",
                      "TLS 1.3 is faster and drops legacy weak options.",
                      "Enable TLS 1.3 alongside TLS 1.2."))

    for key, names in _classify_ciphers(ep).items():
        rating, issue, impact, fix, cve = _CIPHER_RULES[key]
        out.append(_f(ep, rating, "cipher", issue, impact, fix, list(cve), evidence=", ".join(sorted(set(names))[:8])))

    v = ep.vulns
    if v.get("heartbleed"):
        out.append(_f(ep, "CRITICAL", "vuln", "Heartbleed",
                      "The server leaks memory to any client, which may include private keys, passwords and session cookies.",
                      "Update OpenSSL to 1.0.1g or later, then replace the certificate and revoke the old one.", ["CVE-2014-0160"]))
    if v.get("insecure_reneg"):
        out.append(_f(ep, "MEDIUM", "vuln", "Insecure renegotiation",
                      "An attacker can inject data into the start of a session.",
                      "Enable only secure (RFC 5746) renegotiation.", ["CVE-2009-3555"]))
    if v.get("compression"):
        out.append(_f(ep, "MEDIUM", "vuln", "TLS compression (CRIME)",
                      "TLS compression lets an attacker recover secrets such as session cookies.",
                      "Disable TLS compression.", ["CVE-2012-4929"]))
    if v.get("no_fallback_scsv"):
        out.append(_f(ep, "LOW", "vuln", "No TLS_FALLBACK_SCSV",
                      "Without downgrade protection, an attacker can force a weaker protocol.",
                      "Enable TLS_FALLBACK_SCSV support."))

    c = ep.cert or {}
    sig = (c.get("sig_alg") or "").lower()
    if "md5" in sig:
        out.append(_f(ep, "HIGH", "certificate", "Certificate signed with MD5",
                      "MD5 signatures can be forged, letting an attacker impersonate the site.",
                      "Reissue the certificate with a SHA-256 signature.", ["CVE-2004-2761"]))
    elif "sha1" in sig:
        out.append(_f(ep, "MEDIUM", "certificate", "Certificate signed with SHA-1",
                      "SHA-1 signatures are deprecated and increasingly forgeable.",
                      "Reissue the certificate with SHA-256 or stronger."))
    if c.get("expired"):
        out.append(_f(ep, "HIGH", "certificate", "Certificate expired",
                      "Clients show security warnings or refuse to connect.", "Renew the certificate."))
    if c.get("self_signed"):
        out.append(_f(ep, "MEDIUM", "certificate", "Self-signed certificate",
                      "Clients cannot verify the server's identity, which also masks man-in-the-middle attacks.",
                      "Install a certificate from a trusted CA."))
    kb = c.get("key_bits") or 0
    if (c.get("key_type") or "").upper() == "RSA" and 0 < kb < 2048:
        out.append(_f(ep, "HIGH", "certificate", f"Weak certificate key ({kb}-bit RSA)",
                      "A short RSA key can be factored, breaking authentication and encryption.",
                      "Reissue with a 2048-bit+ RSA key or an ECDSA P-256 key."))
    days = _days_until(c.get("not_after"))
    if days is not None and not c.get("expired") and 0 <= days <= 30:
        out.append(_f(ep, "LOW", "certificate", f"Certificate expires in {days} day(s)",
                      "An expiring certificate will soon break trust and interrupt service.",
                      "Renew the certificate before it expires."))

    if not out:
        offered = ", ".join(n for n in PROTO_ORDER if p.get(n)) or "unknown"
        out.append(_f(ep, "INFORMATIONAL", "info", f"No TLS issues found on {ep.target}",
                      f"Protocols offered: {offered}. No weak protocol, cipher or known vulnerability was detected.",
                      "Keep the TLS stack and certificate up to date."))
    return out


def _days_until(s):
    if not s:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(s.strip(), fmt)
            return (dt.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
        except ValueError:
            continue
    return None


# --------------------------------------------------------------------- runners
def _run(cmd, timeout, stop):
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except FileNotFoundError:
        raise ScanError(f"{cmd[0]} is not installed.")
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out = ""
    return out


def _scan_one_sslscan(bin_, host, port, timeout, stop):
    with tempfile.TemporaryDirectory(prefix="rd_tls_") as td:
        xmlp = Path(td) / "o.xml"
        _run([bin_, "--no-colour", f"--xml={xmlp}", f"{host}:{port}"], timeout, stop)
        if not xmlp.exists() or xmlp.stat().st_size == 0:
            ep = Endpoint(host=host, port=port, reachable=False,
                          error="sslscan produced no output (host unreachable or not serving TLS)", source="sslscan")
            return ep, analyze(ep), b""
        data = xmlp.read_bytes()
        ep = parse_sslscan_xml(data, host, port)
        return ep, analyze(ep), data


def _scan_one_testssl(bin_, host, port, timeout, stop):
    with tempfile.TemporaryDirectory(prefix="rd_tls_") as td:
        jp = Path(td) / "o.json"
        _run([bin_, "--quiet", "--color", "0", "--jsonfile", str(jp), f"{host}:{port}"], timeout, stop)
        if not jp.exists() or jp.stat().st_size == 0:
            ep = Endpoint(host=host, port=port, reachable=False,
                          error="testssl.sh produced no output (host unreachable or not serving TLS)", source="testssl")
            return ep, analyze(ep), b""
        data = jp.read_bytes()
        try:
            fmap, emap = parse_testssl_json(data)
        except (ValueError, KeyError) as e:
            ep = Endpoint(host=host, port=port, reachable=False, error=f"could not parse testssl output: {e}")
            return ep, analyze(ep), data
        ep = emap.get((host, port)) or next(iter(emap.values()), Endpoint(host=host, port=port))
        finds = fmap.get((host, port)) or next(iter(fmap.values()), [])
        if not finds:
            finds = [_f(ep, "INFORMATIONAL", "info", f"No TLS issues found on {host}:{port}",
                        "No finding at LOW severity or above was reported.", "Keep the TLS stack and certificate up to date.")]
        return ep, finds, data


def run_tls_scan(engine, endpoints, tools=None, on_progress=None, timeout=300, workers=8, stop=None):
    """Scan endpoints concurrently. Returns (findings, endpoint_summaries, raw_outputs)."""
    tools = tools or available_tls_tools()
    bin_ = tools.get(engine)
    if not bin_:
        raise ScanError(f"{engine} is not installed on this machine.")
    if not endpoints:
        raise ScanError("No valid endpoints to scan.")
    one = _scan_one_sslscan if engine == "sslscan" else _scan_one_testssl
    findings, summaries, raws = [], [], {}
    done = 0
    total = len(endpoints)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, total))) as pool:
        futs = {pool.submit(one, bin_, h, p, timeout, stop): (h, p) for h, p in endpoints}
        for fut in concurrent.futures.as_completed(futs):
            h, p = futs[fut]
            try:
                ep, finds, raw = fut.result()
            except ScanError as e:
                ep = Endpoint(host=h, port=p, reachable=False, error=str(e))
                finds = analyze(ep)
                raw = b""
            summaries.append(ep)
            findings.extend(finds)
            if raw:
                raws[f"{h}_{p}"] = raw
            done += 1
            if on_progress:
                on_progress(done, total, ep)
            if stop and stop():
                break
    return findings, summaries, raws
