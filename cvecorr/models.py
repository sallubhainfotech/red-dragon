from dataclasses import dataclass, field, asdict
from typing import List, Optional


@dataclass
class Service:
    """One service observed by a scanner (host + port + product + version)."""
    host: str
    port: str
    protocol: str = "tcp"
    service: str = ""          # e.g. ftp, ssh, http
    product: str = ""          # e.g. vsftpd, OpenSSH, Apache httpd
    version: str = ""          # raw version string from the scanner
    extrainfo: str = ""
    cpes: List[str] = field(default_factory=list)
    hostname: str = ""
    source: str = ""           # nmap / nessus / generic

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}/{self.protocol}"

    def to_dict(self):
        return asdict(self)


@dataclass
class Finding:
    host: str
    port: str
    protocol: str
    service: str
    product: str
    version: str               # cleaned version actually used for matching
    raw_version: str           # the version string exactly as the scanner reported it
    cpe: str                   # vendor:product the match came from
    cve_id: str
    cvss_score: Optional[float]
    cvss_version: str
    severity: str
    match_type: str            # exact | range | any-version
    match_detail: str          # e.g. ">= 2.4.0, < 2.4.51" or "== 2.3.4"
    conditional: bool          # NVD config has an AND (e.g. only on a given OS)
    published: str
    description: str
    cisa_kev: bool
    msf_exploitable: Optional[bool]   # None = Metasploit DB not available
    msf_modules: List[dict] = field(default_factory=list)
    msf_aux_modules: List[dict] = field(default_factory=list)
    edb_exploits: List[dict] = field(default_factory=list)
    backport_warning: bool = False
    nvd_url: str = ""
    # plain-English layer (explain.py)
    risk: str = ""                 # CRITICAL | HIGH | MEDIUM | LOW | INFORMATIONAL
    unrated: bool = False          # NVD has not scored it yet
    title: str = ""
    known_as: str = ""
    summary: str = ""
    who_can_attack: str = ""
    how_to_fix: str = ""
    category: str = ""
    cwes: List[str] = field(default_factory=list)
    cvss_vector: str = ""

    def to_dict(self):
        return asdict(self)
