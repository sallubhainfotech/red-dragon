"""Offline tests: run with  python3 -m unittest discover -s tests -v

NVD is replaced by FakeNVD serving NVD-API-2.0-shaped records, so the matching
logic, parsers and exploit flags are tested without network access.
"""
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cvecorr import versions as V                      # noqa: E402
from cvecorr.cpe import parse_cpe, candidate_tiers      # noqa: E402
from cvecorr.exploits import ExploitIndex               # noqa: E402
from cvecorr.matcher import Correlator, match_entry     # noqa: E402
from cvecorr.models import Service                      # noqa: E402
from cvecorr.parsers import parse_file                  # noqa: E402
from cvecorr import report                              # noqa: E402

FIX = Path(__file__).parent / "fixtures"


def cpe(vendor, product, version="*", update="*"):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


DESC = {
    "CVE-2011-2523": ("vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.",
                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-78"),
    "CVE-2015-1419": ("Unspecified vulnerability in vsftpd 3.0.2 and earlier allows remote attackers to bypass access restrictions via unknown vectors, related to deny_file parsing.",
                      "AV:N/AC:L/Au:N/C:N/I:P/A:N", "CWE-264"),
    "CVE-2021-41773": ("A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives.",
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-22"),
    "CVE-2021-42013": ("It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If CGI scripts are also enabled for these aliased paths, this could allow for remote code execution.",
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-22"),
    "CVE-2017-9798": ("Apache httpd allows remote attackers to read secret data from process memory if the Limit directive can be set in a user's .htaccess file (Optionsbleed).",
                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-416"),
    "CVE-2024-6387": ("A signal handler race condition was found in OpenSSH's server (sshd) which may lead to remote code execution as root on glibc-based Linux systems.",
                      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-364"),
    "CVE-2016-6210": ("sshd in OpenSSH before 7.3 allows remote attackers to enumerate users by leveraging the timing difference between responses.",
                      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-200"),
    "CVE-2008-5161": ("Error handling in the SSH protocol in OpenSSH 4.7p1 when CBC mode is used makes it easier for remote attackers to recover certain plaintext data.",
                      "AV:N/AC:H/Au:N/C:P/I:N/A:N", "CWE-200"),
    "CVE-2011-4130": ("Use-after-free vulnerability in the Response API in ProFTPD before 1.3.3g allows remote authenticated users to execute arbitrary code.",
                      "AV:N/AC:L/Au:S/C:C/I:C/A:C", "CWE-399"),
    "CVE-2009-2446": ("Multiple format string vulnerabilities in MySQL 4.0.0 through 5.0.83 allow remote authenticated users to cause a denial of service (daemon crash).",
                      "AV:N/AC:M/Au:S/C:P/I:P/A:P", "CWE-134"),
}


def cve(cid, entries, score=7.5, kev=False, operator=None, extra_nodes=None):
    nodes = [{"operator": "OR", "negate": False, "cpeMatch": entries}] + (extra_nodes or [])
    config = {"nodes": nodes}
    if operator:
        config["operator"] = operator
    rec = {"id": cid, "published": "2020-01-01T00:00:00.000",
           "descriptions": [{"lang": "en", "value": f"Test description for {cid}"}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
               "version": "3.1", "baseScore": score, "baseSeverity": V and ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM")}}]},
           "configurations": [config]}
    if kev:
        rec["cisaExploitAdd"] = "2021-11-03"
        rec["cisaVulnerabilityName"] = "Apache HTTP Server Path Traversal Vulnerability"
    if cid in DESC:
        text, vector, cwe = DESC[cid]
        rec["descriptions"] = [{"lang": "en", "value": text}]
        key = "cvssMetricV31" if vector.startswith("CVSS:3") else "cvssMetricV2"
        m = rec["metrics"].pop("cvssMetricV31")[0]
        m["cvssData"]["vectorString"] = vector
        rec["metrics"][key] = [m]
        rec["weaknesses"] = [{"source": "nvd", "type": "Primary", "description": [{"lang": "en", "value": cwe}]}]
    return rec


def m(criteria, vulnerable=True, **rng):
    d = {"vulnerable": vulnerable, "criteria": criteria, "matchCriteriaId": "X"}
    d.update(rng)
    return d


DB = {
    ("vsftpd_project", "vsftpd"): [
        cve("CVE-2011-2523", [m(cpe("vsftpd_project", "vsftpd", "2.3.4"))], 9.8),
        cve("CVE-2015-1419", [m(cpe("vsftpd_project", "vsftpd"), versionEndIncluding="3.0.2")], 5.0),
        cve("CVE-2099-0001", [m(cpe("vsftpd_project", "vsftpd"))], 5.0),  # "all versions" wildcard
    ],
    ("apache", "http_server"): [
        cve("CVE-2021-41773", [m(cpe("apache", "http_server", "2.4.49"))], 7.5, kev=True),
        cve("CVE-2021-42013", [m(cpe("apache", "http_server", "2.4.49")), m(cpe("apache", "http_server", "2.4.50"))], 9.8, kev=True),
        cve("CVE-2017-9798", [m(cpe("apache", "http_server"), versionStartIncluding="2.2.0", versionEndExcluding="2.2.35"),
                              m(cpe("apache", "http_server"), versionStartIncluding="2.4.0", versionEndExcluding="2.4.28")], 7.5),
        cve("CVE-2099-0002", [m(cpe("apache", "http_server", "2.4.49"))], 6.1, operator="AND",
            extra_nodes=[{"operator": "OR", "negate": False,
                          "cpeMatch": [m("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", vulnerable=False)]}]),
        cve("CVE-2099-0003", [m(cpe("apache", "http_server", "2.4.49"), vulnerable=False)], 5.0),
    ],
    ("openbsd", "openssh"): [
        cve("CVE-2008-5161", [m(cpe("openbsd", "openssh"), versionEndIncluding="4.7")], 2.6),
        cve("CVE-2099-0004", [m(cpe("openbsd", "openssh", "4.7", "p1"))], 5.0),
        cve("CVE-2016-6210", [m(cpe("openbsd", "openssh"), versionEndExcluding="7.3")], 5.9),
        cve("CVE-2024-6387", [m(cpe("openbsd", "openssh"), versionStartIncluding="8.5", versionEndExcluding="9.8")], 8.1),
    ],
    ("proftpd", "proftpd"): [
        cve("CVE-2010-4221", [m(cpe("proftpd", "proftpd"), versionStartIncluding="1.3.2rc3", versionEndIncluding="1.3.3b")], 10.0),
        cve("CVE-2011-4130", [m(cpe("proftpd", "proftpd"), versionEndExcluding="1.3.3g")], 9.0),
    ],
    ("oracle", "mysql"): [
        cve("CVE-2009-2446", [m(cpe("oracle", "mysql"), versionStartIncluding="5.0.0", versionEndExcluding="5.0.84")], 8.5),
    ],
}


class FakeNVD:
    def __init__(self):
        self.calls = []

    def cves_for_product(self, part, vendor, product):
        self.calls.append((vendor, product))
        return DB.get((vendor, product), [])

    def search_products(self, keyword):
        return []


def write_fixtures(d: Path):
    msf = {
        "exploit_unix/ftp/vsftpd_234_backdoor": {
            "name": "VSFTPD v2.3.4 Backdoor Command Execution", "fullname": "exploit/unix/ftp/vsftpd_234_backdoor",
            "type": "exploit", "rank": 600, "check": True, "references": ["CVE-2011-2523", "OSVDB-73573"]},
        "exploit_multi/http/apache_normalize_path_rce": {
            "name": "Apache 2.4.49/2.4.50 Traversal RCE", "fullname": "exploit/multi/http/apache_normalize_path_rce",
            "type": "exploit", "rank": 600, "check": True, "references": ["CVE-2021-41773", "CVE-2021-42013"]},
        "auxiliary_scanner/http/apache_optionsbleed": {
            "name": "Apache Optionsbleed Scanner", "fullname": "auxiliary/scanner/http/apache_optionsbleed",
            "type": "auxiliary", "rank": 300, "check": False, "references": ["CVE-2017-9798"]},
    }
    (d / "modules_metadata_base.json").write_text(json.dumps(msf))
    with open(d / "files_exploits.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "file", "description", "date_published", "author", "type", "platform", "port",
                    "date_added", "date_updated", "verified", "codes", "tags", "aliases", "screenshot_url",
                    "application_url", "source_url"])
        w.writerow(["49757", "exploits/unix/remote/49757.py", "vsftpd 2.3.4 - Backdoor Command Execution",
                    "2021-04-12", "x", "remote", "unix", "21", "", "", "1", "CVE-2011-2523", "", "", "", "", ""])
        w.writerow(["50383", "exploits/multiple/webapps/50383.sh", "Apache HTTP Server 2.4.49 - Path Traversal & RCE",
                    "2021-10-06", "x", "webapps", "multiple", "", "", "", "1", "CVE-2021-41773", "", "", "", "", ""])


class VersionTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(V.clean_version("7.2p2 Ubuntu 4ubuntu2.10"), "7.2p2")
        self.assertEqual(V.clean_version("5.0.51a-3ubuntu5"), "5.0.51a")
        self.assertEqual(V.clean_version("2.3.4"), "2.3.4")
        self.assertEqual(V.clean_version("3.X - 4.X"), "")
        self.assertEqual(V.clean_version(""), "")
        self.assertEqual(V.clean_version("1:2.4.7-1ubuntu4"), "2.4.7")
        self.assertEqual(V.clean_version("2.0.0-rc1"), "2.0.0rc1")

    def test_compare(self):
        self.assertEqual(V.compare("2.4.49", "2.4.50"), -1)
        self.assertEqual(V.compare("2.4.10", "2.4.9"), 1)
        self.assertEqual(V.compare("7.2p2", "7.3"), -1)
        self.assertEqual(V.compare("7.2p2", "7.2"), 1)
        self.assertEqual(V.compare("2.0rc1", "2.0"), -1)
        self.assertEqual(V.compare("1.3.1", "1.3.2rc3"), -1)
        self.assertEqual(V.compare("1.0.1f", "1.0.1g"), -1)
        self.assertEqual(V.compare("2.4", "2.4.0"), 0)


class CpeTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_cpe("cpe:/a:openbsd:openssh:4.7p1")["version"], "4.7p1")
        p = parse_cpe("cpe:2.3:a:openbsd:openssh:4.7:p1:*:*:*:*:*:*")
        self.assertEqual((p["vendor"], p["product"], p["version"], p["update"]), ("openbsd", "openssh", "4.7", "p1"))

    def test_tiers(self):
        s = Service(host="h", port="21", product="vsftpd", version="2.3.4", cpes=["cpe:/a:vsftpd:vsftpd:2.3.4"])
        tiers = candidate_tiers(s)
        self.assertEqual(tiers[0], [("a", "vsftpd", "vsftpd")])
        self.assertIn(("a", "vsftpd_project", "vsftpd"), tiers[1])
        coyote = Service(host="h", port="8180", product="Apache Tomcat/Coyote JSP engine", version="1.1")
        self.assertNotIn(("a", "apache", "tomcat"), [t for tier in candidate_tiers(coyote) for t in tier])


class MatchTests(unittest.TestCase):
    def test_exact_only_matches_that_version(self):
        e = m(cpe("vsftpd_project", "vsftpd", "2.3.4"))
        self.assertEqual(match_entry(e, "vsftpd_project", "vsftpd", "2.3.4")[0], "exact")
        self.assertIsNone(match_entry(e, "vsftpd_project", "vsftpd", "3.0.5"))
        self.assertIsNone(match_entry(e, "vsftpd_project", "vsftpd", "2.3.40"))

    def test_update_component(self):
        e = m(cpe("openbsd", "openssh", "4.7", "p1"))
        self.assertEqual(match_entry(e, "openbsd", "openssh", "4.7p1")[0], "exact")
        self.assertIsNone(match_entry(e, "openbsd", "openssh", "4.7p2"))

    def test_ranges(self):
        e = m(cpe("openbsd", "openssh"), versionStartIncluding="8.5", versionEndExcluding="9.8")
        self.assertEqual(match_entry(e, "openbsd", "openssh", "9.6p1")[0], "range")
        self.assertIsNone(match_entry(e, "openbsd", "openssh", "9.8p1"))
        self.assertIsNone(match_entry(e, "openbsd", "openssh", "8.4p1"))

    def test_other_product_ignored(self):
        e = m(cpe("apache", "tomcat", "2.4.49"))
        self.assertIsNone(match_entry(e, "apache", "http_server", "2.4.49"))


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        write_fixtures(cls.tmp)
        cls.ex = ExploitIndex(msf_path=cls.tmp / "modules_metadata_base.json",
                              edb_path=cls.tmp / "files_exploits.csv", cache_dir=cls.tmp, log=lambda m: None)
        fmt, cls.services = parse_file(str(ROOT / "samples" / "sample_nmap.xml"))
        cls.fmt = fmt
        cls.findings, cls.summary = Correlator(FakeNVD(), cls.ex).correlate(cls.services)

    def get(self, host, port):
        return {f.cve_id: f for f in self.findings if f.host == host and f.port == port}

    def test_parse(self):
        self.assertEqual(self.fmt, "nmap")
        self.assertEqual(len(self.services), 12)   # closed port excluded

    def test_vsftpd_234(self):
        f = self.get("192.168.56.101", "21")
        self.assertIn("CVE-2011-2523", f)
        self.assertEqual(f["CVE-2011-2523"].match_type, "exact")
        self.assertTrue(f["CVE-2011-2523"].msf_exploitable)
        self.assertEqual(f["CVE-2011-2523"].msf_modules[0]["module"], "exploit/unix/ftp/vsftpd_234_backdoor")
        self.assertEqual(f["CVE-2011-2523"].edb_exploits[0]["edb_id"], "49757")
        self.assertIn("CVE-2015-1419", f)                # range <= 3.0.2
        self.assertFalse(f["CVE-2015-1419"].msf_exploitable)
        self.assertNotIn("CVE-2099-0001", f)              # wildcard excluded by default

    def test_vsftpd_305_clean(self):
        self.assertEqual(self.get("10.0.0.5", "2222"), {})

    def test_apache_2449_vs_2450(self):
        a49, a50 = self.get("10.0.0.5", "443"), self.get("10.0.0.5", "8080")
        self.assertEqual(set(a49), {"CVE-2021-41773", "CVE-2021-42013", "CVE-2099-0002"})
        self.assertTrue(a49["CVE-2099-0002"].conditional)
        self.assertTrue(a49["CVE-2021-41773"].cisa_kev)
        self.assertEqual(set(a50), {"CVE-2021-42013"})

    def test_apache_228(self):
        f = self.get("192.168.56.101", "80")
        self.assertEqual(set(f), {"CVE-2017-9798"})
        self.assertFalse(f["CVE-2017-9798"].msf_exploitable)     # only auxiliary module
        self.assertEqual(len(f["CVE-2017-9798"].msf_aux_modules), 1)
        self.assertTrue(f["CVE-2017-9798"].backport_warning)     # "(Ubuntu)"

    def test_openssh(self):
        old = self.get("192.168.56.101", "22")
        self.assertEqual(set(old), {"CVE-2008-5161", "CVE-2099-0004", "CVE-2016-6210"})
        new = self.get("10.0.0.5", "22")
        self.assertEqual(set(new), {"CVE-2024-6387"})
        self.assertTrue(new["CVE-2024-6387"].backport_warning)

    def test_proftpd_prerelease(self):
        self.assertEqual(set(self.get("192.168.56.101", "2121")), {"CVE-2011-4130"})

    def test_mysql_alias(self):
        self.assertEqual(set(self.get("192.168.56.101", "3306")), {"CVE-2009-2446"})

    def test_skips(self):
        st = {s["port"]: s["status"] for s in self.summary if s["host"] == "192.168.56.101"}
        self.assertIn("no exact version", st["139"])    # Samba 3.X - 4.X
        self.assertIn("no exact version", st["6667"])   # UnrealIRCd without version

    def test_detected_raw_version(self):
        # OpenSSH 4.7p1 raw banner carried into the finding and shown in Technical details
        f = self.get("192.168.56.101", "22")["CVE-2099-0004"]
        self.assertEqual(f.raw_version, "4.7p1 Debian 8ubuntu1")
        self.assertEqual(f.version, "4.7p1")
        html = report.to_html([f], self.summary, report.meta_for("s", "nmap", self.ex))
        self.assertIn("Detected version", html)
        self.assertIn("4.7p1 Debian 8ubuntu1", html)

    def test_inventory_page(self):
        html = report.inventory_html(self.summary, report.meta_for("sample", "nmap", self.ex))
        self.assertIn("Inventory", html)
        self.assertIn("Hosts, ports, services and versions", html)
        self.assertIn("vsftpd", html)
        self.assertIn("Services by type", html)
        self.assertIn("2.3.4", html)                     # a version string present
        self.assertIn("Open services", html)             # a count KPI

    def test_reports(self):
        meta = report.meta_for("sample", "nmap", self.ex)
        html = report.to_html(self.findings, self.summary, meta)
        self.assertIn("CVE-2011-2523", html)
        self.assertIn("exploit/unix/ftp/vsftpd_234_backdoor", html)
        js = json.loads(report.to_json(self.findings, self.summary, meta))
        self.assertEqual(len(js["findings"]), len(self.findings))
        self.assertIn("CVE-2021-41773", report.to_csv(self.findings))

    def test_unknown_when_no_msf_db(self):
        ex = ExploitIndex(msf_path="/nonexistent", edb_path="/nonexistent", cache_dir=self.tmp / "empty",
                          log=lambda m: None)
        ex.msf_loaded = False
        ex.msf.clear()
        f, _ = Correlator(FakeNVD(), ex).correlate([s for s in self.services if s.port == "21"][:1])
        self.assertTrue(all(x.msf_exploitable is None for x in f))


class PlainEnglish(EndToEnd):
    def test_fields(self):
        f = self.get("192.168.56.101", "21")["CVE-2011-2523"]
        self.assertEqual(f.risk, "CRITICAL")
        self.assertTrue(f.title.startswith("vsftpd 2.3.4:"))
        self.assertTrue(f.summary and f.who_can_attack and f.how_to_fix)
        self.assertEqual(f.known_as, "VSFTPD v2.3.4 Backdoor Command Execution")
        self.assertEqual(f.category, "backdoor")
        self.assertIn("no login needed", f.who_can_attack)
        a = self.get("10.0.0.5", "443")
        self.assertEqual(a["CVE-2021-41773"].category, "traversal")
        self.assertEqual(a["CVE-2021-41773"].known_as, "Apache HTTP Server Path Traversal Vulnerability")
        self.assertEqual(self.get("10.0.0.5", "22")["CVE-2024-6387"].category, "rce")
        self.assertEqual(self.get("192.168.56.101", "22")["CVE-2016-6210"].category, "enum")

    def test_rapid7_link(self):
        html = report.to_html(self.findings, self.summary, report.meta_for("s", "nmap", self.ex))
        self.assertIn("https://www.rapid7.com/db/modules/exploit/unix/ftp/vsftpd_234_backdoor/", html)
        for r in ("Critical", "High", "Medium", "Low", "Informational"):
            self.assertIn(r, html)

    def test_informational(self):
        infos = report.info_items(self.summary)
        self.assertTrue(any("no known vulnerabilities" in i["title"] for i in infos))   # vsftpd 3.0.5
        self.assertTrue(any("could not be identified" in i["title"] for i in infos))   # samba 3.X

    def test_classify_and_vector(self):
        from cvecorr.explain import classify, who_can_attack, how_to_fix
        self.assertEqual(classify("allows remote attackers to execute arbitrary code", [])[0], "rce")
        self.assertEqual(classify("A path traversal attack ...", [])[0], "traversal")
        self.assertEqual(classify("something vague", ["CWE-79"])[0], "xss")
        self.assertEqual(classify("a change was made", [])[0], "other")       # 'change' must not hit DoS 'hang'
        self.assertIn("no login needed", who_can_attack("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertIn("tricked", who_can_attack("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"))
        self.assertIn("9.8 or later", how_to_fix("OpenSSH", "range", ">= 8.5, < 9.8", False))


class ConfigAndWeb(unittest.TestCase):
    def setUp(self):
        import os
        self.tmp = Path(tempfile.mkdtemp())
        os.environ["CVECORR_CONFIG"] = str(self.tmp / "config.json")
        os.environ.pop("NVD_API_KEY", None)

    def test_config_roundtrip(self):
        import os
        import stat
        from cvecorr import config
        config.save_key("12345678-1234-1234-1234-123456789abc")
        self.assertEqual(config.resolve_key(), ("12345678-1234-1234-1234-123456789abc", "saved"))
        self.assertEqual(stat.S_IMODE(os.stat(config.config_path()).st_mode), 0o600)
        config.remove_key()
        self.assertEqual(config.resolve_key(), ("", ""))

    def test_web_key_flow(self):
        from cvecorr.nvd import NVDClient
        from cvecorr.web import create_app
        nvd = NVDClient(cache_dir=self.tmp, offline=True, log=lambda m: None)
        nvd.ping = lambda key=None: 200 if key in (None, "12345678-1234-1234-1234-123456789abc") or key == nvd.api_key else 404
        ex = ExploitIndex(msf_path="/x", edb_path="/x", cache_dir=self.tmp / "e", log=lambda m: None)
        app = create_app(nvd, ex)
        c = app.test_client()
        page = c.get("/settings").get_data(as_text=True)
        token = page.split("const CSRF='")[1].split("'")[0]
        self.assertEqual(c.post("/api/key", json={"key": "12345678-1234-1234-1234-123456789abc"}).status_code, 403)
        h = {"X-CSRF-Token": token}
        self.assertEqual(c.post("/api/key", json={"key": "bad"}, headers=h).status_code, 400)
        self.assertEqual(c.post("/api/key", json={"key": "aaaaaaaa-1234-1234-1234-123456789abc"}, headers=h).status_code, 400)
        r = c.post("/api/key", json={"key": "12345678-1234-1234-1234-123456789abc"}, headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(nvd.api_key, "12345678-1234-1234-1234-123456789abc")
        self.assertIn("9abc", c.get("/settings").get_data(as_text=True))
        self.assertNotIn("12345678-1234-1234-1234-123456789abc", c.get("/settings").get_data(as_text=True))
        self.assertEqual(c.post("/api/key/delete", headers=h).status_code, 200)
        self.assertIsNone(nvd.api_key)


class ScannerModule(unittest.TestCase):
    def test_valid_target(self):
        from cvecorr import scanner as S
        for t in ("192.168.1.1", "10.0.0.0/24", "example.com", "a.b.c.example.co.uk", "::1", "fe80::1/64"):
            self.assertTrue(S.valid_target(t), t)
        for t in ("-sV", "1.2.3.4;rm", "$(whoami)", "a b", "", "-oX", "host name", "http://x"):
            self.assertFalse(S.valid_target(t), t)

    def test_parse_targets(self):
        from cvecorr import scanner as S
        good, bad = S.parse_targets("10.0.0.5, 10.0.0.5\nexample.com  bad;token -flag")
        self.assertEqual(good, ["10.0.0.5", "example.com"])
        self.assertEqual(bad, ["bad;token", "-flag"])

    def test_valid_ports(self):
        from cvecorr import scanner as S
        self.assertTrue(S.valid_ports("80,443,8000-8100"))
        self.assertFalse(S.valid_ports("80,abc"))
        self.assertFalse(S.valid_ports("70000"))
        self.assertFalse(S.valid_ports("-p80"))

    def test_build_nmap_cmd(self):
        from cvecorr import scanner as S
        cmd = S.build_nmap_cmd("/usr/bin/nmap", ["10.0.0.5", "example.com"], "standard", "", ["-Pn", "-sS", "rm -rf"], "/tmp/o.xml")
        self.assertEqual(cmd[0], "/usr/bin/nmap")
        self.assertIn("-sV", cmd); self.assertIn("-oX", cmd)
        self.assertIn("-Pn", cmd); self.assertIn("-sS", cmd)
        self.assertNotIn("rm -rf", cmd)                       # unknown flag dropped
        self.assertEqual(cmd[-3:], ["--", "10.0.0.5", "example.com"])   # targets after --
        self.assertLess(cmd.index("--"), cmd.index("10.0.0.5"))
        with self.assertRaises(S.ScanError):
            S.build_nmap_cmd("nmap", ["x"], "custom", "")      # custom needs ports
        with self.assertRaises(S.ScanError):
            S.build_nmap_cmd("nmap", ["x"], "standard", "99,bad")

    def test_build_rustscan_cmd(self):
        from cvecorr import scanner as S
        cmd = S.build_rustscan_cmd("/usr/bin/rustscan", ["10.0.0.5", "10.0.0.6"], "80,443", "/tmp/o.xml")
        self.assertEqual(cmd[0], "/usr/bin/rustscan")
        self.assertIn("10.0.0.5,10.0.0.6", cmd)
        i = cmd.index("--")
        self.assertEqual(cmd[i + 1:], ["-sV", "-oX", "/tmp/o.xml"])

    def test_run_scan_with_fake_nmap(self):
        """A stub 'nmap' that just writes the bundled sample XML; proves the pipeline wiring."""
        import stat, tempfile
        from cvecorr import scanner as S
        d = Path(tempfile.mkdtemp())
        fake = d / "nmap"
        sample = (ROOT / "samples" / "sample_nmap.xml").read_text()
        fake.write_text("#!/usr/bin/env python3\nimport sys\n"
                        "o=sys.argv[sys.argv.index('-oX')+1]\n"
                        f"open(o,'w').write({sample!r})\n")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC | stat.S_IRWXU)
        fmt, xml = S.run_scan("nmap", ["192.168.56.101"], tools={"nmap": str(fake)}, profile="quick")
        self.assertEqual(fmt, "nmap")
        self.assertIn(b"vsftpd", xml)
        from cvecorr.parsers import parse_file
        self.assertTrue(parse_file(xml)[1])

    def test_run_scan_missing_tool(self):
        from cvecorr import scanner as S
        with self.assertRaises(S.ScanError):
            S.run_scan("nmap", ["10.0.0.5"], tools={"nmap": None})


class WebScanRoutes(ConfigAndWeb):
    def app(self, tools):
        from cvecorr.nvd import NVDClient
        from cvecorr.web import create_app
        import cvecorr.scanner as S
        self._orig = S.available_tools
        S.available_tools = lambda: tools
        nvd = NVDClient(cache_dir=self.tmp, offline=True, log=lambda m: None)
        ex = ExploitIndex(msf_path="/x", edb_path="/x", cache_dir=self.tmp / "e2", log=lambda m: None)
        app = create_app(nvd, ex)
        return app

    def tearDown(self):
        import cvecorr.scanner as S
        if hasattr(self, "_orig"):
            S.available_tools = self._orig

    def token(self, c, path="/scan"):
        return c.get(path).get_data(as_text=True).split("const CSRF='")[1].split("'")[0]

    def test_pages_and_nav(self):
        c = self.app({"nmap": "/usr/bin/nmap", "rustscan": None, "masscan": None, "naabu": None}).test_client()
        self.assertEqual(c.get("/").status_code, 302)              # / redirects to /scan
        for path in ("/scan", "/upload", "/settings"):
            self.assertEqual(c.get(path).status_code, 200, path)
        scan = c.get("/scan").get_data(as_text=True)
        self.assertIn("Nmap", scan)
        self.assertIn("not installed", scan)                       # rustscan shown unavailable

    def test_scan_requires_auth_and_csrf(self):
        c = self.app({"nmap": "/usr/bin/nmap"}).test_client()
        tok = self.token(c)
        self.assertEqual(c.post("/scan/run", data={"engine": "nmap", "targets": "10.0.0.5"}).status_code, 403)
        r = c.post("/scan/run", data={"engine": "nmap", "targets": "10.0.0.5"}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 400)                        # authorized not checked
        self.assertIn("authorised", r.get_json()["error"])

    def test_scan_validates_targets(self):
        c = self.app({"nmap": "/usr/bin/nmap"}).test_client()
        tok = self.token(c)
        h = {"X-CSRF-Token": tok}
        r = c.post("/scan/run", data={"engine": "nmap", "targets": "not;a target", "authorized": "on"}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = c.post("/scan/run", data={"engine": "rustscan", "targets": "10.0.0.5", "authorized": "on"}, headers=h)
        self.assertEqual(r.status_code, 400)                        # engine not available
        r = c.post("/scan/run", data={"engine": "nmap", "targets": "10.0.0.5", "ports": "bad", "authorized": "on"}, headers=h)
        self.assertEqual(r.status_code, 400)

    def test_delete_recent_job(self):
        app = self.app({"nmap": "/usr/bin/nmap"})
        c = app.test_client()
        tok = self.token(c)
        # seed a job by uploading a sample file
        sample = (ROOT / "samples" / "sample_nmap.xml").read_bytes()
        r = c.post("/upload/run", data={"file": (__import__("io").BytesIO(sample), "s.xml")},
                   headers={"X-CSRF-Token": tok}, content_type="multipart/form-data")
        jid = r.get_json()["job"]
        self.assertIn(jid, c.get("/scan").get_data(as_text=True))                 # shows in Recent
        self.assertEqual(c.post("/job/" + jid + "/delete").status_code, 403)      # CSRF required
        self.assertEqual(c.post("/job/" + jid + "/delete", headers={"X-CSRF-Token": tok}).status_code, 200)
        self.assertNotIn("data-del='" + jid + "'", c.get("/scan").get_data(as_text=True))  # gone
        self.assertEqual(c.get("/job/" + jid).status_code, 404)                   # job removed

    def test_scan_pipeline_with_fake_nmap(self):
        import time
        d = self.tmp / "bin"; d.mkdir(exist_ok=True)
        fake = d / "nmap"
        sample = (ROOT / "samples" / "sample_nmap.xml").read_text()
        fake.write_text("#!/usr/bin/env python3\nimport sys\no=sys.argv[sys.argv.index('-oX')+1]\n"
                        f"open(o,'w').write({sample!r})\n")
        fake.chmod(0o755)
        app = self.app({"nmap": str(fake), "rustscan": None, "masscan": None, "naabu": None})
        c = app.test_client()
        tok = self.token(c)
        r = c.post("/scan/run", data={"engine": "nmap", "targets": "192.168.56.101", "authorized": "on"},
                   headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200)
        jid = r.get_json()["job"]
        for _ in range(60):
            st = c.get("/job/" + jid).get_json()
            if st["state"] in ("done", "error"):
                break
            time.sleep(0.1)
        self.assertEqual(st["state"], "done", st["message"])
        self.assertEqual(c.get("/report/" + jid + ".xml").status_code, 200)   # scan XML downloadable
        self.assertIn("vsftpd", c.get("/report/" + jid).get_data(as_text=True))


SSLSCAN_XML = b'''<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1">
 <ssltest host="10.0.0.5" port="443">
  <protocol type="ssl" version="2" enabled="0"/>
  <protocol type="ssl" version="3" enabled="1"/>
  <protocol type="tls" version="1.0" enabled="1"/>
  <protocol type="tls" version="1.1" enabled="1"/>
  <protocol type="tls" version="1.2" enabled="1"/>
  <protocol type="tls" version="1.3" enabled="0"/>
  <fallback supported="0"/>
  <renegotiation supported="1" secure="0"/>
  <compression supported="1"/>
  <heartbleed sslversion="TLSv1.2" vulnerable="1"/>
  <heartbleed sslversion="TLSv1.1" vulnerable="0"/>
  <cipher status="preferred" sslversion="TLSv1.2" bits="128" cipher="ECDHE-RSA-AES128-GCM-SHA256" strength="acceptable"/>
  <cipher status="accepted" sslversion="TLSv1.2" bits="112" cipher="ECDHE-RSA-DES-CBC3-SHA" strength="medium"/>
  <cipher status="accepted" sslversion="TLSv1.0" bits="128" cipher="RC4-SHA" strength="weak"/>
  <cipher status="accepted" sslversion="TLSv1.0" bits="0" cipher="NULL-SHA" strength="null"/>
  <cipher status="accepted" sslversion="SSLv3" bits="40" cipher="EXP-RC4-MD5" strength="weak"/>
  <cipher status="accepted" sslversion="TLSv1.2" bits="128" cipher="DHE-RSA-AES128-SHA" strength="acceptable" dhebits="1024"/>
  <certificate>
    <signature-algorithm>sha1WithRSAEncryption</signature-algorithm>
    <pk type="RSA" bits="1024"/>
    <self-signed>true</self-signed>
    <expired>false</expired>
    <not-valid-after>Dec 31 23:59:59 2029 GMT</not-valid-after>
  </certificate>
 </ssltest>
</document>'''

TESTSSL_JSON = b'''[
 {"id":"SSLv2","ip":"example.com/93.184.216.34","port":"443","severity":"OK","finding":"not offered"},
 {"id":"SSLv3","ip":"example.com/93.184.216.34","port":"443","severity":"OK","finding":"not offered"},
 {"id":"TLS1","ip":"example.com/93.184.216.34","port":"443","severity":"LOW","finding":"offered (deprecated)"},
 {"id":"TLS1_2","ip":"example.com/93.184.216.34","port":"443","severity":"OK","finding":"offered"},
 {"id":"heartbleed","ip":"example.com/93.184.216.34","port":"443","severity":"CRITICAL","finding":"VULNERABLE","cve":"CVE-2014-0160","cwe":"CWE-119"},
 {"id":"RC4","ip":"example.com/93.184.216.34","port":"443","severity":"HIGH","finding":"RC4 offered","cve":"CVE-2013-2566 CVE-2015-2808"},
 {"id":"SWEET32","ip":"example.com/93.184.216.34","port":"443","severity":"MEDIUM","finding":"3DES offered","cve":"CVE-2016-2183"},
 {"id":"some_unknown_check","ip":"example.com/93.184.216.34","port":"443","severity":"HIGH","finding":"weird thing"}
]'''


class TlsEndpoints(unittest.TestCase):
    def test_parse_endpoints(self):
        from cvecorr import tlsscan as T
        good, bad = T.parse_endpoints("10.0.0.5\nhost.example:8443\n[::1]:443\nbad;x", "443,8443")
        self.assertIn(("10.0.0.5", 443), good)
        self.assertIn(("10.0.0.5", 8443), good)
        self.assertIn(("host.example", 8443), good)
        self.assertIn(("::1", 443), good)
        self.assertIn("bad;x", bad)

    def test_cidr_expand(self):
        from cvecorr import tlsscan as T
        good, _ = T.parse_endpoints("192.168.1.0/30", "443")
        hosts = {h for h, p in good}
        self.assertTrue({"192.168.1.1", "192.168.1.2"} <= hosts)
        self.assertNotIn("not", {h for h, p in good})

    def test_ports(self):
        from cvecorr import tlsscan as T
        self.assertEqual(T.parse_ports("443, 8443"), [443, 8443])
        self.assertEqual(T.parse_ports(""), [443])


class TlsAnalyzeSslscan(unittest.TestCase):
    def setUp(self):
        from cvecorr import tlsscan as T
        self.ep = T.parse_sslscan_xml(SSLSCAN_XML, "10.0.0.5", 443)
        self.finds = T.analyze(self.ep)
        self.by = {f.issue: f for f in self.finds}

    def test_protocols_parsed(self):
        self.assertTrue(self.ep.protocols["SSLv3"])
        self.assertFalse(self.ep.protocols["SSLv2"])
        self.assertFalse(self.ep.protocols["TLS1.3"])

    def test_protocol_findings(self):
        self.assertIn("SSLv3 supported", self.by)
        self.assertEqual(self.by["SSLv3 supported"].rating, "HIGH")
        self.assertIn("CVE-2014-3566", self.by["SSLv3 supported"].cve)
        self.assertIn("TLS 1.0 supported", self.by)
        self.assertIn("TLS 1.3 not enabled", self.by)

    def test_cipher_findings(self):
        self.assertIn("RC4 ciphers offered", self.by)
        self.assertIn("NULL ciphers offered", self.by)
        self.assertEqual(self.by["NULL ciphers offered"].rating, "CRITICAL")
        self.assertIn("Export-grade ciphers offered", self.by)
        self.assertIn("3DES ciphers offered", self.by)
        self.assertNotIn("Weak Diffie-Hellman (<1024-bit)", self.by)   # dhe=1024 is not <1024
        self.assertIn("Diffie-Hellman below 2048-bit", self.by)        # 1024 -> medium

    def test_vuln_and_cert(self):
        self.assertEqual(self.by["Heartbleed"].rating, "CRITICAL")
        self.assertIn("Heartbleed", self.by)
        self.assertIn("Insecure renegotiation", self.by)
        self.assertIn("TLS compression (CRIME)", self.by)
        self.assertIn("Certificate signed with SHA-1", self.by)
        self.assertIn("Self-signed certificate", self.by)
        self.assertTrue(any("Weak certificate key" in k for k in self.by))

    def test_every_finding_has_impact_and_fix(self):
        for f in self.finds:
            self.assertTrue(f.impact and f.fix, f.issue)

    def test_reports_render(self):
        from cvecorr import tlsreport
        meta = tlsreport.meta_for("sslscan", 1)
        html = tlsreport.to_html(self.finds, [self.ep], meta)
        self.assertIn("Heartbleed", html)
        self.assertIn("SSL/TLS report", html)
        self.assertIn("CVE-2014-0160", html)
        self.assertIn("CVE-2014-3566", tlsreport.to_csv(self.finds))
        import json as _j
        self.assertTrue(_j.loads(tlsreport.to_json(self.finds, [self.ep], meta))["findings"])


class TlsAnalyzeTestssl(unittest.TestCase):
    def test_parse(self):
        from cvecorr import tlsscan as T
        fmap, emap = T.parse_testssl_json(TESTSSL_JSON)
        key = ("example.com", 443)
        issues = {f.issue for f in fmap[key]}
        self.assertIn("Heartbleed", issues)
        self.assertIn("RC4 ciphers offered", issues)
        self.assertIn("SWEET32", issues)
        hb = next(f for f in fmap[key] if f.issue == "Heartbleed")
        self.assertEqual(hb.rating, "CRITICAL")
        self.assertIn("CVE-2014-0160", hb.cve)
        rc4 = next(f for f in fmap[key] if f.issue == "RC4 ciphers offered")
        self.assertIn("CVE-2015-2808", rc4.cve)
        # unknown high-severity id still becomes a finding
        self.assertTrue(any(f.evidence == "weird thing" for f in fmap[key]))
        # OK/info rows are not findings
        self.assertNotIn("SSLv2", issues)
        # protocol summary captured
        self.assertTrue(emap[key].protocols.get("TLS1.2"))
        self.assertFalse(emap[key].protocols.get("SSLv3"))


class TlsWebRoutes(ConfigAndWeb):
    def app(self, tls_tools):
        from cvecorr.nvd import NVDClient
        from cvecorr.web import create_app
        import cvecorr.tlsscan as T
        self._orig = T.available_tls_tools
        T.available_tls_tools = lambda: tls_tools
        nvd = NVDClient(cache_dir=self.tmp, offline=True, log=lambda m: None)
        ex = ExploitIndex(msf_path="/x", edb_path="/x", cache_dir=self.tmp / "e3", log=lambda m: None)
        return create_app(nvd, ex)

    def tearDown(self):
        import cvecorr.tlsscan as T
        if hasattr(self, "_orig"):
            T.available_tls_tools = self._orig

    def test_pages_present(self):
        c = self.app({"sslscan": "/usr/bin/sslscan", "testssl": None}).test_client()
        for path in ("/tls", "/about"):
            self.assertEqual(c.get(path).status_code, 200, path)
        tls = c.get("/tls").get_data(as_text=True)
        self.assertIn("sslscan", tls)
        self.assertIn("Red Dragon", tls)                 # rebrand present
        self.assertIn("CVE Correlation Scanner", tls)    # tagline present
        self.assertIn("not installed", tls)              # testssl shown unavailable

    def test_tls_requires_auth(self):
        c = self.app({"sslscan": "/usr/bin/sslscan"}).test_client()
        tok = c.get("/tls").get_data(as_text=True).split("const CSRF='")[1].split("'")[0]
        r = c.post("/tls/run", data={"engine": "sslscan", "targets": "10.0.0.5"}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 400)
        self.assertIn("authorised", r.get_json()["error"])

    def test_tls_pipeline_with_fake_sslscan(self):
        import time
        d = self.tmp / "bin2"; d.mkdir(exist_ok=True)
        fake = d / "sslscan"
        xml = SSLSCAN_XML.decode()
        fake.write_text("#!/usr/bin/env python3\nimport sys\n"
                        "o=[a[6:] for a in sys.argv if a.startswith('--xml=')][0]\n"
                        f"open(o,'w').write({xml!r})\n")
        fake.chmod(0o755)
        app = self.app({"sslscan": str(fake), "testssl": None})
        c = app.test_client()
        tok = c.get("/tls").get_data(as_text=True).split("const CSRF='")[1].split("'")[0]
        r = c.post("/tls/run", data={"engine": "sslscan", "targets": "10.0.0.5", "ports": "443", "authorized": "on"},
                   headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200)
        jid = r.get_json()["job"]
        for _ in range(60):
            st = c.get("/job/" + jid).get_json()
            if st["state"] in ("done", "error"):
                break
            time.sleep(0.1)
        self.assertEqual(st["state"], "done", st["message"])
        rep = c.get("/report/" + jid).get_data(as_text=True)
        self.assertIn("Heartbleed", rep)
        self.assertEqual(c.get("/report/" + jid + ".csv").status_code, 200)


APS_XML = b'''<?xml version="1.0" encoding="UTF-8"?>
<Advanced_Port_scanner>
 <row status="unknown" ip="10.0.0.1" mac="00:00:00:00:00:00"></row>
 <row status="alive" name="SRV1" os_version="Linux" ip="10.0.0.10" mac="AA:BB:CC:DD:EE:FF">
   <service port="22" version="OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 Ubuntu Linux; protocol 2.0"/>
   <service port="80" version="Microsoft IIS httpd 10.0"/>
   <service port="139" version="Samba smbd 4.6.2"/>
   <service port="135" version="Microsoft Windows RPC"/>
   <service port="3306" version=""/>
 </row>
 <row status="alive" name="10.0.0.11" ip="10.0.0.11" mac="11:22:33:44:55:66" https_version="Tunnel is TLSv1: Microsoft IIS httpd 10.0">
   <service port="443" version="Tunnel is ssl: unknown service"/>
   <service port="8081" version="Apache httpd 2.2.21"/>
 </row>
</Advanced_Port_scanner>'''


class AdvancedPortScanner(unittest.TestCase):
    def test_split_product_version(self):
        from cvecorr.parsers import split_product_version as sp
        self.assertEqual(sp("Microsoft IIS httpd 10.0"), ("Microsoft IIS httpd", "10.0"))
        self.assertEqual(sp("Samba smbd 4.6.2"), ("Samba smbd", "4.6.2"))
        self.assertEqual(sp("OpenSSH 8.9p1 Ubuntu 3ubuntu0.13 Ubuntu Linux; protocol 2.0")[0], "OpenSSH")
        self.assertEqual(sp("Apache httpd"), ("Apache httpd", ""))          # product, no version
        self.assertEqual(sp("Microsoft Windows RPC"), ("Microsoft Windows RPC", ""))
        self.assertEqual(sp("Tunnel is ssl: unknown service"), ("", ""))    # tunnel + unknown dropped
        self.assertEqual(sp("Tunnel is TLSv1: Microsoft IIS httpd 10.0"), ("Microsoft IIS httpd", "10.0"))

    def test_parse(self):
        from cvecorr.parsers import parse_file
        from cvecorr import versions as V
        fmt, svcs = parse_file(APS_XML)
        self.assertEqual(fmt, "advanced-port-scanner")
        by = {(s.host, s.port): s for s in svcs}
        ssh = by[("10.0.0.10", "22")]
        self.assertEqual(ssh.product, "OpenSSH")
        self.assertEqual(V.clean_version(ssh.version), "8.9p1")
        self.assertEqual(ssh.service, "ssh")                                # well-known port name
        self.assertEqual(by[("10.0.0.10", "80")].product, "Microsoft IIS httpd")
        self.assertEqual(V.clean_version(by[("10.0.0.10", "80")].version), "10.0")
        self.assertEqual(by[("10.0.0.10", "139")].product, "Samba smbd")
        self.assertEqual(by[("10.0.0.10", "135")].product, "Microsoft Windows RPC")   # no version
        self.assertEqual(V.clean_version(by[("10.0.0.10", "135")].version), "")
        self.assertEqual(by[("10.0.0.11", "8081")].product, "Apache httpd")
        # 443 service had unknown-service; row https_version used as fallback
        self.assertEqual(by[("10.0.0.11", "443")].product, "Microsoft IIS httpd")

    def test_correlates_with_fake_nvd(self):
        from cvecorr.parsers import parse_file
        from cvecorr.matcher import Correlator
        tmp = Path(tempfile.mkdtemp())
        write_fixtures(tmp)
        ex = ExploitIndex(msf_path=tmp / "modules_metadata_base.json",
                          edb_path=tmp / "files_exploits.csv", cache_dir=tmp, log=lambda m: None)
        _, svcs = parse_file(APS_XML)

        class FakeNVD2:
            def cves_for_product(self, part, vendor, product):
                if (vendor, product) == ("openbsd", "openssh"):
                    return [cve("CVE-2024-6387", [m(cpe("openbsd", "openssh"),
                            versionStartIncluding="8.5", versionEndExcluding="9.8")], 8.1)]
                return []

            def search_products(self, keyword):
                return []
        findings, summary = Correlator(FakeNVD2(), ex).correlate(svcs)
        # OpenSSH 8.9p1 now matches once the product is parsed out (was impossible before the fix)
        self.assertTrue(any(f.cve_id == "CVE-2024-6387" and f.host == "10.0.0.10" for f in findings))


class TlsEndpointExtraction(unittest.TestCase):
    def test_detect(self):
        from cvecorr.tlsscan import tls_endpoints_from_services as te
        from cvecorr.models import Service
        svcs = [
            Service(host="h1", port="443", service="https"),
            Service(host="h1", port="80", service="http"),
            Service(host="h2", port="8443", service=""),
            Service(host="h3", port="25", service="smtp", version="Postfix smtpd"),
            Service(host="h4", port="3389", service="ms-wbt-server", version="Tunnel is Microsoft SChannel TLS"),
            Service(host="h5", port="5000", service="", product="nginx", version="Tunnel is ssl: nginx"),
            Service(host="h6", port="636", service="ldapssl"),
        ]
        eps = te(svcs)
        got = {(e["host"], e["port"]): e["reason"] for e in eps}
        self.assertIn(("h1", 443), got)
        self.assertNotIn(("h1", 80), got)           # plain http excluded
        self.assertIn(("h2", 8443), got)
        self.assertNotIn(("h3", 25), got)           # plain smtp excluded
        self.assertIn(("h4", 3389), got)            # RDP / SChannel
        self.assertIn(("h5", 5000), got)            # banner says ssl
        self.assertIn("SSL", got[("h5", 5000)])
        self.assertIn(("h6", 636), got)

    def test_extract_route(self):
        import io, tempfile, os
        os.environ["CVECORR_CONFIG"] = str(Path(tempfile.mkdtemp()) / "c.json")
        os.environ.pop("NVD_API_KEY", None)
        from cvecorr.nvd import NVDClient
        from cvecorr.web import create_app
        tmp = Path(tempfile.mkdtemp())
        nvd = NVDClient(cache_dir=tmp, offline=True, log=lambda m: None)
        ex = ExploitIndex(msf_path="/x", edb_path="/x", cache_dir=tmp, log=lambda m: None)
        c = create_app(nvd, ex).test_client()
        tok = c.get("/tls").get_data(as_text=True).split("const CSRF='")[1].split("'")[0]
        xml = b"""<?xml version="1.0"?><Advanced_Port_scanner>
          <row status="alive" ip="10.0.0.9"><service port="443" version="Tunnel is ssl: nginx"/>
          <service port="80" version="nginx"/></row></Advanced_Port_scanner>"""
        r = c.post("/tls/extract", data={"file": (io.BytesIO(xml), "s.xml")},
                   headers={"X-CSRF-Token": tok}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200)
        j = r.get_json()
        self.assertEqual(j["count"], 1)
        self.assertEqual(j["endpoints"][0]["host"], "10.0.0.9")
        self.assertEqual(j["endpoints"][0]["port"], 443)
        # CSRF enforced
        self.assertEqual(c.post("/tls/extract", data={"file": (io.BytesIO(xml), "s.xml")},
                                content_type="multipart/form-data").status_code, 403)


class WebAuth(unittest.TestCase):
    def setUp(self):
        import tempfile, os
        os.environ["CVECORR_CONFIG"] = str(Path(tempfile.mkdtemp()) / "c.json")
        os.environ.pop("NVD_API_KEY", None)
        self.tmp = Path(tempfile.mkdtemp())

    def _app(self):
        from cvecorr.nvd import NVDClient
        from cvecorr.web import create_app
        nvd = NVDClient(cache_dir=self.tmp, offline=True, log=lambda m: None)
        ex = ExploitIndex(msf_path="/x", edb_path="/x", cache_dir=self.tmp, log=lambda m: None)
        return create_app(nvd, ex)

    def test_open_when_no_user(self):
        from cvecorr import config
        self.assertFalse(config.auth_enabled())
        self.assertEqual(self._app().test_client().get("/scan").status_code, 200)

    def test_login_required_and_flow(self):
        from cvecorr import config
        config.set_auth("dexter", "hunter2")
        self.assertTrue(config.verify_auth("dexter", "hunter2"))
        self.assertFalse(config.verify_auth("dexter", "nope"))
        self.assertFalse(config.verify_auth("eve", "hunter2"))
        c = self._app().test_client()
        self.assertEqual(c.get("/scan").status_code, 302)                      # redirect to login
        self.assertEqual(c.post("/scan/run", data={}).status_code, 401)        # API blocked
        self.assertIsNone(c.get("/whoami").get_json()["user"])
        tok = c.get("/login").get_data(as_text=True).split('name=csrf value="')[1].split('"')[0]
        self.assertEqual(c.post("/login", data={"csrf": tok, "username": "dexter",
                                "password": "bad", "next": "/scan"}).status_code, 401)
        r = c.post("/login", data={"csrf": tok, "username": "dexter", "password": "hunter2", "next": "/scan"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get("/scan").status_code, 200)                      # now allowed
        self.assertEqual(c.get("/whoami").get_json()["user"], "dexter")
        c.get("/logout")
        self.assertEqual(c.get("/scan").status_code, 302)                      # logged out

    def test_login_next_is_sanitized(self):
        from cvecorr import config
        config.set_auth("d", "secret1")
        c = self._app().test_client()
        tok = c.get("/login").get_data(as_text=True).split('name=csrf value="')[1].split('"')[0]
        r = c.post("/login", data={"csrf": tok, "username": "d", "password": "secret1",
                                   "next": "//evil.com/x"})
        self.assertEqual(r.headers.get("Location"), "/scan")                   # open-redirect blocked

    def _tok(self, c):
        return c.get("/login").get_data(as_text=True).split('name=csrf value="')[1].split('"')[0]

    def _csrf(self, c):
        return c.get("/settings").get_data(as_text=True).split("const CSRF='")[1].split("'")[0]

    def test_default_admin_seed_and_must_change(self):
        from cvecorr import config
        self.assertEqual(config.ensure_default_user(), "redadmin")
        self.assertTrue(config.auth_enabled())
        u = config.get_user("redadmin")
        self.assertEqual(u["role"], "admin")
        self.assertTrue(u["must_change"])
        c = self._app().test_client()
        r = c.post("/login", data={"csrf": self._tok(c), "username": "redadmin",
                                   "password": "redadmin", "next": "/scan"})
        self.assertEqual(r.headers.get("Location"), "/settings?pw=1")          # forced to change
        self.assertEqual(c.get("/scan").headers.get("Location"), "/settings?pw=1")
        # change the password -> free to use the tool
        r = c.post("/api/password", json={"current": "redadmin", "password": "NewPass123",
                                          "confirm": "NewPass123"}, headers={"X-CSRF-Token": self._csrf(c)})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(c.get("/scan").status_code, 200)
        self.assertFalse(config.get_user("redadmin")["must_change"])

    def test_password_change_validation(self):
        from cvecorr import config
        config.set_auth("d", "secret1")                                        # admin, no must_change
        c = self._app().test_client()
        c.post("/login", data={"csrf": self._tok(c), "username": "d", "password": "secret1", "next": "/scan"})
        tok = self._csrf(c)
        self.assertEqual(c.post("/api/password", json={"current": "wrong", "password": "abcdef1",
                         "confirm": "abcdef1"}, headers={"X-CSRF-Token": tok}).status_code, 400)
        self.assertEqual(c.post("/api/password", json={"current": "secret1", "password": "a",
                         "confirm": "a"}, headers={"X-CSRF-Token": tok}).status_code, 400)
        self.assertEqual(c.post("/api/password", json={"current": "secret1", "password": "abcdef1",
                         "confirm": "zzzzzz1"}, headers={"X-CSRF-Token": tok}).status_code, 400)

    def test_admin_manages_users_and_role_gate(self):
        from cvecorr import config
        config.add_user("boss", "bosspass", role="admin")
        c = self._app().test_client()
        c.post("/login", data={"csrf": self._tok(c), "username": "boss", "password": "bosspass", "next": "/scan"})
        tok = self._csrf(c)
        # admin creates a 'user' role account (seeded with temp password -> must change)
        r = c.post("/api/users", json={"username": "analyst", "password": "temp123", "role": "user"},
                   headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(config.user_role("analyst"), "user")
        self.assertTrue(config.get_user("analyst")["must_change"])
        # switch to the analyst: a 'user' can run scans but not manage users or the key
        c.get("/logout")
        c.post("/login", data={"csrf": self._tok(c), "username": "analyst", "password": "temp123", "next": "/scan"})
        c.post("/api/password", json={"current": "temp123", "password": "analyst99", "confirm": "analyst99"},
               headers={"X-CSRF-Token": self._csrf(c)})
        utok = self._csrf(c)
        self.assertEqual(c.get("/scan").status_code, 200)                      # user may scan
        self.assertEqual(c.post("/api/users", json={"username": "x", "password": "temp123", "role": "user"},
                                headers={"X-CSRF-Token": utok}).status_code, 403)
        self.assertEqual(c.post("/api/key", json={"key": "12345678-1234-1234-1234-123456789abc"},
                                headers={"X-CSRF-Token": utok}).status_code, 403)

    def test_cannot_delete_self_or_last_admin(self):
        from cvecorr import config
        config.add_user("solo", "solopass", role="admin")
        c = self._app().test_client()
        c.post("/login", data={"csrf": self._tok(c), "username": "solo", "password": "solopass", "next": "/scan"})
        tok = self._csrf(c)
        self.assertEqual(c.post("/api/users/delete", json={"username": "solo"},
                                headers={"X-CSRF-Token": tok}).status_code, 400)   # self / last admin

    def test_disable_persists(self):
        from cvecorr import config
        config.add_user("x", "xpass", role="admin")
        self.assertTrue(config.auth_enabled())
        config.disable_auth()
        self.assertFalse(config.auth_enabled())
        self.assertIsNone(config.ensure_default_user())                         # stays off, no re-seed
        self.assertFalse(config.auth_enabled())
        self.assertEqual(self._app().test_client().get("/scan").status_code, 200)
        config.enable_auth()                                                    # back on, seeds default
        self.assertTrue(config.auth_enabled())
        self.assertIsNotNone(config.get_user("redadmin"))


class NaabuEngine(unittest.TestCase):
    def test_build_cmd(self):
        from cvecorr import scanner as S
        cmd = S.build_naabu_cmd("naabu", ["10.0.0.5", "10.0.0.6"], "")
        self.assertEqual(cmd[0], "naabu")
        self.assertIn("10.0.0.5,10.0.0.6", cmd)
        self.assertIn("-json", cmd)
        self.assertIn("-silent", cmd)
        self.assertIn("-top-ports", cmd)
        cmd2 = S.build_naabu_cmd("naabu", ["10.0.0.5"], "22,80")
        self.assertEqual(cmd2[cmd2.index("-p") + 1], "22,80")
        self.assertNotIn("-top-ports", cmd2)
        with self.assertRaises(S.ScanError):
            S.build_naabu_cmd("naabu", ["x"], "99,bad")

    def test_ports_from_naabu(self):
        import tempfile
        from cvecorr import scanner as S
        f = Path(tempfile.mkdtemp()) / "n.json"
        f.write_text('{"host":"10.0.0.5","ip":"10.0.0.5","port":22}\n'
                     '{"host":"10.0.0.5","port":80}\n{"ip":"10.0.0.6","port":443}\n\nbad line\n')
        got = S._ports_from_naabu(f)
        self.assertEqual(got["10.0.0.5"], "22,80")
        self.assertEqual(got["10.0.0.6"], "443")

    def test_run_scan_naabu_pipeline(self):
        import stat, tempfile
        from cvecorr import scanner as S
        from cvecorr.parsers import parse_file
        d = Path(tempfile.mkdtemp())
        naabu = d / "naabu"
        naabu.write_text("#!/usr/bin/env python3\nimport sys\n"
                         "o=sys.argv[sys.argv.index('-o')+1]\n"
                         "open(o,'w').write('{\"host\":\"192.168.56.101\",\"port\":21}\\n"
                         "{\"host\":\"192.168.56.101\",\"port\":80}\\n')\n")
        nmap = d / "nmap"
        sample = (ROOT / "samples" / "sample_nmap.xml").read_text()
        nmap.write_text("#!/usr/bin/env python3\nimport sys\no=sys.argv[sys.argv.index('-oX')+1]\n"
                        f"open(o,'w').write({sample!r})\n")
        for fx in (naabu, nmap):
            fx.chmod(fx.stat().st_mode | stat.S_IEXEC | stat.S_IRWXU)
        fmt, xml = S.run_scan("naabu", ["192.168.56.101"], tools={"naabu": str(naabu), "nmap": str(nmap)})
        self.assertEqual(fmt, "nmap")
        self.assertTrue(parse_file(xml)[1])

    def test_naabu_needs_nmap(self):
        import stat, tempfile
        from cvecorr import scanner as S
        d = Path(tempfile.mkdtemp())
        naabu = d / "naabu"
        naabu.write_text("#!/usr/bin/env python3\nimport sys\no=sys.argv[sys.argv.index('-o')+1]\n"
                         "open(o,'w').write('{\"host\":\"10.0.0.5\",\"port\":22}\\n')\n")
        naabu.chmod(naabu.stat().st_mode | stat.S_IEXEC | stat.S_IRWXU)
        with self.assertRaises(S.ScanError):
            S.run_scan("naabu", ["10.0.0.5"], tools={"naabu": str(naabu), "nmap": None})


class NucleiModule(unittest.TestCase):
    NDATA = ('{"template-id":"CVE-2021-41773","info":{"name":"Apache 2.4.49 Path Traversal",'
             '"severity":"high","classification":{"cve-id":["CVE-2021-41773"]}},'
             '"host":"10.0.0.5","matched-at":"http://10.0.0.5/","type":"http"}\n'
             '{"template-id":"tech-detect:nginx","info":{"name":"Nginx","severity":"info"},'
             '"host":"10.0.0.6","matched-at":"http://10.0.0.6"}\n')

    def test_target_for_service(self):
        from cvecorr import nuclei as N
        self.assertEqual(N.target_for_service("h", "443", "https"), "https://h:443")
        self.assertEqual(N.target_for_service("h", "80", "http"), "http://h:80")
        self.assertEqual(N.target_for_service("h", "22", "ssh"), "h:22")
        self.assertTrue(N.target_for_service("h", "8443", "").startswith("https://"))
        self.assertTrue(N.target_for_service("h", "9999", "", "Apache httpd").startswith("http://"))

    def test_tags(self):
        from cvecorr import nuclei as N
        self.assertIn("apache", N.tags_for_service("http", "Apache httpd"))
        self.assertIn("ssh", N.tags_for_service("ssh", "OpenSSH"))
        self.assertIn("mysql", N.tags_for_service("mysql", "MySQL"))

    def test_build_cmd(self):
        from cvecorr import nuclei as N
        cmd = N.build_nuclei_cmd("nuclei", "t.txt", "o.jsonl", severity=["high", "critical"], rate=200, tags=["apache"])
        self.assertEqual(cmd[0], "nuclei")
        self.assertIn("-jsonl", cmd)
        self.assertEqual(cmd[cmd.index("-severity") + 1], "high,critical")
        self.assertEqual(cmd[cmd.index("-rate-limit") + 1], "200")
        self.assertIn("-tags", cmd)
        # cve_ids take precedence over tags
        c2 = N.build_nuclei_cmd("nuclei", "t", "o", cve_ids={"CVE-2021-41773"}, tags=["apache"])
        self.assertIn("-id", c2)
        self.assertNotIn("-tags", c2)

    def test_build_cmd_streams_stats(self):
        from cvecorr import nuclei as N
        cmd = N.build_nuclei_cmd("nuclei", "t.txt", "o.jsonl")
        self.assertIn("-stats", cmd)                       # live progress for the web terminal
        self.assertEqual(cmd[cmd.index("-stats-interval") + 1], "5")
        self.assertNotIn("-silent", cmd)                   # silent would suppress the live output

    def test_eligibility_rows(self):
        from cvecorr import nuclei as N
        rows = N.eligibility_rows()
        tags = {r["tag"] for r in rows}
        self.assertIn("apache", tags)
        self.assertIn("ssh", tags)
        apache = next(r for r in rows if r["tag"] == "apache")
        self.assertEqual(apache["target"], "URL (http/https)")
        ssh = next(r for r in rows if r["tag"] == "ssh")
        self.assertEqual(ssh["target"], "host:port")
        self.assertTrue(any("any other service" in r["tag"] for r in rows))  # generic fallback row

    def test_parse_jsonl(self):
        from cvecorr import nuclei as N
        f = N.parse_nuclei_jsonl(self.NDATA)
        self.assertEqual(f[0]["template_id"], "CVE-2021-41773")
        self.assertIn("CVE-2021-41773", f[0]["cve"])
        self.assertEqual(f[0]["severity"], "high")
        self.assertEqual(f[1]["cve"], [])

    def test_annotate_confirmed(self):
        from cvecorr import nuclei as N
        f = N.parse_nuclei_jsonl(self.NDATA)
        N.annotate_confirmed(f, {"CVE-2021-41773"})
        self.assertTrue(f[0]["confirmed"])
        self.assertFalse(f[1]["confirmed"])

    def test_build_targets(self):
        from cvecorr import nuclei as N
        from cvecorr.models import Service
        t = [x[0] for x in N.build_targets([Service(host="h", port="443", service="https"),
                                            Service(host="h", port="22", service="ssh")])]
        self.assertIn("https://h:443", t)
        self.assertIn("h:22", t)

    def test_report_html_and_json(self):
        from cvecorr import nuclei as N
        from cvecorr.models import Service
        f = N.annotate_confirmed(N.parse_nuclei_jsonl(self.NDATA), {"CVE-2021-41773"})
        svcs = [Service(host="10.0.0.5", port="80", service="http", product="Apache httpd", version="2.4.49")]
        html = N.to_html(f, svcs, N.meta_for(2))
        self.assertIn("Nuclei report", html)
        self.assertIn("Confirmed", html)
        self.assertIn("CVE-2021-41773", html)
        import json as _j
        self.assertEqual(len(_j.loads(N.to_json(f, svcs, N.meta_for(2)))["findings"]), 2)
        self.assertIn("CVE-2021-41773", N.to_csv(f))


class NucleiWebRoute(unittest.TestCase):
    def setUp(self):
        import os, tempfile
        os.environ["CVECORR_CONFIG"] = str(Path(tempfile.mkdtemp()) / "c.json")
        os.environ.pop("NVD_API_KEY", None)
        self.tmp = Path(tempfile.mkdtemp())

    def test_run_pipeline(self):
        import io, stat, time
        import cvecorr.nuclei as N
        from cvecorr.nvd import NVDClient
        from cvecorr.web import create_app
        fake = self.tmp / "nuclei"
        fake.write_text("#!/usr/bin/env python3\nimport sys\no=sys.argv[sys.argv.index('-o')+1]\n"
                        "open(o,'w').write('{\"template-id\":\"tech-detect\",\"info\":{\"name\":\"Apache\",\"severity\":\"info\"},"
                        "\"host\":\"192.168.56.101\",\"matched-at\":\"http://192.168.56.101/\"}\\n')\n")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC | stat.S_IRWXU)
        orig = N.available_nuclei
        N.available_nuclei = lambda: str(fake)
        try:
            nvd = NVDClient(cache_dir=self.tmp, offline=True, log=lambda m: None)
            ex = ExploitIndex(msf_path="/x", edb_path="/x", cache_dir=self.tmp, log=lambda m: None)
            c = create_app(nvd, ex).test_client()
            tok = c.get("/nuclei").get_data(as_text=True).split("const CSRF='")[1].split("'")[0]
            sample = (ROOT / "samples" / "sample_nmap.xml").read_bytes()
            # auth + csrf enforced
            self.assertEqual(c.post("/nuclei/run", data={"file": (io.BytesIO(sample), "s.xml")},
                             content_type="multipart/form-data").status_code, 403)
            r = c.post("/nuclei/run", data={"file": (io.BytesIO(sample), "s.xml"), "authorized": "on"},
                       headers={"X-CSRF-Token": tok}, content_type="multipart/form-data")
            self.assertEqual(r.status_code, 200)
            jid = r.get_json()["job"]
            for _ in range(60):
                st = c.get("/job/" + jid).get_json()
                if st["state"] in ("done", "error"):
                    break
                time.sleep(0.1)
            self.assertEqual(st["state"], "done", st["message"])
            self.assertIn("Nuclei report", c.get("/report/" + jid).get_data(as_text=True))
            self.assertEqual(c.get("/report/" + jid + ".csv").status_code, 200)
        finally:
            N.available_nuclei = orig


class OtherParsers(unittest.TestCase):
    def test_nessus(self):
        fmt, svcs = parse_file(str(FIX / "sample.nessus"))
        self.assertEqual(fmt, "nessus")
        got = {(s.host, s.port, s.product, s.version) for s in svcs}
        self.assertIn(("10.1.1.10", "22", "OpenSSH", "7.2p2"), got)
        self.assertIn(("10.1.1.10", "80", "Apache httpd", "2.4.49"), got)
        self.assertIn(("10.1.1.10", "21", "vsftpd", "2.3.4"), got)

    def test_generic(self):
        fmt, svcs = parse_file(str(FIX / "generic.xml"))
        self.assertEqual(fmt, "generic")
        got = {(s.host, s.port, s.product, s.version) for s in svcs}
        self.assertIn(("172.16.0.9", "21", "vsftpd", "2.3.4"), got)
        self.assertIn(("172.16.0.9", "443", "Apache httpd", "2.4.49"), got)


if __name__ == "__main__":
    unittest.main()
