"""Exact-version correlation of scanned services against NVD CVE configurations.

A CVE is reported only when the *observed version* satisfies an NVD cpeMatch entry
that is marked vulnerable for the same vendor:product:
  * exact   - criteria names that exact version (e.g. vsftpd:2.3.4)
  * range   - observed version lies inside versionStart*/versionEnd* bounds
  * any-version - NVD lists "*" with no bounds (all versions). Excluded unless
                  --include-wildcard, because it is effectively a name-only match.
"""
import re

from .cpe import candidate_tiers, parse_cpe, version_from_cpes, slug
from .models import Finding
from . import versions as V
from .explain import explain

RANK = {"exact": 3, "range": 2, "any-version": 1}
RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


def match_entry(entry, vendor, product, observed):
    """Return (match_type, detail) if this cpeMatch entry covers the observed version."""
    if not entry.get("vulnerable", False):
        return None
    crit = parse_cpe(entry.get("criteria", ""))
    if not crit or crit["vendor"] != vendor or crit["product"] != product:
        return None

    cv, cu = crit["version"], crit["update"]
    has_range = any(entry.get(k) for k in RANGE_KEYS)

    if has_range:
        si, se = entry.get("versionStartIncluding"), entry.get("versionStartExcluding")
        ei, ee = entry.get("versionEndIncluding"), entry.get("versionEndExcluding")
        if si and V.compare(observed, si) < 0:
            return None
        if se and V.compare(observed, se) <= 0:
            return None
        # endIncluding "4.7" also covers OpenSSH-style "4.7p1" (same release, packaging suffix)
        if ei and V.compare(observed, ei) > 0:
            base, suffix = V.split_base(observed)
            if not (re.fullmatch(r"p\d+", suffix or "") and V.eq(base, ei)):
                return None
        if ee and V.compare(observed, ee) >= 0:
            return None
        parts = []
        if si: parts.append(f">= {si}")
        if se: parts.append(f"> {se}")
        if ei: parts.append(f"<= {ei}")
        if ee: parts.append(f"< {ee}")
        return "range", ", ".join(parts)

    if cv in ("-", "", "na"):
        return None
    if cv == "*":
        return "any-version", "all versions (NVD lists no version bound)"

    full = cv + (cu if cu not in ("*", "-", "") else "")
    if V.eq(observed, full):
        return "exact", f"== {full}"
    # criteria '7.2' with update '*' covers 7.2p1, 7.2p2 ...
    base, suffix = V.split_base(observed)
    if cu == "*" and suffix and V.eq(base, cv):
        return "exact", f"== {cv} (any update; observed {observed})"
    return None


def match_cve(cve, vendor, product, observed):
    """Best match of one CVE record -> (type, detail, conditional) or None."""
    best = None
    for config in cve.get("configurations", []) or []:
        conditional = (config.get("operator") or "OR").upper() == "AND"
        for node in config.get("nodes", []) or []:
            if node.get("negate"):
                continue
            for entry in node.get("cpeMatch", []) or []:
                r = match_entry(entry, vendor, product, observed)
                if r and (best is None or RANK[r[0]] > RANK[best[0]]):
                    best = (r[0], r[1], conditional)
    return best


def cvss_of(cve):
    metrics = cve.get("metrics", {}) or {}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV2", "2.0")):
        lst = metrics.get(key) or []
        if not lst:
            continue
        m = next((x for x in lst if x.get("type") == "Primary"), lst[0])
        data = m.get("cvssData", {})
        score = data.get("baseScore")
        sev = data.get("baseSeverity") or m.get("baseSeverity") or severity_from(score)
        return score, ver, (sev or "").upper()
    return None, "", "UNKNOWN"


def severity_from(score):
    if score is None:
        return "UNKNOWN"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE"


def risk_rating(score, severity):
    """Map CVSS to the five report ratings. Unscored CVEs are shown as MEDIUM and flagged 'unrated'."""
    if score is None:
        return "MEDIUM", True
    if score == 0:
        return "INFORMATIONAL", False
    return severity_from(score), False


def description_of(cve):
    for d in cve.get("descriptions", []) or []:
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


class Correlator:
    def __init__(self, nvd, exploits, include_wildcard=False, log=None):
        self.nvd = nvd
        self.exploits = exploits
        self.include_wildcard = include_wildcard
        self.log = log or (lambda m: None)
        self._resolved = {}

    def _cve_sets(self, svc):
        """[(vendor:product triple, [cve records])] for this service's product."""
        key = (svc.product.lower(), tuple(svc.cpes))
        if key in self._resolved:
            return self._resolved[key]
        sets = []
        for tier in candidate_tiers(svc):
            for triple in tier:
                cves = self.nvd.cves_for_product(*triple)
                if cves:
                    sets.append((triple, cves))
            if sets:
                break
        if not sets and svc.product:
            # Fall back to the NVD CPE dictionary to find the real vendor:product name
            word = svc.product.split()[0]
            want = slug(word)
            for triple in self.nvd.search_products(word)[:50]:
                if triple[0] == "a" and (triple[2] == want or triple[2].replace("_", "") == want.replace("-", "")):
                    cves = self.nvd.cves_for_product(*triple)
                    if cves:
                        sets.append((triple, cves))
                if len(sets) >= 3:
                    break
        self._resolved[key] = sets
        return sets

    def correlate(self, services, progress=None):
        findings, summary = [], []
        total = len(services)
        for i, svc in enumerate(services, 1):
            observed = V.clean_version(svc.version) or V.clean_version(version_from_cpes(svc))
            row = {"host": svc.host, "port": svc.port, "protocol": svc.protocol, "service": svc.service,
                   "product": svc.product, "raw_version": svc.version, "version": observed,
                   "cpe": "", "status": "", "cve_count": 0}
            if progress:
                progress(i, total, svc)
            if not svc.product and not svc.cpes:
                row["status"] = "no product identified"
                summary.append(row)
                continue
            if not observed:
                row["status"] = "no exact version - skipped (run nmap -sV --version-all)"
                summary.append(row)
                continue
            try:
                sets = self._cve_sets(svc)
            except Exception as e:  # network / API errors should not kill the whole run
                row["status"] = f"NVD error: {e}"
                summary.append(row)
                continue
            if not sets:
                row["status"] = "product not found in NVD"
                summary.append(row)
                continue

            backport = V.backport_possible(svc.version, svc.extrainfo)
            seen = {}
            for (part, vendor, product), cves in sets:
                for cve in cves:
                    m = match_cve(cve, vendor, product, observed)
                    if not m:
                        continue
                    mtype, detail, conditional = m
                    if mtype == "any-version" and not self.include_wildcard:
                        continue
                    cid = cve.get("id", "")
                    if cid in seen and RANK[seen[cid].match_type] >= RANK[mtype]:
                        continue
                    score, cver, sev = cvss_of(cve)
                    msf_flag, msf_mods, aux, edb = self.exploits.lookup(cid)
                    seen[cid] = Finding(
                        host=svc.host, port=svc.port, protocol=svc.protocol, service=svc.service,
                        product=svc.product, version=observed, raw_version=svc.version,
                        cpe=f"{vendor}:{product}", cve_id=cid,
                        cvss_score=score, cvss_version=cver, severity=sev, match_type=mtype,
                        match_detail=detail, conditional=conditional,
                        published=(cve.get("published") or "")[:10], description=description_of(cve),
                        cisa_kev=bool(cve.get("cisaExploitAdd")), msf_exploitable=msf_flag,
                        msf_modules=msf_mods, msf_aux_modules=aux, edb_exploits=edb,
                        backport_warning=backport, nvd_url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                    )
                    f = seen[cid]
                    f.risk, f.unrated = risk_rating(score, sev)
                    for k, v in explain(cve, svc.product, observed, mtype, detail, backport, msf_mods,
                                        f.description).items():
                        setattr(f, k, v)
            row["cpe"] = ", ".join(f"{v}:{p}" for (_, v, p), _ in sets)
            row["cve_count"] = len(seen)
            row["status"] = f"{len(seen)} CVE(s) for exact version" if seen else "no CVEs for this exact version"
            if backport and seen:
                row["status"] += " (distro build - verify backports)"
            summary.append(row)
            findings += sorted(seen.values(), key=lambda f: -(f.cvss_score or 0))
        return findings, summary
