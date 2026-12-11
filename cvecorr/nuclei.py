"""Run Nuclei (ProjectDiscovery) against services parsed from a scan file, and map any
confirmations back to the CVEs our correlation already matched.

Nuclei is launched with an argument list (never a shell). Targets are written to a file
and passed with -l. Results come back as JSONL (-jsonl -o file) and are parsed defensively.
"""
import json
import re
import shutil
import tempfile
from pathlib import Path

from .scanner import ScanError, _run
from .ui import RATINGS, RATING_LABEL, RATING_ICON, esc, page

HTTP_PORTS = {"80", "8000", "8008", "8080", "8081", "8888", "3000", "5000", "9000", "9090"}
HTTPS_PORTS = {"443", "4443", "8443", "9443", "10443", "8834", "6443"}

# scanner product/service keyword -> nuclei tag
TAG_KEYWORDS = [
    ("apache", "apache"), ("httpd", "apache"), ("nginx", "nginx"), ("tomcat", "tomcat"),
    ("iis", "iis"), ("openssh", "ssh"), ("ssh", "ssh"), ("vsftpd", "ftp"), ("proftpd", "ftp"),
    ("ftp", "ftp"), ("mysql", "mysql"), ("mariadb", "mysql"), ("postgres", "postgresql"),
    ("samba", "samba"), ("smb", "smb"), ("netbios", "smb"), ("microsoft terminal", "rdp"),
    ("rdp", "rdp"), ("jenkins", "jenkins"), ("gitlab", "gitlab"), ("jetty", "jetty"),
    ("exim", "exim"), ("postfix", "smtp"), ("dovecot", "imap"), ("redis", "redis"),
    ("mongodb", "mongodb"), ("elastic", "elasticsearch"), ("php", "php"), ("wordpress", "wordpress"),
    ("drupal", "drupal"), ("joomla", "joomla"), ("weblogic", "weblogic"), ("jira", "jira"),
]

# nuclei severity -> Red Dragon rating
SEV_TO_RATING = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
                 "info": "INFORMATIONAL", "informational": "INFORMATIONAL", "unknown": "INFORMATIONAL"}
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def available_nuclei():
    return shutil.which("nuclei")


def target_for_service(host, port, service="", product=""):
    """http/https services become URLs; everything else becomes host:port."""
    p = str(port)
    s = (service or "").lower()
    prod = (product or "").lower()
    if "https" in s or "ssl" in s or "tls" in s or p in HTTPS_PORTS:
        return f"https://{host}:{port}"
    if "http" in s or p in HTTP_PORTS or any(k in prod for k in ("nginx", "apache", "httpd", "iis", "tomcat", "jetty")):
        return f"http://{host}:{port}"
    return f"{host}:{port}"


def tags_for_service(service="", product=""):
    text = f"{service} {product}".lower()
    tags = []
    for kw, tag in TAG_KEYWORDS:
        if kw in text and tag not in tags:
            tags.append(tag)
    return tags


def build_targets(services):
    """[(target_string, host, port)] de-duplicated, from parsed scan services."""
    seen, out = set(), []
    for s in services:
        host = s.host
        port = str(s.port)
        if not host or not port.isdigit():
            continue
        t = target_for_service(host, port, s.service, s.product)
        if t not in seen:
            seen.add(t)
            out.append((t, host, port))
    return out


def tags_for_services(services):
    tags = set()
    for s in services:
        tags.update(tags_for_service(s.service, s.product))
    return sorted(tags)


# tags that address a web application (scanned as URLs); the rest are network services
_WEB_TAGS = {"apache", "nginx", "tomcat", "iis", "jetty", "php", "wordpress", "drupal",
             "joomla", "weblogic", "jenkins", "gitlab", "jira"}


def eligibility_rows():
    """Reference table: which detected services are eligible for Nuclei and how they are tested.

    Returns rows [{tag, matches, target}] grouped by nuclei tag, plus the generic fallback.
    """
    by_tag = {}
    for kw, tag in TAG_KEYWORDS:
        by_tag.setdefault(tag, []).append(kw)
    rows = []
    for tag in sorted(by_tag):
        target = "URL (http/https)" if tag in _WEB_TAGS else "host:port"
        rows.append({"tag": tag, "matches": ", ".join(dict.fromkeys(by_tag[tag])), "target": target})
    # Everything else still gets tested generically as host:port with broad templates.
    rows.append({"tag": "— (any other service)", "matches": "anything with a host and open port",
                 "target": "host:port"})
    return rows


def build_nuclei_cmd(bin_, targets_file, out_file, severity=None, rate=None, tags=None, cve_ids=None):
    # -stats/-stats-interval emit periodic progress lines so the web UI can stream a live
    # terminal; -nc keeps them colour-free for the browser. Results still go to -o as JSONL.
    cmd = [bin_, "-l", str(targets_file), "-jsonl", "-nc", "-stats", "-stats-interval", "5",
           "-o", str(out_file)]
    if severity:
        cmd += ["-severity", ",".join(severity)]
    if rate:
        cmd += ["-rate-limit", str(int(rate))]
    if cve_ids:
        cmd += ["-id", ",".join(sorted(cve_ids))]
    elif tags:
        cmd += ["-tags", ",".join(sorted(set(tags)))]
    return cmd


def parse_nuclei_jsonl(text):
    """Parse nuclei JSONL output into finding dicts."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        info = r.get("info", {}) or {}
        cls = info.get("classification") or {}
        cids = cls.get("cve-id") or cls.get("cve_id") or []
        if isinstance(cids, str):
            cids = [cids]
        cves = [c.upper() for c in cids if c]
        tid = r.get("template-id") or r.get("templateID") or ""
        if not cves:
            cves = sorted(set(m.upper() for m in _CVE.findall(tid)))
        out.append({
            "template_id": tid,
            "name": info.get("name", ""),
            "severity": (info.get("severity") or "unknown").lower(),
            "host": r.get("host", ""),
            "matched_at": r.get("matched-at") or r.get("matched_at") or r.get("host", ""),
            "type": r.get("type", ""),
            "cve": cves,
        })
    return out


def run_nuclei(targets, bin_=None, severity=None, rate=None, tags=None, cve_ids=None,
               on_phase=None, on_line=None, timeout=1800, stop=None):
    """Run nuclei against `targets` (list of strings) and return parsed findings."""
    bin_ = bin_ or available_nuclei()
    if not bin_:
        raise ScanError("nuclei is not installed. Install it with `apt install nuclei` or "
                        "`go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`.")
    if not targets:
        raise ScanError("No targets to scan with nuclei.")
    with tempfile.TemporaryDirectory(prefix="rd_nuclei_") as td:
        tf = Path(td) / "targets.txt"
        tf.write_text("\n".join(targets))
        of = Path(td) / "out.jsonl"
        if on_phase:
            on_phase(f"Running nuclei on {len(targets)} target(s)…")
        _run(build_nuclei_cmd(bin_, tf, of, severity, rate, tags, cve_ids),
             on_line=on_line, timeout=timeout, stop=stop)
        text = of.read_text(errors="replace") if of.exists() else ""
    return parse_nuclei_jsonl(text)


def annotate_confirmed(findings, matched_cves):
    """Mark a nuclei finding 'confirmed' when its CVE is one our correlation already matched."""
    matched = {c.upper() for c in (matched_cves or [])}
    for f in findings:
        f["confirmed"] = bool(set(f.get("cve", [])) & matched)
    return findings


# --------------------------------------------------------------------- report
def _rank(f):
    order = {r: i for i, r in enumerate(RATINGS)}
    return (0 if f.get("confirmed") else 1, order.get(SEV_TO_RATING.get(f["severity"], "INFORMATIONAL"), 9))


def to_json(findings, services, meta):
    return json.dumps({"meta": meta,
                       "services": [{"host": s.host, "port": s.port, "service": s.service,
                                     "product": s.product, "version": s.version} for s in services],
                       "findings": findings}, indent=2)


def to_csv(findings):
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "confirmed", "template_id", "name", "host", "matched_at", "cve"])
    for f in sorted(findings, key=_rank):
        w.writerow([f["severity"], f.get("confirmed", False), f["template_id"], f["name"],
                    f["host"], f["matched_at"], ";".join(f.get("cve", []))])
    return buf.getvalue()


def to_html(findings, services, meta, nav=True, extra_links=""):
    findings = sorted(findings, key=_rank)
    n_conf = sum(1 for f in findings if f.get("confirmed"))
    sev_counts = {}
    for f in findings:
        r = SEV_TO_RATING.get(f["severity"], "INFORMATIONAL")
        sev_counts[r] = sev_counts.get(r, 0) + 1
    kpis = [
        ("Targets", meta.get("targets", 0), "scanned", "var(--brand1)"),
        ("Nuclei hits", len(findings), "templates matched", "var(--brand3)"),
        ("Confirmed CVEs", n_conf, "match our findings", "var(--crit)"),
        ("Critical + High", sev_counts.get("CRITICAL", 0) + sev_counts.get("HIGH", 0), "need attention", "#7c3aed"),
    ]
    kpi_html = "".join(f"<div class='card kpi' style='--accent:{a}'><div class=l>{esc(l)}</div>"
                       f"<div class=n>{n}</div><div class=h>{esc(h)}</div></div>" for l, n, h, a in kpis)

    rows = []
    for f in findings:
        rating = SEV_TO_RATING.get(f["severity"], "INFORMATIONAL")
        cves = " ".join(f"<a href='https://nvd.nist.gov/vuln/detail/{esc(c)}' target=_blank rel=noopener>{esc(c)}</a>"
                        for c in f.get("cve", []))
        conf = "<span class='badge r-CRITICAL'><span class=ico>✓</span>Confirmed</span>" if f.get("confirmed") else ""
        rows.append(
            f"<tr><td><span class='badge r-{rating}'><span class=ico>{RATING_ICON[rating]}</span>{RATING_LABEL[rating]}</span></td>"
            f"<td><code>{esc(f['template_id'])}</code><div class=muted style='color:var(--muted);font-size:12px'>{esc(f['name'])}</div></td>"
            f"<td>{esc(f['matched_at'] or f['host'])}</td><td>{cves or '—'}</td><td>{conf}</td></tr>")

    svc_rows = "".join(
        f"<tr><td>{esc(s.host)}</td><td class=num>{esc(str(s.port))}</td><td>{esc(s.service or '—')}</td>"
        f"<td>{esc(s.product or '—')}</td><td>{esc(s.version or '—')}</td></tr>" for s in services)

    sub = f"nuclei · {meta.get('targets', 0)} target(s) · generated {esc(meta.get('generated', ''))}"
    body = f"""<style>
.ntable{{width:100%;border-collapse:collapse;font-size:14px}}
.ntable th,.ntable td{{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}
.ntable th{{position:sticky;top:0;background:var(--surface);font-size:11.5px;text-transform:uppercase;color:var(--muted)}}
.ntable td.num{{text-align:right;font-variant-numeric:tabular-nums}}
.nwrap{{overflow:auto;max-height:70vh}} .ntable tr:hover{{background:var(--surface2)}}
</style>
<section class=kpis>{kpi_html}</section>
<h2>Nuclei findings <span class=sub>confirmed CVEs link back to the correlation results</span></h2>
<section class="card" style="padding:4px"><div class=nwrap><table class=ntable>
<thead><tr><th>Severity</th><th>Template</th><th>Matched at</th><th>CVE</th><th>Confirmed</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=5 style="padding:22px;text-align:center;color:var(--muted)">No nuclei matches.</td></tr>'}</tbody>
</table></div></section>
<h2>Services tested</h2>
<section class="card" style="padding:4px"><div class=nwrap><table class=ntable>
<thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Product</th><th>Version</th></tr></thead>
<tbody>{svc_rows}</tbody></table></div></section>
<p class=foot>Nuclei confirms exposure at runtime. A <b>Confirmed</b> badge means nuclei validated a CVE that Red Dragon's
version correlation had already flagged — strong evidence it is real and reachable. Findings without a CVE are nuclei
template matches (misconfigurations, exposures) worth reviewing.</p>"""
    return page("Nuclei report", body, nav_active="nuclei", nav=nav, subtitle=sub, hero_extra=extra_links)


def meta_for(n_targets):
    from datetime import datetime
    return {"targets": n_targets, "generated": datetime.now().strftime("%Y-%m-%d %H:%M")}
