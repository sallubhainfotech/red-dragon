"""Console, JSON, CSV and the HTML dashboard."""
import csv
import io
import json
import math
from collections import Counter, OrderedDict
from datetime import datetime

from .ui import RATINGS, RATING_LABEL, RATING_HINT, RATING_ICON, esc, page

RANK = {r: i for i, r in enumerate(RATINGS)}
COLORS = {"CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[33m", "LOW": "\033[36m",
          "INFORMATIONAL": "\033[2m"}
RESET = "\033[0m"
RAPID7 = "https://www.rapid7.com/db/modules/{}/"


def rapid7_url(module):
    return RAPID7.format(module.strip("/"))


def exploitable_text(f):
    return "unknown" if f.msf_exploitable is None else ("TRUE" if f.msf_exploitable else "false")


def sort_key(f):
    return (RANK.get(f.risk, 9), 0 if f.msf_exploitable else 1, 0 if f.cisa_kev else 1, -(f.cvss_score or 0))


# ------------------------------------------------------------------ informational items
def info_items(summary):
    """Services that produced no CVE finding -> plain-English informational notes."""
    out = []
    for s in summary:
        if s.get("cve_count"):
            continue
        name = f"{s['product']} {s['version'] or s['raw_version']}".strip() or (s["service"] or "Unknown service")
        status = s["status"]
        if status.startswith("no CVEs"):
            title = f"{name}: no known vulnerabilities for this version"
            text = ("NVD lists no vulnerabilities for this exact version. The service is still reachable, so make sure "
                    "it needs to be exposed and keep it updated.")
        elif status.startswith("no exact version"):
            title = f"{name}: version could not be identified"
            text = ("The scanner did not report an exact version, so this service could not be checked. "
                    "Re-scan with nmap -sV --version-all, or check the version on the server itself.")
        elif status.startswith("no product"):
            title = f"Port {s['port']}: software not identified"
            text = "The scanner could not tell which software runs on this port, so it could not be checked."
        elif status.startswith("product not found"):
            title = f"{name}: not found in the NVD database"
            text = ("NVD does not know this product under the name the scanner reported. "
                    "Add it to ALIASES in cvecorr/cpe.py to check it.")
        else:
            title = f"{name}: could not be checked"
            text = status
        out.append({"host": s["host"], "port": s["port"], "protocol": s["protocol"], "title": title, "text": text,
                    "status": status})
    return out


# ------------------------------------------------------------------ JSON / CSV
def to_json(findings, summary, meta):
    return json.dumps({"meta": meta, "services": summary, "findings": [f.to_dict() for f in findings],
                       "informational": info_items(summary)}, indent=2)


def to_csv(findings):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["risk", "host", "port", "protocol", "service", "product", "version", "cve", "title", "plain_summary",
                "who_can_attack", "how_to_fix", "cvss", "cvss_vector", "match_type", "match_detail", "conditional",
                "cisa_kev", "msf_exploitable", "msf_modules", "rapid7_links", "exploitdb_ids", "backport_warning",
                "nvd_cpe", "published", "nvd_url"])
    for f in sorted(findings, key=sort_key):
        w.writerow([f.risk, f.host, f.port, f.protocol, f.service, f.product, f.version, f.cve_id, f.title, f.summary,
                    f.who_can_attack, f.how_to_fix, f.cvss_score if f.cvss_score is not None else "", f.cvss_vector,
                    f.match_type, f.match_detail, f.conditional, f.cisa_kev, exploitable_text(f),
                    ";".join(m["module"] for m in f.msf_modules),
                    ";".join(rapid7_url(m["module"]) for m in f.msf_modules),
                    ";".join(e["edb_id"] for e in f.edb_exploits), f.backport_warning, f.cpe, f.published, f.nvd_url])
    return buf.getvalue()


# ------------------------------------------------------------------ console
def print_console(findings, summary, color=True):
    c = (lambda r: COLORS.get(r, "")) if color else (lambda r: "")
    r_ = RESET if color else ""
    print("\n=== Services ===")
    for s in summary:
        print(f"  {s['host']:<16} {str(s['port']) + '/' + s['protocol']:<10} "
              f"{(s['product'] + ' ' + s['raw_version']).strip()[:45]:<46} -> {s['status']}")
    if not findings:
        print("\nNo CVEs matched the exact versions found.")
        return
    print("\n=== Findings (exact version matches) ===")
    for f in sorted(findings, key=sort_key):
        score = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "n/a"
        flags = []
        if f.msf_exploitable:
            flags.append("EXPLOIT AVAILABLE")
        if f.cisa_kev:
            flags.append("KNOWN EXPLOITED")
        print(f"\n  {c(f.risk)}[{f.risk}]{r_} {f.title}   {' | '.join(flags)}")
        print(f"     {f.host}:{f.port}  {f.cve_id}  CVSS {score}  match={f.match_type} ({f.match_detail})")
        print(f"     What it means : {f.summary}")
        print(f"     Who can attack: {f.who_can_attack}")
        print(f"     How to fix    : {f.how_to_fix}")
        for m in f.msf_modules:
            print(f"     Metasploit    : {m['module']}  -> {rapid7_url(m['module'])}")
    counts = Counter(f.risk for f in findings)
    print("\n" + "  ".join(f"{RATING_LABEL[r]}: {counts.get(r, 0)}" for r in RATINGS[:4]) +
          f"  Informational: {counts.get('INFORMATIONAL', 0) + len(info_items(summary))}")
    print(f"{sum(1 for f in findings if f.msf_exploitable)} with a Metasploit exploit; "
          f"{sum(1 for f in findings if f.cisa_kev)} on CISA's known-exploited list.")


# ------------------------------------------------------------------ HTML pieces
def _donut(counts, total):
    size, r, w = 176, 70, 22
    cx = cy = size / 2
    circ = 2 * math.pi * r
    if total == 0:
        return (f"<svg width={size} height={size} viewBox='0 0 {size} {size}' role=img aria-label='No findings'>"
                f"<circle cx={cx} cy={cy} r={r} fill=none stroke='var(--line)' stroke-width={w}/>"
                f"<text x={cx} y={cy + 8} text-anchor=middle font-size=26 font-weight=800 fill='var(--ink)'>0</text></svg>")
    parts, offset = [], 0.0
    nonzero = [rt for rt in RATINGS if counts.get(rt)]
    gap = 2 if len(nonzero) > 1 else 0
    for rt in RATINGS:
        n = counts.get(rt, 0)
        if not n:
            continue
        seg = circ * n / total
        dash = max(seg - gap, 1)
        pct = round(100 * n / total)
        parts.append(
            f"<circle class='r-{rt}' cx={cx} cy={cy} r={r} fill=none stroke='var(--c)' stroke-width={w} "
            f"stroke-dasharray='{dash:.2f} {circ - dash:.2f}' stroke-dashoffset='{-offset:.2f}' "
            f"transform='rotate(-90 {cx} {cy})' data-tip='{RATING_LABEL[rt]}: {n} ({pct}%)' style='cursor:default'/>")
        offset += seg
    label = (f"<text x={cx} y={cy + 4} text-anchor=middle font-size=30 font-weight=800 fill='var(--ink)'>{total}</text>"
             f"<text x={cx} y={cy + 24} text-anchor=middle font-size=12 fill='var(--muted)'>items</text>")
    return (f"<svg width={size} height={size} viewBox='0 0 {size} {size}' role=img "
            f"aria-label='Risk distribution'>{''.join(parts)}{label}</svg>")


def _host_bars(per_host):
    if not per_host:
        return "<div class=empty>No hosts.</div>"
    mx = max(sum(c.values()) for c in per_host.values()) or 1
    rows = []
    for host, c in sorted(per_host.items(), key=lambda kv: [-kv[1].get(r, 0) for r in RATINGS]):
        tot = sum(c.values())
        segs = "".join(
            f"<span class='r-{rt}' style='flex:0 0 calc({100 * c[rt] / mx:.2f}% - 2px)' "
            f"data-tip='{esc(host)} · {RATING_LABEL[rt]}: {c[rt]}'></span>"
            for rt in RATINGS if c.get(rt))
        rows.append(f"<div class=hrow><span class=hn title='{esc(host)}'>{esc(host)}</span>"
                    f"<div class=bar>{segs}</div><span class=tot>{tot}</span></div>")
    legend = "".join(f"<li class='r-{rt}'><span class=sw></span>{RATING_LABEL[rt]}</li>" for rt in RATINGS)
    return (f"<div class=hosts>{''.join(rows)}</div>"
            f"<ul class=legend style='grid-auto-flow:column;grid-template-columns:none;margin-top:14px;"
            f"overflow-x:auto;gap:16px'>{legend}</ul>")


def _badge(risk, score=None, unrated=False):
    extra = " · not yet scored" if unrated else (f" · {score:.1f}" if score is not None else "")
    return (f"<span class='badge r-{risk}'><span class=ico>{RATING_ICON[risk]}</span>"
            f"{RATING_LABEL[risk]}{extra}</span>")


def _finding_card(f):
    tags = []
    if f.msf_exploitable:
        tags.append("<span class='tag exp'>⚡ Exploit available</span>")
    elif f.msf_exploitable is None:
        tags.append("<span class=tag>Exploit check: Metasploit DB not found</span>")
    if f.cisa_kev:
        tags.append("<span class='tag kev'>● Exploited in the wild (CISA KEV)</span>")
    if f.edb_exploits and not f.msf_exploitable:
        tags.append(f"<span class=tag>Public exploit code ({len(f.edb_exploits)})</span>")
    if f.backport_warning:
        tags.append("<span class='tag warn'>Distro package: verify</span>")
    if f.conditional:
        tags.append("<span class=tag>Only on certain platforms</span>")

    exploit = ""
    if f.msf_modules or f.msf_aux_modules or f.edb_exploits:
        items = []
        for m in f.msf_modules:
            items.append(f"<li><a href='{esc(rapid7_url(m['module']))}' target=_blank rel=noopener>{esc(m['name'] or m['module'])}</a>"
                         f" <span class=note>· <code>{esc(m['module'])}</code> · rank {esc(m['rank'])}"
                         f"{' · has check' if m['check'] else ''}</span></li>")
        for m in f.msf_aux_modules:
            items.append(f"<li><a href='{esc(rapid7_url(m['module']))}' target=_blank rel=noopener>{esc(m['name'] or m['module'])}</a>"
                         f" <span class=note>· scanner / check module · <code>{esc(m['module'])}</code></span></li>")
        for e in f.edb_exploits[:5]:
            items.append(f"<li><a href='{esc(e['url'])}' target=_blank rel=noopener>EDB-{esc(e['edb_id'])}: "
                         f"{esc(e['title'])}</a>{' <span class=note>· verified</span>' if e['verified'] else ''}</li>")
        head = ("Metasploit exploit available: the Rapid7 page explains how the module works, its options and targets"
                if f.msf_modules else "Related public exploit / check code")
        bench = ("<div style='margin-top:8px'><a class=btn href='/exploit'>Open Metasploit workbench →</a></div>"
                 if f.msf_modules or f.msf_aux_modules else "")
        exploit = f"<div class=exploit><div class=h>{head}</div><ul>{''.join(items)}</ul>{bench}</div>"

    known = f" · also known as “{esc(f.known_as)}”" if f.known_as else ""
    search = " ".join([f.host, str(f.port), f.product, f.version, f.cve_id, f.title, f.known_as, f.summary]).lower()
    return f"""<article class="card finding r-{f.risk}" data-risk="{f.risk}" data-exp="{1 if f.msf_exploitable else 0}" data-q="{esc(search)}">
<div class=stripe></div><div class=body>
<div class=row>{_badge(f.risk, f.cvss_score, f.unrated)}{''.join(tags)}</div>
<h3>{esc(f.title)}</h3>
<div class=meta>{esc(f.host)}:{esc(f.port)}/{esc(f.protocol)} · <a href="{esc(f.nvd_url)}" target=_blank rel=noopener>{esc(f.cve_id)}</a>{known}</div>
<p class=summary>{esc(f.summary)}</p>
<dl class=facts><div><dt>Who can attack</dt><dd>{esc(f.who_can_attack)}</dd></div>
<div><dt>How to fix</dt><dd>{esc(f.how_to_fix)}</dd></div></dl>
{exploit}
<details><summary>Technical details</summary><dl class=tech>
<dt>Detected version</dt><dd>{esc(f.product)} <b>{esc(f.raw_version or f.version)}</b>{f' (parsed as {esc(f.version)})' if f.raw_version and f.raw_version != f.version else ''}</dd>
<dt>CVE</dt><dd><a href="{esc(f.nvd_url)}" target=_blank rel=noopener>{esc(f.cve_id)}</a> (published {esc(f.published)})</dd>
<dt>CVSS</dt><dd>{'' if f.cvss_score is None else f'{f.cvss_score:.1f} '}v{esc(f.cvss_version)} <code>{esc(f.cvss_vector)}</code></dd>
<dt>Weakness</dt><dd>{esc(', '.join(f.cwes) or '-')}</dd>
<dt>Version match</dt><dd>{esc(f.match_type)}: {esc(f.match_detail)} on <code>{esc(f.cpe)}</code></dd>
<dt>NVD text</dt><dd>{esc(f.description)}</dd></dl></details>
</div></article>"""


def _info_card(i):
    search = " ".join([i["host"], str(i["port"]), i["title"]]).lower()
    return f"""<article class="card finding r-INFORMATIONAL" data-risk="INFORMATIONAL" data-exp="0" data-q="{esc(search)}">
<div class=stripe></div><div class=body>
<div class=row>{_badge('INFORMATIONAL')}</div>
<h3>{esc(i['title'])}</h3>
<div class=meta>{esc(i['host'])}:{esc(i['port'])}{('/' + esc(i['protocol'])) if i['protocol'] else ''}</div>
<p class=summary style="margin-bottom:0">{esc(i['text'])}</p></div></article>"""


FILTER_JS = """
const st={risk:new Set(),exp:false,q:''};
function apply(){let n=0;const cards=document.querySelectorAll('.finding');cards.forEach(c=>{
 const ok=(!st.risk.size||st.risk.has(c.dataset.risk))&&(!st.exp||c.dataset.exp==='1')&&(!st.q||c.dataset.q.includes(st.q));
 c.style.display=ok?'':'none';if(ok)n++});
 document.getElementById('cnt').textContent='Showing '+n+' of '+cards.length;
 document.querySelectorAll('[data-f]').forEach(b=>b.classList.toggle('on',st.risk.has(b.dataset.f)));
 document.getElementById('expf').classList.toggle('on',st.exp);
 document.getElementById('none').style.display=n?'none':''}
function tog(r){st.risk.has(r)?st.risk.delete(r):st.risk.add(r);apply()}
document.querySelectorAll('[data-f]').forEach(b=>b.addEventListener('click',()=>{tog(b.dataset.f);
 if(b.classList.contains('rate'))document.getElementById('findings').scrollIntoView({behavior:'smooth'})}));
document.getElementById('expf').addEventListener('click',()=>{st.exp=!st.exp;apply()});
document.getElementById('q').addEventListener('input',e=>{st.q=e.target.value.toLowerCase().trim();apply()});
apply();
"""


def to_html(findings, summary, meta, nav=False, extra_links=""):
    findings = sorted(findings, key=sort_key)
    infos = info_items(summary)
    counts = Counter(f.risk for f in findings)
    counts["INFORMATIONAL"] = counts.get("INFORMATIONAL", 0) + len(infos)
    total = sum(counts.values())

    per_host = OrderedDict()
    for f in findings:
        per_host.setdefault(f.host, Counter())[f.risk] += 1
    for i in infos:
        per_host.setdefault(i["host"], Counter())["INFORMATIONAL"] += 1

    hosts = len({s["host"] for s in summary})
    n_vuln = len(findings)
    n_exp = sum(1 for f in findings if f.msf_exploitable)
    n_kev = sum(1 for f in findings if f.cisa_kev)
    kpis = [
        ("Hosts", hosts, "scanned with open ports", "var(--brand1)"),
        ("Services", len(summary), "open ports analysed", "var(--brand2)"),
        ("Vulnerabilities", n_vuln, "matched by exact version", "var(--brand3)"),
        ("Exploit available", n_exp, "Metasploit module exists", "var(--crit)"),
        ("Exploited in the wild", n_kev, "on CISA's KEV list", "#7c3aed"),
    ]
    kpi_html = "".join(f"<div class='card kpi' style='--accent:{a}'><div class=l>{esc(l)}</div>"
                       f"<div class=n>{n}</div><div class=h>{esc(h)}</div></div>" for l, n, h, a in kpis)

    rate_html = "".join(
        f"<button class='card rate r-{rt}' data-f='{rt}' type=button><div class=top><span class=ico>{RATING_ICON[rt]}</span>"
        f"{RATING_LABEL[rt]}</div><div class=n>{counts.get(rt, 0)}</div><div class=h>{RATING_HINT[rt]}</div></button>"
        for rt in RATINGS)

    legend = "".join(f"<li class='r-{rt}'><span class=sw></span>{RATING_LABEL[rt]}<span class=v>{counts.get(rt, 0)}</span></li>"
                     for rt in RATINGS)

    urgent = [f for f in findings if f.risk in ("CRITICAL", "HIGH") and (f.msf_exploitable or f.cisa_kev)]
    urgent = urgent or [f for f in findings if f.risk in ("CRITICAL", "HIGH")]
    first_items = "".join(
        f"<li>{_badge(f.risk)}<div><div class=what>{esc(f.title)}</div>"
        f"<div class=where>{esc(f.host)}:{esc(f.port)} · {esc(f.cve_id)}"
        f"{' · exploit available' if f.msf_exploitable else ''}{' · exploited in the wild' if f.cisa_kev else ''}</div></div></li>"
        for f in urgent[:5]) or "<li><span class='tag ok'>✓ Nothing critical or high</span></li>"

    chips = "".join(f"<button class='chip r-{rt}' data-f='{rt}' type=button><span class=dot style='background:var(--c)'></span>"
                    f"{RATING_LABEL[rt]}</button>" for rt in RATINGS)
    cards = "".join(_finding_card(f) for f in findings) + "".join(_info_card(i) for i in infos)

    sub = (f"{esc(meta.get('input', ''))} · {esc(meta.get('format', ''))} XML · generated {esc(meta.get('generated', ''))}")
    body = f"""
<section class=kpis>{kpi_html}</section>
<h2>Risk rating <span class=sub>click a rating to filter the list</span></h2>
<section class=ratings>{rate_html}</section>
<section class=grid2>
 <div class="card pad"><h3 class=t>Risk distribution</h3><div class=donut-wrap>{_donut(counts, total)}<ul class=legend>{legend}</ul></div></div>
 <div class="card pad"><h3 class=t>Fix these first</h3><ul class=first>{first_items}</ul></div>
</section>
<h2>By host</h2>
<section class="card pad">{_host_bars(per_host)}</section>
<h2 id=findings>Findings <span class=sub>plain-English summary first; technical details inside each card</span></h2>
<div class=filters><input type=search id=q placeholder="Search host, CVE, software…" aria-label=Search>{chips}
<button class=chip id=expf type=button style="--c:var(--crit);--bg:var(--crit-bg);--ink-c:var(--crit-ink)">⚡ Exploit available</button>
<span class=count id=cnt></span></div>
<section class=list>{cards}<div class="card empty" id=none style="display:none">Nothing matches these filters.</div></section>
<p class=foot>Ratings follow the CVSS score from NVD (Critical 9.0+, High 7.0+, Medium 4.0+, Low below 4). Informational items are
services with no matching vulnerability. Versions are matched exactly: a CVE is listed only when NVD names this version or a range
that includes it. “Distro package” means the version comes from a Linux distribution build where fixes are often backported, so
check before reporting. Exploit data: Metasploit {esc(meta.get('msf_db') or 'not found')}, Exploit-DB {esc(meta.get('edb_db') or 'not found')}.</p>"""
    return page("Vulnerability report", body, nav_active="", nav=nav, subtitle=sub, hero_extra=extra_links,
                script=FILTER_JS)


INV_CSS = """<style>
.invtable{width:100%;border-collapse:collapse;font-size:14px}
.invtable th,.invtable td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
.invtable th{position:sticky;top:0;background:var(--surface);font-size:12px;text-transform:uppercase;
 letter-spacing:.04em;color:var(--muted);cursor:pointer;user-select:none}
.invtable th.sorted::after{content:" ↕";opacity:.6}
.invtable td.num{text-align:right;font-variant-numeric:tabular-nums}
.invtable tbody tr:hover{background:var(--surface2)}
.invtable tr.vuln td:last-child{color:var(--crit-ink);font-weight:700}
.invwrap{overflow-x:auto;max-height:70vh;overflow-y:auto}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}
.scount{background:var(--surface2);border:1px solid var(--line);border-radius:999px;padding:3px 10px;font-size:12.5px}
.scount b{color:var(--ink)}
</style>"""


def inventory_html(summary, meta, nav=True, extra_links=""):
    hosts = {s["host"] for s in summary}
    identified = sum(1 for s in summary if s.get("product"))
    vuln = sum(1 for s in summary if s.get("cve_count"))
    total_cve = sum(s.get("cve_count", 0) for s in summary)
    svc_counts = Counter((s.get("service") or "unknown") for s in summary)

    kpis = [
        ("Hosts", len(hosts), "with open ports", "var(--brand1)"),
        ("Open services", len(summary), "host/port rows", "var(--brand2)"),
        ("Identified", identified, "software recognised", "var(--brand3)"),
        ("With vulnerabilities", vuln, "services affected", "var(--crit)"),
        ("Total CVE matches", total_cve, "across all services", "#7c3aed"),
    ]
    kpi_html = "".join(f"<div class='card kpi' style='--accent:{a}'><div class=l>{esc(l)}</div>"
                       f"<div class=n>{n}</div><div class=h>{esc(h)}</div></div>" for l, n, h, a in kpis)

    rows = []
    for s in sorted(summary, key=lambda s: (s["host"], str(s["port"]))):
        ver = s.get("raw_version") or s.get("version") or ""
        cvec = s.get("cve_count") or 0
        q = " ".join([s["host"], str(s["port"]), s.get("service", ""), s.get("product", ""), ver]).lower()
        rows.append(
            f"<tr class='{'vuln' if cvec else ''}' data-q=\"{esc(q)}\">"
            f"<td>{esc(s['host'])}</td><td class=num>{esc(s['port'])}</td><td>{esc(s.get('protocol', ''))}</td>"
            f"<td>{esc(s.get('service', '') or '—')}</td><td>{esc(s.get('product', '') or '—')}</td>"
            f"<td>{esc(ver or '—')}</td><td class=num>{cvec}</td></tr>")

    chips = "".join(f"<span class=scount>{esc(name)} <b>{n}</b></span>"
                    for name, n in svc_counts.most_common(14))
    headers = ["Host", "Port", "Protocol", "Service", "Product", "Version", "CVEs"]
    th = "".join(f"<th data-i={i}>{esc(h)}</th>" for i, h in enumerate(headers))

    sub = f"{esc(meta.get('input', ''))} · {len(summary)} service(s) on {len(hosts)} host(s)"
    body = f"""{INV_CSS}
<section class=kpis>{kpi_html}</section>
<h2>Services by type <span class=sub>count of each service across all hosts</span></h2>
<section class="card pad"><div class=chips>{chips or '<span class=scount>none</span>'}</div></section>
<h2>Hosts, ports, services and versions</h2>
<div class=filters><input type=search id=q placeholder="Filter host, service, product, version…" aria-label=Search>
<span class=count id=cnt></span></div>
<section class="card" style="padding:4px"><div class=invwrap><table class=invtable id=inv>
<thead><tr>{th}</tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<p class=foot>Versions are shown exactly as the scanner reported them. The CVEs column is the number of known vulnerabilities
matched to that service's exact version. Click a column heading to sort; type to filter.</p>"""
    script = """
const tb=document.querySelector('#inv tbody'),q=document.getElementById('q'),cnt=document.getElementById('cnt');
const all=[...tb.querySelectorAll('tr')];
function upd(){let n=0;all.forEach(r=>{const ok=!q.value||r.dataset.q.includes(q.value.toLowerCase());
 r.style.display=ok?'':'none';if(ok)n++});cnt.textContent='Showing '+n+' of '+all.length}
q.addEventListener('input',upd);
let dir={};
document.querySelectorAll('#inv th').forEach(h=>h.addEventListener('click',()=>{
 const i=+h.dataset.i;dir[i]=!dir[i];const num=(i===1||i===6);
 document.querySelectorAll('#inv th').forEach(x=>x.classList.remove('sorted'));h.classList.add('sorted');
 all.sort((a,b)=>{let x=a.children[i].textContent.trim(),y=b.children[i].textContent.trim();
  if(num){x=parseFloat(x)||0;y=parseFloat(y)||0;return dir[i]?x-y:y-x}
  return dir[i]?x.localeCompare(y):y.localeCompare(x)});
 all.forEach(r=>tb.appendChild(r))}));
upd();
"""
    return page("Inventory", body, nav_active="", nav=nav, subtitle=sub, hero_extra=extra_links, script=script)


def meta_for(input_name, fmt, exploits):
    return {"input": input_name, "format": fmt, "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "msf_db": str(exploits.msf_path) if exploits.msf_loaded else None,
            "edb_db": str(exploits.edb_path) if exploits.edb_loaded else None}
