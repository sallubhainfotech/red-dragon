"""Dashboard, JSON and CSV for SSL/TLS findings (shares the look in ui.py)."""
import csv
import io
import json
from collections import Counter
from datetime import datetime

from .ui import RATINGS, RATING_LABEL, RATING_HINT, RATING_ICON, esc, page
from .tlsscan import PROTO_ORDER

RANK = {r: i for i, r in enumerate(RATINGS)}
CAT_LABEL = {"protocol": "Protocol", "cipher": "Cipher", "vuln": "Vulnerability",
             "certificate": "Certificate", "info": "Info"}


def sort_key(f):
    return (RANK.get(f.rating, 9), f.host, f.port, f.category)


def to_json(findings, summaries, meta):
    return json.dumps({
        "meta": meta,
        "endpoints": [{"target": s.target, "host": s.host, "port": s.port, "reachable": s.reachable,
                       "error": s.error, "protocols": s.protocols, "certificate": s.cert} for s in summaries],
        "findings": [f.to_dict() for f in sorted(findings, key=sort_key)],
    }, indent=2)


def to_csv(findings):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["rating", "host", "port", "category", "issue", "impact", "fix", "cve", "evidence"])
    for f in sorted(findings, key=sort_key):
        w.writerow([f.rating, f.host, f.port, f.category, f.issue, f.impact, f.fix,
                    ";".join(f.cve), f.evidence])
    return buf.getvalue()


def print_console(findings, summaries, color=True):
    from .report import COLORS, RESET
    c = (lambda r: COLORS.get(r, "")) if color else (lambda r: "")
    rst = RESET if color else ""
    print("\n=== Endpoints ===")
    for s in summaries:
        offered = ", ".join(n for n in PROTO_ORDER if s.protocols.get(n)) or ("unreachable" if not s.reachable else "-")
        print(f"  {s.target:<24} {offered}")
    real = [f for f in findings if f.category != "info"]
    if not real:
        print("\nNo SSL/TLS issues found.")
        return
    print("\n=== TLS findings ===")
    for f in sorted(real, key=sort_key):
        cve = f"  [{', '.join(f.cve)}]" if f.cve else ""
        print(f"\n  {c(f.rating)}[{f.rating}]{rst} {f.target}  {f.issue}{cve}")
        print(f"     Impact: {f.impact}")
        print(f"     Fix   : {f.fix}")
        if f.evidence:
            print(f"     Seen  : {f.evidence}")
    counts = Counter(f.rating for f in real)
    print("\n" + "  ".join(f"{RATING_LABEL[r]}: {counts.get(r, 0)}" for r in RATINGS[:4]))


def _badge(rating):
    return (f"<span class='badge r-{rating}'><span class=ico>{RATING_ICON[rating]}</span>{RATING_LABEL[rating]}</span>")


def _card(f):
    cves = " ".join(f"<a href='https://nvd.nist.gov/vuln/detail/{esc(c)}' target=_blank rel=noopener>{esc(c)}</a>"
                    for c in f.cve)
    ev = f"<dl class=tech style='margin-top:10px'><dt>Seen</dt><dd><code>{esc(f.evidence)}</code></dd></dl>" if f.evidence else ""
    q = " ".join([f.host, str(f.port), f.issue, f.category, " ".join(f.cve)]).lower()
    return f"""<article class="card finding r-{f.rating}" data-rating="{f.rating}" data-cat="{esc(f.category)}" data-q="{esc(q)}">
<div class=stripe></div><div class=body>
<div class=row>{_badge(f.rating)}<span class=tag>{esc(CAT_LABEL.get(f.category, f.category))}</span>
{('<span class=tag>' + cves + '</span>') if cves else ''}</div>
<h3>{esc(f.issue)}</h3>
<div class=meta>{esc(f.host)}:{esc(f.port)}</div>
<dl class=facts><div><dt>Impact</dt><dd>{esc(f.impact)}</dd></div>
<div><dt>Fix</dt><dd>{esc(f.fix)}</dd></div></dl>{ev}
</div></article>"""


def _endpoint_row(s):
    if not s.reachable:
        return (f"<div class=hrow><span class=hn title='{esc(s.target)}'>{esc(s.target)}</span>"
                f"<div style='color:var(--muted);font-size:13px'>not reachable — {esc(s.error)}</div><span></span></div>")
    chips = ""
    good = {"TLS1.2", "TLS1.3"}
    for n in PROTO_ORDER:
        if n in s.protocols:
            on = s.protocols[n]
            if not on:
                continue
            cls = "ok" if n in good else "warn"
            chips += f"<span class='tag {cls}'>{esc(n)}</span> "
    return (f"<div class=hrow><span class=hn title='{esc(s.target)}'>{esc(s.target)}</span>"
            f"<div class=row style='gap:6px'>{chips or '<span style=\"color:var(--muted)\">no TLS</span>'}</div><span></span></div>")


def to_html(findings, summaries, meta, nav=True, extra_links=""):
    findings = sorted(findings, key=sort_key)
    real = [f for f in findings if f.category != "info"]
    counts = Counter(f.rating for f in real)

    n_hosts = len(summaries)
    n_reach = sum(1 for s in summaries if s.reachable)
    kpis = [
        ("Endpoints", n_hosts, "scanned", "var(--brand1)"),
        ("Reachable", n_reach, "spoke TLS", "var(--brand2)"),
        ("Findings", len(real), "issues to review", "var(--brand3)"),
        ("Critical + High", counts.get("CRITICAL", 0) + counts.get("HIGH", 0), "need attention", "var(--crit)"),
        ("Known CVEs", sum(1 for f in real if f.cve), "named weaknesses", "#7c3aed"),
    ]
    kpi_html = "".join(f"<div class='card kpi' style='--accent:{a}'><div class=l>{esc(l)}</div>"
                       f"<div class=n>{n}</div><div class=h>{esc(h)}</div></div>" for l, n, h, a in kpis)
    rate_html = "".join(
        f"<button class='card rate r-{rt}' data-f='{rt}' type=button><div class=top><span class=ico>{RATING_ICON[rt]}</span>"
        f"{RATING_LABEL[rt]}</div><div class=n>{counts.get(rt, 0)}</div><div class=h>{RATING_HINT[rt]}</div></button>"
        for rt in RATINGS)

    urgent = [f for f in real if f.rating in ("CRITICAL", "HIGH")][:5]
    first = "".join(
        f"<li>{_badge(f.rating)}<div><div class=what>{esc(f.issue)}</div>"
        f"<div class=where>{esc(f.target)}{' · ' + ', '.join(f.cve) if f.cve else ''}</div></div></li>"
        for f in urgent) or "<li><span class='tag ok'>✓ Nothing critical or high</span></li>"

    chips = "".join(f"<button class='chip r-{rt}' data-f='{rt}' type=button><span class=dot style='background:var(--c)'></span>"
                    f"{RATING_LABEL[rt]}</button>" for rt in RATINGS)
    cards = "".join(_card(f) for f in findings)
    ep_rows = "".join(_endpoint_row(s) for s in summaries)

    sub = f"{esc(meta.get('engine', ''))} · {n_hosts} endpoint(s) · generated {esc(meta.get('generated', ''))}"
    body = f"""
<section class=kpis>{kpi_html}</section>
<h2>Risk rating <span class=sub>click to filter</span></h2>
<section class=ratings>{rate_html}</section>
<section class=grid2>
 <div class="card pad"><h3 class=t>Fix these first</h3><ul class=first>{first}</ul></div>
 <div class="card pad"><h3 class=t>Protocols by endpoint</h3><div class=hosts>{ep_rows}</div>
  <p style='color:var(--muted);font-size:12px;margin:12px 0 0'>Green = modern (TLS 1.2/1.3), amber = legacy protocol offered.</p></div>
</section>
<h2 id=findings>Findings <span class=sub>impact and fix for each</span></h2>
<div class=filters><input type=search id=q placeholder="Search endpoint, issue, CVE…" aria-label=Search>{chips}
<span class=count id=cnt></span></div>
<section class=list>{cards}<div class="card empty" id=none style="display:none">Nothing matches these filters.</div></section>
<p class=foot>SSL/TLS findings from {esc(meta.get('engine', ''))}. Ratings: Critical (no encryption / full compromise, e.g. SSLv2, Heartbleed),
High (broken crypto, e.g. SSLv3, RC4, export), Medium (deprecated protocols, 3DES, weak cert), Low (minor hardening), Informational (healthy or not reachable).
Impact and fix are general guidance; apply changes in your server's TLS configuration (web server, load balancer or TLS library).</p>"""
    script = """
const st={rt:new Set(),q:''};
function apply(){let n=0;const cards=document.querySelectorAll('.finding');cards.forEach(c=>{
 const ok=(!st.rt.size||st.rt.has(c.dataset.rating))&&(!st.q||c.dataset.q.includes(st.q));
 c.style.display=ok?'':'none';if(ok)n++});
 document.getElementById('cnt').textContent='Showing '+n+' of '+cards.length;
 document.querySelectorAll('[data-f]').forEach(b=>b.classList.toggle('on',st.rt.has(b.dataset.f)));
 document.getElementById('none').style.display=n?'none':''}
function tog(r){st.rt.has(r)?st.rt.delete(r):st.rt.add(r);apply()}
document.querySelectorAll('[data-f]').forEach(b=>b.addEventListener('click',()=>{tog(b.dataset.f);
 if(b.classList.contains('rate'))document.getElementById('findings').scrollIntoView({behavior:'smooth'})}));
document.getElementById('q').addEventListener('input',e=>{st.q=e.target.value.toLowerCase().trim();apply()});
apply();
"""
    return page("SSL/TLS report", body, nav_active="tls", nav=nav, subtitle=sub, hero_extra=extra_links, script=script)


def meta_for(engine, count):
    return {"engine": engine, "endpoints": count, "generated": datetime.now().strftime("%Y-%m-%d %H:%M")}
