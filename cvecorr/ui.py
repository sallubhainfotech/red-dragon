"""Shared look for the HTML report and the web UI (one stylesheet, one page shell)."""
import html

RATINGS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
RATING_LABEL = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low",
                "INFORMATIONAL": "Informational"}
RATING_HINT = {"CRITICAL": "Fix immediately", "HIGH": "Fix this week", "MEDIUM": "Plan a fix",
               "LOW": "Fix when convenient", "INFORMATIONAL": "For awareness"}
RATING_ICON = {"CRITICAL": "!!", "HIGH": "!", "MEDIUM": "~", "LOW": "↓", "INFORMATIONAL": "i"}

CSS = """
:root{
  --page:#f3f5fb;--surface:#ffffff;--surface2:#f8fafc;--ink:#0f172a;--ink2:#475569;--muted:#64748b;
  --line:#e2e8f0;--ring:rgba(15,23,42,.08);--shadow:0 1px 2px rgba(15,23,42,.06),0 4px 16px rgba(15,23,42,.05);
  --brand1:#4f46e5;--brand2:#9333ea;--brand3:#db2777;--link:#4338ca;
  --crit:#d03b3b;--high:#ec835a;--med:#fab219;--low:#3b82f6;--info:#14b8a6;
  --crit-bg:#fde8e8;--crit-ink:#9b1c1c;--high-bg:#ffedd5;--high-ink:#9a3412;--med-bg:#fef3c7;--med-ink:#854d0e;
  --low-bg:#dbeafe;--low-ink:#1e40af;--info-bg:#ccfbf1;--info-ink:#115e59;
  --ok-bg:#dcfce7;--ok-ink:#166534;
}
@media (prefers-color-scheme:dark){:root{
  --page:#0b1020;--surface:#131a2e;--surface2:#182039;--ink:#e8ebf3;--ink2:#b4bccd;--muted:#8a93a6;
  --line:#26304a;--ring:rgba(255,255,255,.08);--shadow:0 1px 2px rgba(0,0,0,.3);
  --link:#a5b4fc;
  --crit-bg:rgba(208,59,59,.22);--crit-ink:#fca5a5;--high-bg:rgba(236,131,90,.22);--high-ink:#fdba74;
  --med-bg:rgba(250,178,25,.2);--med-ink:#fcd34d;--low-bg:rgba(59,130,246,.22);--low-ink:#93c5fd;
  --info-bg:rgba(20,184,166,.2);--info-ink:#5eead4;--ok-bg:rgba(34,197,94,.18);--ok-ink:#86efac;
}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  -webkit-font-smoothing:antialiased}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em}
.hero{background:linear-gradient(120deg,var(--brand1),var(--brand2) 55%,var(--brand3));color:#fff;padding:0 0 64px}
.nav{max-width:1240px;margin:0 auto;padding:14px 16px;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.brand{font-weight:800;letter-spacing:-.02em;font-size:18px;color:#fff;display:flex;align-items:center;gap:8px}
.brand i{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:8px;background:rgba(255,255,255,.18);
  font-style:normal;font-size:14px}
.brand .tagline{font-weight:500;font-size:12.5px;opacity:.8;padding-left:10px;margin-left:4px;
  border-left:1px solid rgba(255,255,255,.3)}
@media (max-width:640px){.brand .tagline{display:none}}
.nav .links{display:flex;gap:2px;margin-left:auto;flex-wrap:wrap}
.nav .links a{color:#fff;opacity:.85;padding:6px 12px;border-radius:8px;font-weight:600;font-size:14px}
.nav .links a.on,.nav .links a:hover{opacity:1;background:rgba(255,255,255,.16);text-decoration:none}
.hero-body{max-width:1240px;margin:0 auto;padding:18px 16px 0}
.hero h1{margin:0;font-size:clamp(24px,4vw,34px);letter-spacing:-.02em}
.hero p{margin:6px 0 0;opacity:.9;font-size:14px}
.wrap{max-width:1240px;margin:-44px auto 0;padding:0 16px 48px;position:relative}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:14px;box-shadow:var(--shadow)}
.pad{padding:18px 20px}
h2{font-size:17px;margin:30px 0 12px;letter-spacing:-.01em}
h2 .sub{font-weight:400;color:var(--muted);font-size:13px;margin-left:6px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.kpi{padding:16px 18px;position:relative;overflow:hidden}
.kpi:before{content:"";position:absolute;inset:0 0 auto 0;height:4px;background:var(--accent,var(--brand1))}
.kpi .n{font-size:30px;font-weight:800;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--ink2);font-size:13px;font-weight:600}
.kpi .h{color:var(--muted);font-size:12px}
.ratings{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}
.rate{padding:14px 16px;cursor:pointer;border-left:6px solid var(--c);transition:transform .12s,box-shadow .12s;
  text-align:left;font:inherit;color:inherit}
.rate:hover{transform:translateY(-2px)}
.rate.on{outline:2px solid var(--c);outline-offset:1px}
.rate .top{display:flex;align-items:center;gap:8px;font-weight:700;font-size:14px}
.rate .n{font-size:32px;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.1;margin-top:6px}
.rate .h{color:var(--muted);font-size:12px}
.ico{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;background:var(--c);color:#fff;
  font-size:11px;font-weight:800;flex:none}
.r-CRITICAL{--c:var(--crit);--bg:var(--crit-bg);--ink-c:var(--crit-ink)}
.r-HIGH{--c:var(--high);--bg:var(--high-bg);--ink-c:var(--high-ink)}
.r-MEDIUM{--c:var(--med);--bg:var(--med-bg);--ink-c:var(--med-ink)}
.r-MEDIUM .ico{color:#0b0b0b}
.r-LOW{--c:var(--low);--bg:var(--low-bg);--ink-c:var(--low-ink)}
.r-INFORMATIONAL{--c:var(--info);--bg:var(--info-bg);--ink-c:var(--info-ink)}
.grid2{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:12px;margin-top:12px}
.donut-wrap{display:flex;gap:20px;align-items:center;flex-wrap:wrap}
.legend{list-style:none;margin:0;padding:0;display:grid;gap:6px;font-size:14px;min-width:170px}
.legend li{display:flex;align-items:center;gap:8px}
.legend .sw{width:12px;height:12px;border-radius:3px;background:var(--c)}
.legend .v{margin-left:auto;font-weight:700;font-variant-numeric:tabular-nums;padding-left:14px}
.card h3.t{margin:0 0 12px;font-size:15px}
.first{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.first li{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:10px;background:var(--surface2)}
.first .what{font-weight:600;font-size:14px}
.first .where{color:var(--muted);font-size:12.5px}
.hosts{display:grid;gap:10px}
.hrow{display:grid;grid-template-columns:minmax(110px,180px) 1fr 44px;gap:12px;align-items:center;font-size:14px}
.hrow .hn{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar{display:flex;gap:2px;height:14px}
.bar span{background:var(--c);border-radius:3px;min-width:4px}
.bar span:first-child{border-radius:4px 3px 3px 4px}
.hrow .tot{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12.5px;font-weight:700;
  background:var(--bg);color:var(--ink-c);white-space:nowrap}
.badge .ico{width:16px;height:16px;font-size:9px}
.tag{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:700;
  white-space:nowrap;background:var(--surface2);color:var(--ink2);border:1px solid var(--line)}
.tag.exp{background:var(--crit-bg);color:var(--crit-ink);border-color:transparent}
.tag.kev{background:#7c3aed;color:#fff;border-color:transparent}
.tag.warn{background:var(--med-bg);color:var(--med-ink);border-color:transparent}
.tag.ok{background:var(--ok-bg);color:var(--ok-ink);border-color:transparent}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 12px}
.filters input[type=search]{flex:1 1 220px;min-width:0;padding:9px 12px;border-radius:10px;border:1px solid var(--line);
  background:var(--surface);color:var(--ink);font:inherit}
.chip{border:1px solid var(--line);background:var(--surface);color:var(--ink2);padding:7px 12px;border-radius:999px;
  font:600 13px system-ui,sans-serif;cursor:pointer;display:inline-flex;gap:6px;align-items:center}
.chip .dot{width:9px;height:9px;border-radius:50%;background:var(--c,var(--brand1))}
.chip.on{background:var(--bg,var(--surface2));color:var(--ink-c,var(--ink));border-color:var(--c,var(--brand1))}
.count{color:var(--muted);font-size:13px;margin-left:auto}
.list{display:grid;gap:12px}
.finding{display:grid;grid-template-columns:6px 1fr;overflow:hidden}
.finding .stripe{background:var(--c)}
.finding .body{padding:16px 20px;min-width:0}
.finding .row{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.finding h3{margin:10px 0 2px;font-size:17px;letter-spacing:-.01em}
.finding .meta{color:var(--muted);font-size:13px}
.finding .summary{margin:10px 0 12px;color:var(--ink)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin:0}
.facts div{background:var(--surface2);border-radius:10px;padding:10px 12px}
.facts dt{font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.facts dd{margin:3px 0 0;font-size:14px}
.exploit{margin-top:12px;border:1px solid var(--line);border-left:4px solid var(--crit);border-radius:10px;padding:10px 14px;
  background:var(--surface)}
.exploit .h{font-weight:700;font-size:14px;color:var(--crit-ink)}
.exploit ul{margin:6px 0 0;padding-left:18px;font-size:14px}
.exploit li{margin:3px 0}
.exploit .note{color:var(--muted);font-size:12.5px}
details{margin-top:12px;font-size:14px}
summary{cursor:pointer;color:var(--ink2);font-weight:600}
details .tech{margin-top:8px;display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;font-size:13.5px}
details .tech dt{color:var(--muted)}details .tech dd{margin:0;word-break:break-word}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.empty{padding:28px;text-align:center;color:var(--muted)}
.foot{color:var(--muted);font-size:12.5px;margin-top:28px}
#tip{position:fixed;pointer-events:none;background:var(--ink);color:var(--page);padding:6px 10px;border-radius:8px;
  font-size:12.5px;font-weight:600;opacity:0;transition:opacity .08s;z-index:10;white-space:nowrap}
.btn{display:inline-flex;align-items:center;gap:6px;border:0;border-radius:10px;padding:10px 18px;font:700 14px system-ui,sans-serif;
  cursor:pointer;background:linear-gradient(120deg,var(--brand1),var(--brand2));color:#fff}
.btn.ghost{background:var(--surface2);color:var(--ink);border:1px solid var(--line)}
.btn.danger{background:var(--crit-bg);color:var(--crit-ink)}
.btn:disabled{opacity:.5;cursor:default}
.field{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--surface);
  color:var(--ink);font:inherit}
@media (max-width:900px){.grid2{grid-template-columns:1fr}.ratings{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:520px){.ratings{grid-template-columns:1fr 1fr}.hrow{grid-template-columns:90px 1fr 34px}
  .finding .body{padding:14px}.nav .links{margin-left:0;width:100%}}
@media print{.hero{padding-bottom:20px}.wrap{margin-top:0}.filters,.nav .links{display:none}
  .finding{break-inside:avoid}details{display:block}}
"""

TIP_JS = """
(function(){const t=document.getElementById('tip');if(!t)return;
document.addEventListener('mousemove',e=>{const el=e.target.closest('[data-tip]');
 if(!el){t.style.opacity=0;return}t.textContent=el.dataset.tip;t.style.opacity=1;
 const x=Math.min(e.clientX+14,innerWidth-t.offsetWidth-8);t.style.left=x+'px';t.style.top=(e.clientY+16)+'px'});})();
"""


def esc(s):
    return html.escape(str(s if s is not None else ""), quote=True)


BRAND = "Red Dragon"
TAGLINE = "CVE Correlation Scanner"


AUTH_JS = """
(function(){try{fetch('/whoami').then(r=>r.json()).then(j=>{
 if(!j||!j.auth||!j.user)return;const links=document.querySelector('.nav .links');if(!links)return;
 const role=j.role==='admin'?' \\u2605':'';
 const a=document.createElement('a');a.href='/logout';a.textContent='\\u23fb '+j.user+role;
 a.title='Log out ('+(j.role||'user')+')';
 a.style.cssText='background:rgba(255,255,255,.12)';links.appendChild(a);})}catch(e){}})();
"""


def page(title, body, nav_active="", nav=True, subtitle="", hero_extra="", extra_head="", script=""):
    links = ""
    if nav:
        items = [("scan", "/scan", "Scan"), ("upload", "/upload", "Upload"), ("tls", "/tls", "SSL/TLS"),
                 ("nuclei", "/nuclei", "Nuclei"), ("exploit", "/exploit", "Exploit"),
                 ("about", "/about", "About"), ("settings", "/settings", "Settings")]
        links = "<div class=links>" + "".join(
            f"<a class='{'on' if k == nav_active else ''}' href='{h}'>{esc(t)}</a>" for k, h, t in items) + "</div>"
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>{esc(title)} · {esc(BRAND)}</title>
<style>{CSS}</style>{extra_head}</head><body>
<header class=hero><nav class=nav><span class=brand><i>🐉</i>{esc(BRAND)}<span class=tagline>{esc(TAGLINE)}</span></span>{links}</nav>
<div class=hero-body><h1>{esc(title)}</h1>{f'<p>{subtitle}</p>' if subtitle else ''}{hero_extra}</div></header>
<main class=wrap>{body}</main><div id=tip></div><script>{TIP_JS}{AUTH_JS}{script}</script></body></html>"""
