"""Local web UI: run a live scan OR upload a scanner file, follow progress,
view the risk dashboard, and manage the NVD API key.

Pages:  /scan (run nmap/rustscan/masscan/naabu)   /upload   /tls   /nuclei   /settings
"""
import os
import re
import secrets
import threading
import uuid
from datetime import datetime

from flask import Flask, Response, abort, jsonify, redirect, request, session

from . import __version__, config, report, scanner, tlsscan, tlsreport, nuclei
from .matcher import Correlator
from .parsers import parse_file
from .ui import esc, page, BRAND, TAGLINE

EXTRA_CSS = """<style>
.drop{display:grid;place-items:center;text-align:center;gap:6px;padding:34px 18px;border:2px dashed var(--line);
 border-radius:14px;background:var(--surface2);cursor:pointer;transition:border-color .15s,background .15s}
.drop.over,.drop:hover{border-color:var(--brand2);background:color-mix(in srgb,var(--brand2) 7%,var(--surface2))}
.drop .big{font-size:34px;line-height:1}.drop b{font-size:16px}.drop .muted{color:var(--muted);font-size:13px}
.prog{height:10px;border-radius:99px;background:var(--surface2);overflow:hidden;margin-top:14px;display:none}
.prog div{height:100%;width:0;background:linear-gradient(90deg,var(--brand1),var(--brand3));transition:width .4s}
.msg{margin-top:10px;font-size:14px;color:var(--ink2);white-space:pre-wrap}
.term{margin:0;font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace;background:#0b1020;color:#c9d4ff;
 border-radius:0 0 10px 10px;padding:10px 12px;height:240px;overflow:auto;white-space:pre-wrap}
.termwrap{margin-top:12px;display:none;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.25)}
.termbar{display:flex;align-items:center;gap:7px;background:#161c33;padding:7px 12px;border-radius:10px 10px 0 0}
.termbar .dot{width:11px;height:11px;border-radius:99px;background:#ec6a5e;display:inline-block}
.termttl{margin-left:8px;color:#8fa0d6;font:11.5px/1 ui-monospace,monospace;text-transform:uppercase;letter-spacing:.06em}
.etable{width:100%;border-collapse:collapse;font-size:13.5px}
.etable th,.etable td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line)}
.etable th{font-size:11px;text-transform:uppercase;color:var(--muted);letter-spacing:.04em}
.etable tr:hover{background:var(--surface2)} .nwrap{overflow:auto;max-height:46vh}
.cols{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:12px}
@media (max-width:860px){.cols{grid-template-columns:1fr}}
.steps{margin:0;padding-left:20px;color:var(--ink2);font-size:14px}.steps li{margin:6px 0}
.alert{display:flex;gap:10px;align-items:flex-start;padding:12px 14px;border-radius:12px;font-size:14px;margin-bottom:12px}
.alert.warn{background:var(--med-bg);color:var(--med-ink)}.alert.ok{background:var(--ok-bg);color:var(--ok-ink)}
.alert.err{background:var(--crit-bg);color:var(--crit-ink)}
.jobs{list-style:none;margin:0;padding:0;display:grid;gap:8px;font-size:14px}
.jobs li{display:flex;justify-content:space-between;gap:10px;padding:10px 12px;border-radius:10px;background:var(--surface2)}
.jobs .rowact{display:flex;align-items:center;gap:6px;flex:none}
.jobs .del{border:0;background:transparent;color:var(--muted);font-size:18px;line-height:1;cursor:pointer;
 width:26px;height:26px;border-radius:7px;padding:0;display:grid;place-items:center;transition:background .12s,color .12s}
.jobs .del:hover{background:var(--crit-bg);color:var(--crit-ink)}
label.opt{display:flex;gap:8px;align-items:flex-start;margin-top:14px;font-size:14px;color:var(--ink2)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:8px 16px;font-size:14px;margin:0 0 16px}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-all}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:4px}
@media (max-width:560px){.grid{grid-template-columns:1fr}}
.fld{display:grid;gap:5px;font-size:13px;font-weight:600;color:var(--ink2)}
.fld textarea,.fld select,.fld input{font:inherit;font-weight:400;padding:9px 11px;border-radius:10px;
 border:1px solid var(--line);background:var(--surface);color:var(--ink);width:100%}
.fld textarea{min-height:76px;resize:vertical;font-family:ui-monospace,Menlo,monospace;font-size:13.5px}
.eng{display:flex;gap:8px;flex-wrap:wrap}
.eng label{flex:1 1 150px;border:1px solid var(--line);border-radius:12px;padding:10px 12px;cursor:pointer;
 background:var(--surface);display:flex;gap:9px;align-items:flex-start}
.eng label.has:hover{border-color:var(--brand2)}
.eng input{margin-top:3px}.eng .n{font-weight:700;font-size:14px}.eng .d{color:var(--muted);font-size:12px}
.eng label.off{opacity:.5;cursor:not-allowed}
.eng .miss{color:var(--crit-ink);font-size:11.5px;font-weight:700}
.flags{display:flex;gap:14px;flex-wrap:wrap;margin-top:6px;font-size:13px;color:var(--ink2)}
.flags label{display:flex;gap:6px;align-items:center;cursor:pointer}
.xfound{margin:4px 0 14px;border:1px solid var(--line);border-radius:12px;overflow:hidden}
.xfound .xhead{display:flex;align-items:center;gap:10px;padding:9px 12px;background:var(--surface2);font-size:13px;font-weight:600}
.xfound .xhead .sel{margin-left:auto;font-weight:400;color:var(--muted);font-size:12.5px;cursor:pointer}
.xwrap{max-height:230px;overflow:auto}
table.xt{width:100%;border-collapse:collapse;font-size:13.5px}
table.xt th,table.xt td{padding:7px 12px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
table.xt th{position:sticky;top:0;background:var(--surface);font-size:11.5px;text-transform:uppercase;color:var(--muted)}
table.xt td.c{width:34px;text-align:center}
table.xt tr:hover{background:var(--surface2)}
.xtag{font-size:11.5px;color:var(--ink2);background:var(--surface2);border:1px solid var(--line);border-radius:999px;padding:1px 8px}
</style>"""


def _primary_ip():
    """Best-guess LAN IP of this machine, for LHOST on reverse payloads."""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))     # no packet is sent; just picks the outbound interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def _is_loopback(addr):
    return (addr or "").split("%")[0] in ("127.0.0.1", "::1", "localhost") or (addr or "").startswith("127.")


def create_app(nvd, exploits, allow_exploit=False):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
    app.secret_key = config.get_secret_key()          # stable -> logins survive restarts
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7)
    jobs = {}
    seq = {"n": 0}                      # monotonic order for reliable "most recent job" lookups
    lock = threading.Lock()            # NVD rate limit is shared: one correlation at a time
    csrf = secrets.token_urlsafe(24)
    tools = scanner.available_tools()
    tls_tools = tlsscan.available_tls_tools()
    nuclei_bin = nuclei.available_nuclei()
    if not hasattr(nvd, "key_source"):
        nvd.key_source = "environment" if nvd.api_key else ""

    # --- authentication (enabled by default; disable with `run.py user --disable`) ---
    OPEN_PATHS = {"/login", "/logout", "/whoami", "/favicon.ico"}
    # Paths still reachable while a user is forced to change their password.
    PWCHANGE_PATHS = {"/settings", "/api/password", "/logout", "/whoami", "/favicon.ico"}

    def _is_api(path):
        return request.method != "GET" or path.startswith(
            ("/api/", "/job", "/scan/", "/tls/", "/nuclei/", "/exploit/", "/upload/", "/report/"))

    @app.before_request
    def _require_login():
        if not config.auth_enabled():
            return None                 # login disabled -> tool runs open (localhost use)
        if request.path in OPEN_PATHS:
            return None
        if not session.get("user"):
            # Unauthenticated: JSON 401 for API/POST calls, redirect to login for page views.
            if _is_api(request.path):
                return jsonify(error="Not authenticated. Please log in."), 401
            return redirect("/login?next=" + request.path)
        # Logged in but must change the seeded/temporary password first.
        if session.get("must_change") and request.path not in PWCHANGE_PATHS:
            if _is_api(request.path):
                return jsonify(error="Please change your password before continuing."), 403
            return redirect("/settings?pw=1")
        return None

    def current_user():
        return session.get("user") if config.auth_enabled() else None

    def current_role():
        return session.get("role") if config.auth_enabled() else None

    def is_admin():
        # When auth is off the tool is open (single local operator) -> treat as full access.
        return (not config.auth_enabled()) or session.get("role") == "admin"

    def require_admin():
        if not is_admin():
            abort(403)

    def check_csrf():
        if request.headers.get("X-CSRF-Token") != csrf:
            abort(403)

    def token_js():
        return f"const CSRF={csrf!r};"

    def key_banner():
        if nvd.api_key:
            return ""
        return ("<div class='alert warn'>⚠ <div><b>No NVD API key saved.</b> Lookups still work but run slowly "
                "(about 6 seconds per product). <a href='/settings'>Add a free key in Settings</a>.</div></div>")

    EMPTY_ROW = "<li class=empty-row style='color:var(--muted)'>Nothing yet in this session.</li>"

    def recent_jobs_html():
        recent = sorted(jobs.items(), key=lambda kv: kv[1].get("seq", 0), reverse=True)[:8]
        return "".join(
            f"<li data-row='{jid}'><span><b>{esc(j['name'])}</b><br><span style='color:var(--muted);font-size:12.5px'>"
            f"{esc(j['created'])} · {esc(j['kind'])} · {esc(j['state'])}</span></span>"
            f"<span class=rowact>"
            f"{'<a href=/report/' + jid + '>Open →</a>' if j['state'] == 'done' else ''}"
            f"<button class=del type=button data-del='{jid}' title='Remove from list' aria-label='Remove'>×</button>"
            f"</span></li>"
            for jid, j in recent) or EMPTY_ROW

    POLL_JS = token_js() + """
function poll(id){fetch('/job/'+id).then(r=>r.json()).then(j=>{
 const bar=document.getElementById('bar'),msg=document.getElementById('msg'),term=document.getElementById('term'),
  go=document.getElementById('go');
 if(bar)bar.style.width=Math.max(4,j.total?100*j.done/j.total:(j.state==='scanning'?60:30))+'%';
 if(msg)msg.textContent=j.message;
 if(term&&j.tail){const tw=document.getElementById('termwrap');if(tw)tw.style.display='block';else term.style.display='block';term.textContent=j.tail;term.scrollTop=term.scrollHeight}
 if(j.state==='done'){if(bar)bar.style.width='100%';location.href='/report/'+id}
 else if(j.state==='error'){if(msg)msg.textContent='Error: '+j.message;if(go)go.disabled=false}
 else setTimeout(()=>poll(id),1200)})}
// Re-attach to a running or finished job when you navigate back to a page.
function resume(kind,onActive){fetch('/jobs/active/'+kind).then(r=>r.json()).then(j=>{
 if(!j||!j.job)return;const msg=document.getElementById('msg'),prog=document.getElementById('prog'),
  go=document.getElementById('go'),bar=document.getElementById('bar');
 if(j.state==='done'){if(msg)msg.innerHTML='Last '+kind+' finished — <a href="/report/'+j.job+'">open report →</a>';return}
 if(j.state==='error'){if(msg)msg.textContent='Last '+kind+' error: '+(j.message||'');return}
 if(prog)prog.style.display='block';if(bar)bar.style.width='40%';if(go)go.disabled=true;
 if(onActive)onActive(j.job);poll(j.job);})}
document.addEventListener('click',async e=>{const btn=e.target.closest('[data-del]');if(!btn)return;
 e.preventDefault();const li=btn.closest('li'),ul=li&&li.closest('ul');
 const r=await fetch('/job/'+btn.dataset.del+'/delete',{method:'POST',headers:{'X-CSRF-Token':CSRF}});
 if(r.ok){if(li)li.remove();
  if(ul&&!ul.querySelector('li'))ul.innerHTML="<li class=empty-row style='color:var(--muted)'>Nothing yet in this session.</li>"}});
"""

    # ------------------------------------------------------------------ scan page
    @app.get("/")
    def root():
        return redirect("/scan")

    @app.get("/scan")
    def scan_page():
        engines = [
            ("nmap", "Nmap", "Service and version detection. The baseline."),
            ("rustscan", "RustScan", "Very fast port sweep, then Nmap for versions."),
            ("masscan", "Masscan", "Fastest port discovery, then Nmap for versions."),
            ("naabu", "Naabu", "Fast port discovery by ProjectDiscovery, then Nmap for versions."),
        ]
        radios = ""
        first = True
        for key, name, desc in engines:
            have = bool(tools.get(key))
            need = "" if have else "<span class=miss>not installed</span>"
            checked = "checked" if (have and first) else ""
            if have and first:
                first = False
            radios += (f"<label class='{'has' if have else 'off'}'><input type=radio name=engine value='{key}' "
                       f"{checked} {'disabled' if not have else ''}><span><span class=n>{esc(name)}</span> {need}"
                       f"<br><span class=d>{esc(desc)}</span></span></label>")
        profiles = "".join(f"<option value='{k}'>{esc(v['label'])}</option>"
                           for k, v in scanner.PROFILES.items())
        none_installed = not any(tools.values())
        warn = ("<div class='alert err'>No scanner is installed. Install at least Nmap "
                "(<code>sudo apt install nmap</code>), or use the <a href='/upload'>Upload</a> page.</div>"
                if none_installed else "")
        body = f"""{EXTRA_CSS}
<div class=cols>
<section class="card pad">
 {key_banner()}{warn}
 <form id=f>
  <div class=fld><label for=t>Targets</label>
   <textarea id=t name=targets placeholder="192.168.1.0/24   10.0.0.5   example.com"></textarea>
   <span style="font-weight:400;color:var(--muted);font-size:12.5px">IPs, CIDR ranges or hostnames, separated by spaces, commas or new lines. Naabu's SYN mode needs root (or CAP_NET_RAW); without it it falls back to a slower connect scan.</span></div>
  <div class=fld style="margin-top:12px"><span>Scanner</span><div class=eng>{radios}</div></div>
  <div class=grid>
   <div class=fld><label for=prof>Depth</label><select id=prof name=profile>{profiles}</select></div>
   <div class=fld><label for=ports>Ports (optional)</label><input id=ports name=ports placeholder="e.g. 80,443,8000-8100"></div>
  </div>
  <div class=flags>
   <label><input type=checkbox name=flag value="-Pn"> Skip host discovery (-Pn)</label>
   <label><input type=checkbox name=flag value="-sS"> SYN scan (-sS, needs root)</label>
   <label><input type=checkbox name=flag value="--open"> Open ports only</label>
  </div>
  <label class=opt style="margin-top:16px"><input type=checkbox id=auth name=authorized>
   <span><b>I am authorised to scan these targets.</b> Only scan systems you own or have written permission to test.</span></label>
  <div class=row style="margin-top:16px"><button class=btn id=go type=submit {'disabled' if none_installed else ''}>Start scan</button>
   <button class="btn ghost" id=stop type=button style="display:none">Stop</button></div>
 </form>
 <div class=prog id=prog><div id=bar></div></div><div class=msg id=msg></div><pre class=term id=term></pre>
</section>
<aside class="card pad">
 <h3 class=t>What happens</h3>
 <ol class=steps><li>The scanner finds open ports and the software on them.</li>
 <li>The result is saved as an Nmap-format XML report (you can download it).</li>
 <li>Each service is matched to known vulnerabilities by exact version.</li>
 <li>You get the risk dashboard, in plain English.</li></ol>
 <h3 class=t style="margin-top:18px">Recent</h3><ul class=jobs>{recent_jobs_html()}</ul>
</aside></div>"""
        script = POLL_JS + """
const f=document.getElementById('f'),go=document.getElementById('go'),stop=document.getElementById('stop'),
 msg=document.getElementById('msg'),prog=document.getElementById('prog'),term=document.getElementById('term');
let cur=null;
f.onsubmit=async e=>{e.preventDefault();
 if(!document.getElementById('auth').checked){msg.textContent='Please confirm you are authorised to scan these targets.';return}
 const fd=new FormData(f);go.disabled=true;prog.style.display='block';document.getElementById('bar').style.width='4%';
 msg.textContent='Starting scan…';term.textContent='';
 const r=await fetch('/scan/run',{method:'POST',body:fd,headers:{'X-CSRF-Token':CSRF}});
 let j={};try{j=await r.json()}catch(_){}
 if(!r.ok){msg.textContent=j.error||('Could not start (HTTP '+r.status+')');go.disabled=false;return}
 cur=j.job;stop.style.display='';poll(cur)};
stop.onclick=async()=>{if(cur)await fetch('/scan/'+cur+'/stop',{method:'POST',headers:{'X-CSRF-Token':CSRF}});
 msg.textContent='Stopping…'};
resume('scan',(id)=>{cur=id;stop.style.display=''});
"""
        return page("Scan a target", body, nav_active="scan",
                    subtitle="Run a port and service scan, then turn it straight into a risk report.",
                    script=script)

    # ------------------------------------------------------------------ upload page
    @app.get("/upload")
    def upload_page():
        body = f"""{EXTRA_CSS}
<div class=cols>
<section class="card pad">
 {key_banner()}
 <form id=f>
  <label class=drop id=drop><input type=file name=file id=file accept=".xml,.nessus" hidden required>
   <span class=big>⇪</span><b id=fname>Drop your scan file here or click to choose</b>
   <span class=muted>Nmap -oX, Nessus .nessus, or another scanner's XML · up to 100 MB</span></label>
  <label class=opt><input type=checkbox name=wildcard> <span>Also include CVEs that NVD marks as “all versions”
   <span style="color:var(--muted)">(name-only matches; noisy)</span></span></label>
  <div class=row style="margin-top:16px"><button class=btn id=go type=submit>Analyse file</button></div>
 </form>
 <div class=prog id=prog><div id=bar></div></div><div class=msg id=msg></div>
</section>
<aside class="card pad">
 <h3 class=t>Already have a scan?</h3>
 <p style="color:var(--ink2);font-size:14px">Upload an XML file from Nmap, Nessus, or another scanner you have already run.
 To run a scan from here instead, use the <a href="/scan">Scan</a> page.</p>
 <h3 class=t style="margin-top:18px">Recent</h3><ul class=jobs>{recent_jobs_html()}</ul>
</aside></div>"""
        script = POLL_JS + """
const f=document.getElementById('f'),file=document.getElementById('file'),drop=document.getElementById('drop'),
 fname=document.getElementById('fname'),msg=document.getElementById('msg'),prog=document.getElementById('prog'),
 go=document.getElementById('go');
file.onchange=()=>{fname.textContent=file.files[0]?file.files[0].name:'Drop your scan file here or click to choose'};
['dragenter','dragover'].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.add('over')}));
['dragleave','drop'].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.remove('over')}));
drop.addEventListener('drop',ev=>{if(ev.dataTransfer.files.length){file.files=ev.dataTransfer.files;file.onchange()}});
f.onsubmit=async e=>{e.preventDefault();if(!file.files.length){msg.textContent='Choose a file first.';return}
 go.disabled=true;prog.style.display='block';document.getElementById('bar').style.width='3%';msg.textContent='Uploading…';
 const r=await fetch('/upload/run',{method:'POST',body:new FormData(f),headers:{'X-CSRF-Token':CSRF}});
 let j={};try{j=await r.json()}catch(_){}
 if(!r.ok){msg.textContent=j.error||('Upload failed (HTTP '+r.status+')');go.disabled=false;return}poll(j.job)};
resume('upload');
"""
        return page("Upload a scan file", body, nav_active="upload",
                    subtitle="Already have an Nmap or Nessus XML file? Analyse it here.", script=script)

    # ------------------------------------------------------------------ TLS page
    @app.get("/tls")
    def tls_page():
        engines = [("sslscan", "sslscan", "Fast. Protocols, ciphers, Heartbleed, certificate. Best for a list of hosts."),
                   ("testssl", "testssl.sh", "Thorough. Named TLS vulnerabilities with CVEs. Slower per host.")]
        radios, first = "", True
        for key, name, desc in engines:
            have = bool(tls_tools.get(key))
            miss = "" if have else "<span class=miss>not installed</span>"
            checked = "checked" if (have and first) else ""
            if have and first:
                first = False
            radios += (f"<label class='{'has' if have else 'off'}'><input type=radio name=engine value='{key}' "
                       f"{checked} {'disabled' if not have else ''}><span><span class=n>{esc(name)}</span> {miss}"
                       f"<br><span class=d>{esc(desc)}</span></span></label>")
        none_installed = not any(tls_tools.values())
        warn = ("<div class='alert err'>No SSL/TLS scanner is installed. Install one with "
                "<code>sudo apt install sslscan</code> or <code>testssl.sh</code>.</div>" if none_installed else "")
        body = f"""{EXTRA_CSS}
<div class=cols>
<section class="card pad">
 {warn}
 <div class=fld><label for=xf>Import from a scan file (optional)</label>
  <div class=row><input id=xf type=file accept=".xml,.nessus" style="flex:1 1 200px">
   <button class="btn ghost" id=findbtn type=button>Find SSL/TLS services</button></div>
  <span style="font-weight:400;color:var(--muted);font-size:12.5px">Nmap, Nessus or Advanced Port Scanner XML — the TLS endpoints are detected and filled in below.</span>
  <div class=msg id=xmsg></div></div>
 <div id=xtable></div>
 <form id=f>
  <div class=fld><label for=t>Targets</label>
   <textarea id=t name=targets placeholder="host:443&#10;10.0.0.5:8443&#10;192.168.1.0/24&#10;example.com"></textarea>
   <span style="font-weight:400;color:var(--muted);font-size:12.5px">One per line: host, host:port, ip:port or a CIDR range. No port means the port(s) below. Edit freely after importing.</span></div>
  <div class=grid>
   <div class=fld><label for=ports>Default port(s)</label><input id=ports name=ports value="443" placeholder="443,8443"></div>
   <div class=fld><label for=up>…or upload a list</label><input id=up name=file type=file accept=".txt,.csv,.list"></div>
  </div>
  <div class=fld style="margin-top:12px"><span>Scanner</span><div class=eng>{radios}</div></div>
  <label class=opt style="margin-top:16px"><input type=checkbox id=auth name=authorized>
   <span><b>I am authorised to scan these targets.</b> Only scan systems you own or have written permission to test.</span></label>
  <div class=row style="margin-top:16px"><button class=btn id=go type=submit {'disabled' if none_installed else ''}>Start SSL/TLS scan</button>
   <button class="btn ghost" id=stop type=button style="display:none">Stop</button></div>
 </form>
 <div class=prog id=prog><div id=bar></div></div><div class=msg id=msg></div><pre class=term id=term></pre>
</section>
<aside class="card pad">
 <h3 class=t>What it checks</h3>
 <ul class=steps><li><b>Protocols</b> — flags SSLv2/SSLv3 and deprecated TLS 1.0/1.1.</li>
 <li><b>Ciphers</b> — RC4, 3DES, export, NULL, anonymous, weak Diffie-Hellman.</li>
 <li><b>Vulnerabilities</b> — Heartbleed, POODLE, ROBOT, SWEET32, CRIME and more.</li>
 <li><b>Certificate</b> — expiry, self-signed, weak key or signature.</li></ul>
 <p style="color:var(--muted);font-size:13px">Each finding comes with its impact and how to fix it.</p>
 <h3 class=t style="margin-top:18px">Recent</h3><ul class=jobs>{recent_jobs_html()}</ul>
</aside></div>"""
        script = POLL_JS + """
const f=document.getElementById('f'),go=document.getElementById('go'),stop=document.getElementById('stop'),
 msg=document.getElementById('msg'),prog=document.getElementById('prog'),term=document.getElementById('term');
let cur=null;
f.onsubmit=async e=>{e.preventDefault();
 if(!document.getElementById('auth').checked){msg.textContent='Please confirm you are authorised to scan these targets.';return}
 go.disabled=true;prog.style.display='block';document.getElementById('bar').style.width='4%';
 msg.textContent='Starting…';term.textContent='';
 const r=await fetch('/tls/run',{method:'POST',body:new FormData(f),headers:{'X-CSRF-Token':CSRF}});
 let j={};try{j=await r.json()}catch(_){}
 if(!r.ok){msg.textContent=j.error||('Could not start (HTTP '+r.status+')');go.disabled=false;return}
 cur=j.job;stop.style.display='';poll(cur)};
stop.onclick=async()=>{if(cur)await fetch('/job/'+cur+'/stop',{method:'POST',headers:{'X-CSRF-Token':CSRF}});msg.textContent='Stopping…'};
resume('tls',(id)=>{cur=id;stop.style.display=''});
const xf=document.getElementById('xf'),findbtn=document.getElementById('findbtn'),
 xmsg=document.getElementById('xmsg'),xtable=document.getElementById('xtable'),t=document.getElementById('t');
function syncTargets(){const lines=[...xtable.querySelectorAll('.epck:checked')].map(c=>c.value);
 if(lines.length)t.value=lines.join('\\n')}
findbtn.onclick=async()=>{if(!xf.files.length){xmsg.textContent='Choose a scan file first.';return}
 xmsg.textContent='Reading…';const fd=new FormData();fd.append('file',xf.files[0]);
 const r=await fetch('/tls/extract',{method:'POST',body:fd,headers:{'X-CSRF-Token':CSRF}});
 const j=await r.json().catch(()=>({error:'HTTP '+r.status}));
 if(!r.ok){xmsg.textContent=j.error||'Could not read file';return}
 if(!j.endpoints||!j.endpoints.length){xmsg.textContent=j.error||'No SSL/TLS services found.';xtable.innerHTML='';return}
 xmsg.textContent='Found '+j.count+' SSL/TLS endpoint(s) in the '+j.format+' file.';
 const esc=s=>(s||'').replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;'}[c]));
 const rows=j.endpoints.map(e=>`<tr><td class=c><input type=checkbox class=epck checked value="${esc(e.host)}:${e.port}"></td>`+
  `<td>${esc(e.host)}</td><td>${e.port}</td><td>${esc(e.service)||'—'}</td><td>${esc(e.product)||'—'}</td>`+
  `<td><span class=xtag>${esc(e.reason)}</span></td></tr>`).join('');
 xtable.innerHTML=`<div class=xfound><div class=xhead>SSL/TLS services found`+
  `<span class=sel id=xall>select all / none</span></div><div class=xwrap><table class=xt>`+
  `<thead><tr><th class=c></th><th>Host</th><th>Port</th><th>Service</th><th>Product</th><th>Detected from</th></tr></thead>`+
  `<tbody>${rows}</tbody></table></div></div>`;
 xtable.querySelectorAll('.epck').forEach(c=>c.addEventListener('change',syncTargets));
 document.getElementById('xall').onclick=()=>{const boxes=[...xtable.querySelectorAll('.epck')];
  const any=boxes.some(b=>!b.checked);boxes.forEach(b=>b.checked=any);syncTargets()};
 syncTargets()};
"""
        return page("SSL/TLS scan", body, nav_active="tls",
                    subtitle="Check endpoints for weak protocols, weak ciphers and known TLS vulnerabilities.",
                    script=script)

    # ------------------------------------------------------------------ About
    @app.get("/about")
    def about():
        body = f"""{EXTRA_CSS}
<section class="card pad" style="max-width:820px">
 <h2 style="margin-top:0">{esc(BRAND)}</h2>
 <p style="color:var(--ink2)">{esc(TAGLINE)} — a workbench that turns a scan into a prioritised, plain-English
 risk report. It matches running software to known vulnerabilities by <b>exact version</b>, flags what is actually
 exploitable, and checks SSL/TLS configuration — all offline against local databases, so nothing about your targets
 leaves the machine (only anonymous version lookups go to NVD).</p>
 <h3 class=t style="margin-top:18px">What it does</h3>
 <ul class=steps>
 <li><b>Scan</b> a target with nmap, RustScan, Masscan or Naabu, or <b>upload</b> an existing Nmap/Nessus XML.</li>
 <li><b>Exact-version CVE matching</b> against NVD — a product name alone is never enough.</li>
 <li><b>Exploitability</b> from the local Metasploit and Exploit-DB databases, with Rapid7 module links, plus CISA KEV.</li>
 <li><b>Plain English</b> for every issue: what it means, who can attack, and how to fix it.</li>
 <li><b>SSL/TLS scanner</b> for weak protocols, ciphers, certificates and named TLS vulnerabilities.</li>
 <li><b>Risk dashboard</b> rating everything from Critical to Informational, exportable to HTML, JSON and CSV.</li>
 </ul>
 <h3 class=t style="margin-top:18px">Data sources</h3>
 <p style="color:var(--ink2)">NVD (National Vulnerability Database), the Metasploit Framework module database,
 Exploit-DB, CISA Known Exploited Vulnerabilities, and the output of the scanner you choose. Vulnerability data is only
 as current as those databases on your machine — keep them updated.</p>
 <h3 class=t style="margin-top:18px">Responsible use</h3>
 <div class="alert warn" style="margin-top:4px">⚠ <div>This is a tool for authorised security testing only. Scan and test
 systems you own or have explicit written permission to assess. Unauthorised scanning may be illegal.</div></div>
 <h3 class=t style="margin-top:18px">About the author</h3>
 <p style="color:var(--ink2)">Built by <b>CyberDexter</b>, an offensive-security engineer, as a personal project to
 speed up vulnerability triage. Feedback and ideas are welcome.</p>
 <p style="color:var(--muted);font-size:12.5px;margin-top:18px">{esc(BRAND)} · version {esc(__version__)} ·
 results are guidance for a human analyst, not a guarantee; always verify before acting.</p>
</section>"""
        return page("About", body, nav_active="about", subtitle="")

    # ------------------------------------------------------------------ Nuclei
    @app.get("/nuclei")
    def nuclei_page():
        installed = bool(nuclei_bin)
        warn = ("" if installed else
                "<div class='alert err'>Nuclei is not installed. Install it with <code>apt install nuclei</code> or "
                "<code>go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest</code>, "
                "then <code>nuclei -update-templates</code>.</div>")
        elig_rows = "".join(
            f"<tr><td>{esc(r['matches'])}</td><td><code>{esc(r['tag'])}</code></td>"
            f"<td>{esc(r['target'])}</td></tr>" for r in nuclei.eligibility_rows())
        body = f"""{EXTRA_CSS}
<div class=cols>
<section class="card pad">
 {warn}
 <form id=f>
  <label class=drop id=drop><input type=file name=file id=file accept=".xml,.nessus" hidden required>
   <span class=big>⇪</span><b id=fname>Drop an Nmap or Nessus XML here, or click to choose</b>
   <span class=muted>Red Dragon finds the services, builds targets, and runs Nuclei against them.</span></label>
  <div class=grid>
   <div class=fld><label for=rl>Rate limit (req/s)</label><input id=rl name=rate value="150" inputmode=numeric></div>
   <div class=fld><label>Severity</label>
    <div class=flags style="margin-top:0">
     <label><input type=checkbox name=severity value=critical checked> critical</label>
     <label><input type=checkbox name=severity value=high checked> high</label>
     <label><input type=checkbox name=severity value=medium checked> medium</label>
     <label><input type=checkbox name=severity value=low> low</label>
     <label><input type=checkbox name=severity value=info> info</label>
    </div></div>
  </div>
  <label class=opt><input type=checkbox name=only_matched>
   <span>Only run templates for the <b>CVEs we matched</b> (precise; needs a successful correlation first)</span></label>
  <label class=opt><input type=checkbox id=auth name=authorized>
   <span><b>I am authorised to test these targets.</b> Nuclei actively probes each service.</span></label>
  <div class=row style="margin-top:16px"><button class=btn id=go type=submit {'disabled' if not installed else ''}>Run Nuclei</button>
   <button class="btn ghost" id=stop type=button style="display:none">Stop</button></div>
 </form>
 <div class=prog id=prog><div id=bar></div></div><div class=msg id=msg></div>
 <div class=termwrap id=termwrap>
   <div class=termbar><span class=dot></span><span class=dot style="background:#f5bf4f"></span>
    <span class=dot style="background:#5ad17a"></span><span class=termttl>live nuclei output</span></div>
   <pre class=term id=term></pre>
 </div>
</section>
<aside class="card pad">
 <h3 class=t>How it works</h3>
 <ol class=steps><li>Parses the services from your scan file (host, port, product, version).</li>
 <li>Turns HTTP/HTTPS services into URLs and the rest into <code>host:port</code>.</li>
 <li>Correlates versions to CVEs, then runs Nuclei by <b>service tags</b> (apache, nginx, ssh…) — or by the exact
 <b>matched CVE IDs</b> if you tick the box.</li>
 <li>CVEs Nuclei validates are marked <b>Confirmed</b> and link back to the correlation.</li></ol>
 <h3 class=t style="margin-top:18px">Recent</h3><ul class=jobs>{recent_jobs_html()}</ul>
</aside></div>
<section class="card pad" style="margin-top:12px">
 <h3 class=t>What's eligible for Nuclei</h3>
 <p class=muted style="margin:4px 0 10px;color:var(--muted);font-size:13.5px">Every parsed service with a host and an
 open port is tested. Web services (HTTP/HTTPS) are probed as URLs; everything else as <code>host:port</code>. When a
 product below is detected, Red Dragon also runs that service's focused Nuclei template tag.</p>
 <div class=nwrap><table class=etable>
  <thead><tr><th>Service / product detected</th><th>Nuclei template tag</th><th>Tested as</th></tr></thead>
  <tbody>{elig_rows}</tbody></table></div>
</section>"""
        script = POLL_JS + """
const f=document.getElementById('f'),file=document.getElementById('file'),drop=document.getElementById('drop'),
 fname=document.getElementById('fname'),msg=document.getElementById('msg'),prog=document.getElementById('prog'),
 go=document.getElementById('go'),stop=document.getElementById('stop'),term=document.getElementById('term');
let cur=null;
file.onchange=()=>{fname.textContent=file.files[0]?file.files[0].name:'Drop an Nmap or Nessus XML here, or click to choose'};
['dragenter','dragover'].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.add('over')}));
['dragleave','drop'].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.remove('over')}));
drop.addEventListener('drop',ev=>{if(ev.dataTransfer.files.length){file.files=ev.dataTransfer.files;file.onchange()}});
f.onsubmit=async e=>{e.preventDefault();
 if(!file.files.length){msg.textContent='Choose a scan file first.';return}
 if(!document.getElementById('auth').checked){msg.textContent='Please confirm you are authorised to test these targets.';return}
 go.disabled=true;prog.style.display='block';document.getElementById('bar').style.width='4%';msg.textContent='Uploading…';
 document.getElementById('termwrap').style.display='block';term.textContent='$ uploading '+file.files[0].name+' …\\n';
 const r=await fetch('/nuclei/run',{method:'POST',body:new FormData(f),headers:{'X-CSRF-Token':CSRF}});
 let j={};try{j=await r.json()}catch(_){}
 if(!r.ok){msg.textContent=j.error||('Could not start (HTTP '+r.status+')');go.disabled=false;return}
 cur=j.job;stop.style.display='';poll(cur)};
stop.onclick=async()=>{if(cur)await fetch('/job/'+cur+'/stop',{method:'POST',headers:{'X-CSRF-Token':CSRF}});msg.textContent='Stopping…'};
resume('nuclei',(id)=>{cur=id;stop.style.display=''});
"""
        return page("Nuclei scan", body, nav_active="nuclei",
                    subtitle="Validate findings at runtime: upload a scan, Red Dragon runs Nuclei against the services.",
                    script=script)

    @app.post("/nuclei/run")
    def nuclei_run():
        check_csrf()
        if not request.form.get("authorized"):
            return jsonify(error="Please confirm you are authorised to test these targets."), 400
        if not nuclei_bin:
            return jsonify(error="Nuclei is not installed on this machine."), 400
        up = request.files.get("file")
        if not up or not up.filename:
            return jsonify(error="No file uploaded"), 400
        data = up.read()
        try:
            fmt, services = parse_file(data)
        except Exception as e:
            return jsonify(error=f"Could not read this file as XML: {e}"), 400
        if not services:
            return jsonify(error=f"Read the {fmt} XML but found no services to test."), 400
        severity = [s for s in request.form.getlist("severity") if s in ("critical", "high", "medium", "low", "info")]
        rate = request.form.get("rate", "").strip()
        rate = int(rate) if rate.isdigit() else None
        only_matched = bool(request.form.get("only_matched"))
        targets = nuclei.build_targets(services)
        if not targets:
            return jsonify(error="No usable targets (host:port) were built from that file."), 400
        name = f"nuclei: {up.filename}"
        jid, job = new_job("nuclei", name, total=len(targets), message=f"Preparing {len(targets)} target(s)…")
        job["nuclei"] = True

        def run():
            try:
                job["state"] = "running"
                # Correlate first so we know which CVEs to confirm / optionally target.
                job["message"] = "Correlating versions to CVEs…"
                job["tail"] = f"[*] {len(targets)} target(s) built from scan\n[*] Correlating versions to CVEs…"
                with lock:
                    findings, summary = Correlator(nvd, exploits).correlate(services)
                matched_cves = {f.cve_id for f in findings}
                cve_ids = matched_cves if only_matched else None
                if only_matched and not cve_ids:
                    job.update(state="error", message="No matched CVEs to test. Run without 'only matched', "
                                                      "or check your NVD key / connectivity.")
                    return

                def on_phase(t):
                    job["state"] = "scanning"
                    job["message"] = t
                    job["tail"] = (job["tail"] + "\n[*] " + t).strip()[-4000:]

                def on_line(ln):
                    job["tail"] = (job["tail"] + "\n" + ln).strip()[-4000:]

                tags = nuclei.tags_for_services(services) if not only_matched else None
                nfindings = nuclei.run_nuclei([t[0] for t in targets], bin_=nuclei_bin, severity=severity or None,
                                              rate=rate, tags=tags, cve_ids=cve_ids,
                                              on_phase=on_phase, on_line=on_line, timeout=1800,
                                              stop=lambda: job["stop"])
                nuclei.annotate_confirmed(nfindings, matched_cves)
                job.update(state="done", nuclei_findings=nfindings, services=services,
                           meta=nuclei.meta_for(len(targets)), message="Done")
            except scanner.ScanError as e:
                job.update(state="error", message=str(e))
            except Exception as e:
                job.update(state="error", message=f"Unexpected error: {e}")

        threading.Thread(target=run, daemon=True).start()
        return jsonify(job=jid)

    # ------------------------------------------------------------------ auth
    @app.get("/whoami")
    def whoami():
        return jsonify(user=current_user(), role=current_role(), auth=config.auth_enabled(),
                       must_change=bool(session.get("must_change")))

    def _safe_next(nxt):
        return nxt if (nxt or "").startswith("/") and not (nxt or "").startswith("//") else "/scan"

    def _login_page(error="", nxt="/scan"):
        err = f"<div class='alert err' style='margin:0 0 14px'>{esc(error)}</div>" if error else ""
        du = config.get_user(config.DEFAULT_USER)
        hint = ("<div class='alert warn' style='margin:0 0 14px'>🔑 <div>First time here? Sign in with "
                "<b>redadmin</b> / <b>redadmin</b> — you'll be asked to set a new password.</div></div>"
                if du and du.get("must_change") else "")
        err = hint + err
        body = f"""{EXTRA_CSS}
<style>.loginwrap{{min-height:60vh;display:grid;place-items:center}}
.logincard{{width:100%;max-width:360px}}
.logincard .brandrow{{font-size:22px;font-weight:800;display:flex;align-items:center;gap:8px;margin-bottom:4px}}
.logincard label{{display:block;font-size:13px;font-weight:600;color:var(--ink2);margin-top:12px}}
.logincard input{{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--surface);color:var(--ink);font:inherit;margin-top:5px}}
.logincard .btn{{width:100%;margin-top:18px;justify-content:center}}</style>
<div class=loginwrap><form class="card pad logincard" method="post" action="/login">
 <div class=brandrow><span>🐉</span> Red Dragon</div>
 <div style="color:var(--muted);font-size:13px;margin-bottom:14px">Sign in to continue</div>
 {err}
 <input type=hidden name=csrf value="{esc(csrf)}">
 <input type=hidden name=next value="{esc(nxt)}">
 <label>Username<input name=username autocomplete=username autofocus></label>
 <label>Password<input name=password type=password autocomplete=current-password></label>
 <button class=btn type=submit>Log in</button>
</form></div>"""
        return page("Sign in", body, nav=False, subtitle="")

    @app.get("/login")
    def login_form():
        if not config.auth_enabled() or session.get("user"):
            return redirect("/scan")
        return _login_page(nxt=_safe_next(request.args.get("next")))

    @app.post("/login")
    def login_submit():
        if not config.auth_enabled():
            return redirect("/scan")
        nxt = _safe_next(request.form.get("next"))
        if request.form.get("csrf") != csrf:
            return _login_page("Session expired, please try again.", nxt), 400
        user = (request.form.get("username") or "").strip()
        u = config.verify_user(user, request.form.get("password") or "")
        if u:
            session.permanent = True
            session["user"] = u.get("user", user)
            session["role"] = u.get("role", "user")
            session["must_change"] = bool(u.get("must_change"))
            return redirect("/settings?pw=1" if session["must_change"] else nxt)
        return _login_page("Incorrect username or password.", nxt), 401

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect("/login")

    # ------------------------------------------------------------------ account / users
    def _account_cards():
        """Change-password card (any user) + user-management card (admin only)."""
        auth_on = config.auth_enabled()
        pw_card = ""
        if auth_on:
            must = bool(session.get("must_change"))
            banner = ("<div class='alert warn'>🔒 <div><b>Set a new password to continue.</b> You're using a "
                      "temporary password.</div></div>" if must else "")
            pw_card = f"""<section class="card pad" id=account>
 <h3 class=t>Your password</h3>{banner}
 <div class=kv2><span class=muted>Signed in as</span> <b>{esc(session.get('user',''))}</b>
  <span class="tag {'ok' if session.get('role')=='admin' else 'warn'}">{esc(session.get('role','user'))}</span></div>
 <label class=flbl>Current password<input class=field id=cur type=password autocomplete=current-password></label>
 <label class=flbl>New password<input class=field id=np type=password autocomplete=new-password></label>
 <label class=flbl>Confirm new password<input class=field id=np2 type=password autocomplete=new-password></label>
 <div class=row style="margin-top:14px"><button class=btn id=pwsave type=button>Update password</button></div>
 <div class=msg id=pwmsg></div>
</section>"""
        um_card = ""
        if auth_on and is_admin():
            rows = "".join(
                f"<tr><td><b>{esc(u['user'])}</b>{' <span class=muted>(you)</span>' if u['user']==session.get('user') else ''}</td>"
                f"<td><span class='tag {'ok' if u.get('role')=='admin' else 'warn'}'>{esc(u.get('role','user'))}</span></td>"
                f"<td>{'⚠ temp password' if u.get('must_change') else '✓'}</td>"
                f"<td style='text-align:right'>" +
                (f"<button class='btn danger sm' data-deluser='{esc(u['user'])}'>Remove</button>"
                 if u['user'] != session.get('user') else "") +
                "</td></tr>"
                for u in config.users())
            um_card = f"""<section class="card pad">
 <h3 class=t>Users <span class=sub>admin only</span></h3>
 <div class=nwrap><table class=etable><thead><tr><th>Username</th><th>Role</th><th>Status</th><th></th></tr></thead>
  <tbody id=utbody>{rows}</tbody></table></div>
 <h4 style="margin:16px 0 4px;font-size:14px">Add a user</h4>
 <div class=grid3>
  <label class=flbl>Username<input class=field id=nu autocomplete=off></label>
  <label class=flbl>Password<input class=field id=nup type=password autocomplete=new-password></label>
  <label class=flbl>Role<select class=field id=nur><option value=user>user — run scans &amp; reports</option>
   <option value=admin>admin — full access, manage users</option></select></label>
 </div>
 <div class=row style="margin-top:8px"><button class=btn id=adduser type=button>Create user</button></div>
 <p class=muted style="font-size:12.5px;margin-top:6px">New users get a one-time password and must set their own on first login.</p>
 <div class=msg id=umsg></div>
</section>"""
        return pw_card, um_card

    ACCOUNT_CSS = """<style>
.kv2{display:flex;align-items:center;gap:8px;margin-bottom:12px;font-size:14px}
.flbl{display:block;font-weight:600;font-size:13px;color:var(--ink2);margin-top:12px}
.flbl .field{margin-top:5px}
.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}
@media(max-width:720px){.grid3{grid-template-columns:1fr}}
.btn.sm{padding:5px 10px;font-size:12.5px}
select.field{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--surface);color:var(--ink);font:inherit}
</style>"""

    ACCOUNT_JS = """
function pm(el,t,ok){el.textContent=t;el.style.color=ok?'var(--ok-ink)':'var(--crit-ink)'}
const _pwsave=document.getElementById('pwsave');
if(_pwsave)_pwsave.onclick=async()=>{const m=document.getElementById('pwmsg');
 const cur=document.getElementById('cur').value,np=document.getElementById('np').value,np2=document.getElementById('np2').value;
 if(np.length<6){pm(m,'New password must be at least 6 characters.',false);return}
 if(np!==np2){pm(m,'New passwords do not match.',false);return}
 pm(m,'Working…',true);
 const r=await fetch('/api/password',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
  body:JSON.stringify({current:cur,password:np,confirm:np2})});
 const j=await r.json().catch(()=>({error:'HTTP '+r.status}));
 pm(m,j.message||j.error||'',r.ok); if(r.ok)setTimeout(()=>location.href='/scan',800)};
const _adduser=document.getElementById('adduser');
if(_adduser)_adduser.onclick=async()=>{const m=document.getElementById('umsg');
 const u=document.getElementById('nu').value.trim(),p=document.getElementById('nup').value,role=document.getElementById('nur').value;
 if(!u){pm(m,'Enter a username.',false);return} if(p.length<6){pm(m,'Password must be at least 6 characters.',false);return}
 pm(m,'Working…',true);
 const r=await fetch('/api/users',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
  body:JSON.stringify({username:u,password:p,role:role})});
 const j=await r.json().catch(()=>({error:'HTTP '+r.status})); pm(m,j.message||j.error||'',r.ok);
 if(r.ok)setTimeout(()=>location.reload(),700)};
document.addEventListener('click',async e=>{const b=e.target.closest('[data-deluser]');if(!b)return;
 if(!confirm('Remove user '+b.dataset.deluser+'?'))return;
 const r=await fetch('/api/users/delete',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
  body:JSON.stringify({username:b.dataset.deluser})});
 if(r.ok)location.reload();else{const j=await r.json().catch(()=>({}));alert(j.error||'Could not remove user.')}});
"""

    # ------------------------------------------------------------------ settings
    @app.get("/settings")
    def settings():
        key, source = nvd.api_key or "", nvd.key_source
        src_text = {"saved": "saved in the config file", "environment": "NVD_API_KEY environment variable",
                    "flag": "--api-key command-line option", "": "not set"}.get(source, source)
        env_note = ""
        if os.environ.get("NVD_API_KEY"):
            env_note = ("<div class='alert warn'>ℹ <div>The <code>NVD_API_KEY</code> environment variable is set and "
                        "takes priority at startup. A key you save here is used immediately, but remove that variable "
                        "from your shell profile to manage the key only here.</div></div>")
        installed = "".join(
            f"<li>{('<span class=\"tag ok\">✓</span>' if path else '<span class=\"tag warn\">—</span>')} "
            f"<b>{esc(name)}</b> <span style='color:var(--muted)'>{esc(path or 'not installed')}</span></li>"
            for name, path in ((n, tools.get(n)) for n in scanner.ENGINES))
        pw_card, um_card = _account_cards()
        admin = is_admin()
        # Only admins can edit the global NVD key; users see it read-only.
        key_edit = (f"""
 <label for=k style="font-weight:600;font-size:14px">Add or replace the key</label>
 <input class=field id=k type=password autocomplete=off placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" style="margin:6px 0 10px">
 <label class=opt style="margin-top:0"><input type=checkbox id=show> Show key</label>
 <div class=row style="margin-top:14px"><button class=btn id=save type=button>Test and save</button>
  <button class="btn ghost" id=test type=button>Test current key</button>
  <button class="btn danger" id=del type=button {'disabled' if source != 'saved' else ''}>Remove saved key</button></div>
 <div class=msg id=msg></div>""" if admin else
                    "<p class=muted style='font-size:13px;color:var(--muted)'>Only an admin can change the NVD API key.</p>")
        body = f"""{ACCOUNT_CSS}{EXTRA_CSS}
<div class=cols>
<section class="card pad">
 <h3 class=t>NVD API key</h3>{env_note if admin else ''}
 <dl class=kv><dt>Status</dt><dd>{'<span class="tag ok">✓ Active</span>' if key else '<span class="tag warn">Not set (slow mode)</span>'}</dd>
 <dt>Current key</dt><dd><code>{esc(config.mask(key)) or '-'}</code></dd>
 <dt>Source</dt><dd>{esc(src_text)}</dd>
 <dt>Saved in</dt><dd><code>{esc(str(config.config_path()))}</code> (owner-only)</dd>
 <dt>Speed</dt><dd>{'about 50 NVD requests / 30 s' if key else '5 NVD requests / 30 s'}</dd></dl>{key_edit}
</section>
<aside class="card pad"><h3 class=t>Getting a key</h3>
 <ol class=steps><li>Open <a href="https://nvd.nist.gov/developers/request-an-api-key" target=_blank rel=noopener>nvd.nist.gov/developers/request-an-api-key</a>.</li>
 <li>Enter your organisation and email, accept the terms.</li>
 <li>Open the activation link; the key is shown once, so copy it.</li>
 <li>Paste it here and press <b>Test and save</b>.</li></ol>
 <h3 class=t style="margin-top:18px">Scanners detected</h3><ul class=jobs style="gap:6px">{installed}</ul>
 <p style="color:var(--muted);font-size:12.5px;margin-top:8px">Install more with
 <code>sudo apt install nmap rustscan masscan naabu nuclei</code> (names vary by distro).</p>
</aside></div>
{pw_card}
{um_card}"""
        script = token_js() + """
const k=document.getElementById('k'),msg=document.getElementById('msg');
if(k){
 document.getElementById('show').onchange=e=>{k.type=e.target.checked?'text':'password'};
 async function call(url,data){msg.textContent='Working…';
  const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},body:JSON.stringify(data||{})});
  const j=await r.json().catch(()=>({error:'HTTP '+r.status}));msg.textContent=j.message||j.error||'';
  if(r.ok&&j.reload)setTimeout(()=>location.reload(),900)}
 document.getElementById('save').onclick=()=>call('/api/key',{key:k.value.trim()});
 document.getElementById('test').onclick=()=>call('/api/key/test',{});
 document.getElementById('del').onclick=()=>{if(confirm('Remove the saved NVD API key?'))call('/api/key/delete',{})};
}
if(location.search.indexOf('pw=1')>=0){const a=document.getElementById('account');if(a)a.scrollIntoView();}
""" + ACCOUNT_JS
        return page("Settings", body, nav_active="settings",
                    subtitle="Your account, users, and the NVD API key.", script=script)

    # ------------------------------------------------------------------ key API
    def describe_ping(code):
        if code == 200:
            return True, "NVD accepted the key."
        if code in (401, 403, 404):
            return False, f"NVD rejected the key (HTTP {code}). Check it is copied completely and activated."
        return False, f"NVD answered HTTP {code}. Try again in a minute."

    @app.post("/api/key")
    def save_key():
        check_csrf()
        require_admin()
        key = ((request.get_json(silent=True) or {}).get("key") or "").strip()
        if not config.valid_key_format(key):
            return jsonify(error="That does not look like an NVD API key (expected 8-4-4-4-12 letters and digits)."), 400
        try:
            ok, text = describe_ping(nvd.ping(key))
        except Exception as e:
            return jsonify(error=f"Could not reach NVD to test the key: {e}"), 502
        if not ok:
            return jsonify(error=text), 400
        config.save_key(key)
        nvd.set_api_key(key)
        nvd.key_source = "saved"
        return jsonify(message="✓ " + text + " Saved and active now.", reload=True)

    @app.post("/api/key/test")
    def test_key():
        check_csrf()
        require_admin()
        if not nvd.api_key:
            return jsonify(error="No key is active. Paste one and press Test and save."), 400
        try:
            ok, text = describe_ping(nvd.ping())
        except Exception as e:
            return jsonify(error=f"Could not reach NVD: {e}"), 502
        return (jsonify(message="✓ " + text) if ok else (jsonify(error=text), 400))

    @app.post("/api/key/delete")
    def delete_key():
        check_csrf()
        require_admin()
        config.remove_key()
        key, source = config.resolve_key()
        nvd.set_api_key(key)
        nvd.key_source = source
        extra = " The NVD_API_KEY environment variable is still active." if source == "environment" else ""
        return jsonify(message="Saved key removed." + extra, reload=True)

    # ------------------------------------------------------------------ account API
    @app.post("/api/password")
    def change_password():
        check_csrf()
        if not config.auth_enabled() or not session.get("user"):
            return jsonify(error="Not signed in."), 401
        d = request.get_json(silent=True) or {}
        current = d.get("current") or ""
        new = d.get("password") or ""
        confirm = d.get("confirm") or ""
        me = session["user"]
        if not config.verify_user(me, current):
            return jsonify(error="Current password is incorrect."), 400
        if len(new) < 6:
            return jsonify(error="New password must be at least 6 characters."), 400
        if new != confirm:
            return jsonify(error="New passwords do not match."), 400
        if new == current:
            return jsonify(error="New password must be different from the current one."), 400
        config.set_password(me, new, must_change=False)
        session["must_change"] = False
        return jsonify(message="✓ Password updated.", reload=True)

    @app.post("/api/users")
    def create_user():
        check_csrf()
        require_admin()
        d = request.get_json(silent=True) or {}
        username = (d.get("username") or "").strip()
        password = d.get("password") or ""
        role = d.get("role") if d.get("role") in config.ROLES else "user"
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,32}", username):
            return jsonify(error="Username must be 2-32 chars (letters, digits, . _ -)."), 400
        if len(password) < 6:
            return jsonify(error="Password must be at least 6 characters."), 400
        existed = config.get_user(username) is not None
        # New users get a temporary password and must set their own on first login.
        config.add_user(username, password, role=role, must_change=True)
        verb = "updated" if existed else "created"
        return jsonify(message=f"✓ User '{username}' {verb} as {role}. They set their own password on first login.",
                       reload=True)

    @app.post("/api/users/delete")
    def remove_user():
        check_csrf()
        require_admin()
        d = request.get_json(silent=True) or {}
        username = (d.get("username") or "").strip()
        if username == session.get("user"):
            return jsonify(error="You cannot delete the account you are signed in with."), 400
        admins = [u for u in config.users() if u.get("role") == "admin"]
        target = config.get_user(username)
        if target and target.get("role") == "admin" and len(admins) <= 1:
            return jsonify(error="Cannot remove the last admin."), 400
        if not config.delete_user(username):
            return jsonify(error="No such user."), 404
        return jsonify(message=f"User '{username}' removed.", reload=True)

    # ------------------------------------------------------------------ job helpers
    def new_job(kind, name, total=0, message=""):
        jid = uuid.uuid4().hex[:12]
        seq["n"] += 1
        jobs[jid] = {"state": "queued", "kind": kind, "name": name, "done": 0, "total": total,
                     "created": datetime.now().strftime("%Y-%m-%d %H:%M"), "message": message,
                     "tail": "", "stop": False, "seq": seq["n"]}
        return jid, jobs[jid]

    def correlate_into(job, services, fmt, name, wildcard):
        def prog(i, n, s):
            job["done"] = i - 1
            slow = "" if nvd.api_key else "\nNo API key: each new product takes about 6 seconds."
            job["message"] = f"Checking {i} of {n}: {s.host}:{s.port} {s.product} {s.version}".rstrip() + slow
        job.update(state="running", total=len(services), done=0,
                   message=f"Matching {len(services)} service(s) against NVD…")
        with lock:
            findings, summary = Correlator(nvd, exploits, include_wildcard=wildcard).correlate(services, progress=prog)
        job.update(state="done", done=len(services), findings=findings, summary=summary,
                   meta=report.meta_for(name, fmt, exploits), message="Done")

    # ------------------------------------------------------------------ live scan
    @app.post("/scan/run")
    def scan_run():
        check_csrf()
        if not request.form.get("authorized"):
            return jsonify(error="Please confirm you are authorised to scan these targets."), 400
        engine = request.form.get("engine", "")
        if engine not in scanner.ENGINES or not tools.get(engine):
            return jsonify(error="That scanner is not available."), 400
        targets, bad = scanner.parse_targets(request.form.get("targets", ""))
        if not targets:
            return jsonify(error="No valid targets. Enter IPs, CIDR ranges or hostnames."), 400
        if bad:
            return jsonify(error=f"These targets are not valid: {', '.join(bad[:5])}"), 400
        profile = request.form.get("profile", "standard")
        ports = request.form.get("ports", "").strip()
        if ports and not scanner.valid_ports(ports):
            return jsonify(error="Invalid port list. Use forms like 80,443,8000-8100."), 400
        flags = [f for f in request.form.getlist("flag") if f in ("-Pn", "-sS", "--open")]
        wildcard = bool(request.form.get("wildcard"))
        name = f"{engine}: {', '.join(targets)[:50]}"
        jid, job = new_job("scan", name, message="Queued…")

        def run():
            try:
                def on_phase(t):
                    job["state"] = "scanning"
                    job["message"] = t

                def on_line(ln):
                    job["tail"] = (job["tail"] + "\n" + ln).strip()[-1500:]

                fmt, xml = scanner.run_scan(engine, targets, tools=tools, profile=profile, ports=ports,
                                            extra_flags=flags, on_phase=on_phase, on_line=on_line,
                                            timeout=3600, stop=lambda: job["stop"])
                job["xml"] = xml
                parsed_fmt, services = parse_file(xml)
                if not services:
                    job.update(state="error",
                               message="The scan ran but found no open services with a detectable version. "
                                       "Try a wider port range, add -Pn, or check you can reach the targets.")
                    return
                correlate_into(job, services, parsed_fmt, name, wildcard)
            except scanner.ScanError as e:
                job.update(state="error", message=str(e))
            except Exception as e:
                job.update(state="error", message=f"Unexpected error: {e}")

        threading.Thread(target=run, daemon=True).start()
        return jsonify(job=jid)

    @app.post("/scan/<jid>/stop")
    def scan_stop(jid):
        check_csrf()
        j = jobs.get(jid)
        if not j:
            abort(404)
        j["stop"] = True
        return jsonify(ok=True)

    # ------------------------------------------------------------------ upload
    @app.post("/upload/run")
    def upload_run():
        check_csrf()
        up = request.files.get("file")
        if not up or not up.filename:
            return jsonify(error="No file uploaded"), 400
        data = up.read()
        try:
            fmt, services = parse_file(data)
        except Exception as e:
            return jsonify(error=f"Could not read this file as XML: {e}"), 400
        if not services:
            return jsonify(error=f"Read the {fmt} XML but found no open services with software details."), 400
        wildcard = bool(request.form.get("wildcard"))
        jid, job = new_job("upload", up.filename, total=len(services),
                           message=f"Found {len(services)} service(s). Starting…")

        def run():
            try:
                correlate_into(job, services, fmt, up.filename, wildcard)
            except Exception as e:
                job.update(state="error", message=str(e))

        threading.Thread(target=run, daemon=True).start()
        return jsonify(job=jid)

    # ------------------------------------------------------------------ TLS scan
    @app.post("/tls/run")
    def tls_run():
        check_csrf()
        if not request.form.get("authorized"):
            return jsonify(error="Please confirm you are authorised to scan these targets."), 400
        engine = request.form.get("engine", "")
        if engine not in ("sslscan", "testssl") or not tls_tools.get(engine):
            return jsonify(error="That SSL/TLS scanner is not available."), 400
        ports = request.form.get("ports", "443").strip() or "443"
        text = request.form.get("targets", "")
        up = request.files.get("file")
        if up and up.filename:
            text += "\n" + up.read().decode("utf-8", "replace")
        endpoints, bad = tlsscan.parse_endpoints(text, ports)
        if not endpoints:
            return jsonify(error="No valid endpoints. Use host, host:port, ip:port or a CIDR range."), 400
        name = f"{engine}: {len(endpoints)} endpoint(s)"
        skipped = f" ({len(bad)} line(s) skipped)" if bad else ""
        jid, job = new_job("tls", name, total=len(endpoints),
                           message=f"Scanning {len(endpoints)} endpoint(s) with {engine}{skipped}…")
        job["tls"] = True
        per_timeout = 120 if engine == "sslscan" else 600
        workers = 8 if engine == "sslscan" else 4

        def run():
            try:
                job["state"] = "scanning"

                def on_progress(done, total, ep):
                    job["done"] = done
                    job["message"] = f"Scanned {done} of {total}: {ep.target}"
                    if ep.error:
                        job["tail"] = (job["tail"] + "\n" + f"{ep.target}: {ep.error}").strip()[-1500:]

                findings, summaries, raws = tlsscan.run_tls_scan(
                    engine, endpoints, tools=tls_tools, on_progress=on_progress,
                    timeout=per_timeout, workers=workers, stop=lambda: job["stop"])
                job.update(state="done", findings=findings, summaries=summaries,
                           meta=tlsreport.meta_for(engine, len(summaries)), message="Done")
            except scanner.ScanError as e:
                job.update(state="error", message=str(e))
            except Exception as e:
                job.update(state="error", message=f"Unexpected error: {e}")

        threading.Thread(target=run, daemon=True).start()
        return jsonify(job=jid)

    @app.post("/tls/extract")
    def tls_extract():
        check_csrf()
        up = request.files.get("file")
        if not up or not up.filename:
            return jsonify(error="No file uploaded"), 400
        data = up.read()
        try:
            fmt, services = parse_file(data)
        except Exception as e:
            return jsonify(error=f"Could not read this file as XML: {e}"), 400
        endpoints = tlsscan.tls_endpoints_from_services(services)
        if not endpoints:
            return jsonify(error=f"Read the {fmt} file but found no SSL/TLS services in it.",
                           format=fmt, endpoints=[]), 200
        return jsonify(format=fmt, count=len(endpoints), endpoints=endpoints)

    @app.post("/job/<jid>/stop")
    def job_stop(jid):
        check_csrf()
        j = jobs.get(jid)
        if not j:
            abort(404)
        j["stop"] = True
        return jsonify(ok=True)

    @app.post("/job/<jid>/delete")
    def job_delete(jid):
        check_csrf()
        j = jobs.pop(jid, None)
        if j:
            j["stop"] = True          # ask any running scan to stop
        return jsonify(ok=True)

    # ------------------------------------------------------------------ status + reports
    def get_job(jid):
        job = jobs.get(jid)
        if not job:
            abort(404)
        return job

    @app.get("/job/<jid>")
    def status(jid):
        j = get_job(jid)
        return jsonify({k: j.get(k) for k in ("state", "kind", "done", "total", "message", "tail")})

    @app.get("/jobs/active/<kind>")
    def jobs_active(kind):
        """Most recent job of a kind, so a page can re-attach after you navigate away."""
        cand = [(jid, j) for jid, j in jobs.items() if j.get("kind") == kind]
        if not cand:
            return jsonify({})
        jid, j = max(cand, key=lambda kv: kv[1].get("seq", 0))
        return jsonify({"job": jid, "state": j["state"], "message": j.get("message", ""),
                        "done": j.get("done", 0), "total": j.get("total", 0), "tail": j.get("tail", "")})

    @app.get("/report/<jid>")
    def rep(jid):
        j = get_job(jid)
        if j["state"] != "done":
            return page("Report not ready", f"<div class='card pad'>This job is {esc(j['state'])}: {esc(j['message'])}</div>")
        dl = (f"<a class='btn ghost' href='/report/{jid}.csv'>⬇ CSV</a>"
              f"<a class='btn ghost' href='/report/{jid}.json'>⬇ JSON</a>"
              f"<a class='btn ghost' href='/report/{jid}.html'>⬇ HTML</a>")
        if j.get("tls"):
            links = f"<div class=row style='margin-top:14px'>{dl}</div>"
            return tlsreport.to_html(j["findings"], j["summaries"], j["meta"], nav=True, extra_links=links)
        if j.get("nuclei"):
            links = f"<div class=row style='margin-top:14px'>{dl}</div>"
            return nuclei.to_html(j["nuclei_findings"], j["services"], j["meta"], nav=True, extra_links=links)
        if j.get("xml"):
            dl += f"<a class='btn ghost' href='/report/{jid}.xml'>⬇ Scan XML</a>"
        inv = f"<a class='btn' href='/report/{jid}/inventory'>▦ Hosts &amp; services</a>"
        exp = f"<a class='btn' href='/exploit'>⚡ Metasploit workbench</a>"
        links = f"<div class=row style='margin-top:14px'>{inv}{exp}{dl}</div>"
        return report.to_html(j["findings"], j["summary"], j["meta"], nav=True, extra_links=links)

    @app.get("/report/<jid>/inventory")
    def rep_inventory(jid):
        j = get_job(jid)
        if j["state"] != "done" or j.get("tls"):
            return page("Not available", "<div class='card pad'>No service inventory for this job.</div>")
        back = f"<div class=row style='margin-top:14px'><a class='btn ghost' href='/report/{jid}'>← Back to report</a></div>"
        return report.inventory_html(j["summary"], j["meta"], nav=True, extra_links=back)

    def download(jid, ext, mimetype, body):
        return Response(body, mimetype=mimetype,
                        headers={"Content-Disposition": f"attachment; filename=reddragon_{jid}.{ext}"})

    @app.get("/report/<jid>.json")
    def rep_json(jid):
        j = get_job(jid)
        if j.get("tls"):
            return download(jid, "json", "application/json", tlsreport.to_json(j["findings"], j["summaries"], j["meta"]))
        if j.get("nuclei"):
            return download(jid, "json", "application/json", nuclei.to_json(j["nuclei_findings"], j["services"], j["meta"]))
        return download(jid, "json", "application/json", report.to_json(j["findings"], j["summary"], j["meta"]))

    @app.get("/report/<jid>.csv")
    def rep_csv(jid):
        j = get_job(jid)
        if j.get("tls"):
            return download(jid, "csv", "text/csv", tlsreport.to_csv(j["findings"]))
        if j.get("nuclei"):
            return download(jid, "csv", "text/csv", nuclei.to_csv(j["nuclei_findings"]))
        return download(jid, "csv", "text/csv", report.to_csv(j["findings"]))

    @app.get("/report/<jid>.html")
    def rep_html(jid):
        j = get_job(jid)
        if j.get("tls"):
            return download(jid, "html", "text/html", tlsreport.to_html(j["findings"], j["summaries"], j["meta"]))
        if j.get("nuclei"):
            return download(jid, "html", "text/html", nuclei.to_html(j["nuclei_findings"], j["services"], j["meta"]))
        return download(jid, "html", "text/html", report.to_html(j["findings"], j["summary"], j["meta"]))

    @app.get("/report/<jid>.xml")
    def rep_xml(jid):
        j = get_job(jid)
        if not j.get("xml"):
            abort(404)
        return download(jid, "xml", "application/xml", j["xml"])

    # ------------------------------------------------------------------ Metasploit exploit workbench
    EXPLOIT_CSS = """<style>
.xcard{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:12px}
.xcard .head{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:10px}
.xcard .meta{display:flex;flex-wrap:wrap;gap:8px;font-size:13px;color:var(--ink2)}
.xcard .meta b{color:var(--ink)}
.xcard .mod{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;background:var(--surface2);padding:4px 8px;border-radius:6px;word-break:break-all}
.xcard .opts{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:12px 0}
.xcard .opts label{font-size:12px;font-weight:700;color:var(--muted);display:block;margin-bottom:4px}
.xcard .opts input,.xcard .opts select{width:100%;padding:8px 10px;border-radius:8px;border:1px solid var(--line);background:var(--surface2);color:var(--ink);box-sizing:border-box}
.xcard .actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.xcard .out{margin-top:10px;font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace;background:#0b1020;color:#c9d4ff;border-radius:10px;padding:10px 12px;max-height:240px;overflow:auto;white-space:pre-wrap;display:none}
.tag-msf{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.tag-msf.ex{background:var(--crit-bg);color:var(--crit-ink)}
.tag-msf.ax{background:var(--med-bg);color:var(--med-ink)}
.tag-msf.chk{background:var(--ok-bg);color:var(--ok-ink)}
.filterbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:14px}
.filterbar input[type=search]{flex:1;min-width:180px;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--surface2);color:var(--ink)}
.empty{color:var(--muted);padding:28px;text-align:center}
.rc{font-size:12px;color:var(--muted);margin-top:6px}
</style>"""

    def _exploitable_rows(findings):
        """Only findings that are exact/range matched AND have an MSF exploit or aux module."""
        rows = []
        for f in findings or []:
            if getattr(f, "match_type", "") not in ("exact", "range"):
                continue
            mods = list(getattr(f, "msf_modules", None) or [])
            aux = list(getattr(f, "msf_aux_modules", None) or [])
            if not mods and not aux:
                continue
            rows.append((f, mods, aux))
        return rows

    def _job_options_html():
        opts = []
        for jid, j in sorted(jobs.items(), key=lambda kv: kv[1].get("created", ""), reverse=True):
            if j.get("state") != "done" or j.get("tls"):
                continue
            findings = j.get("findings") or []
            n = sum(1 for f, m, a in _exploitable_rows(findings))
            if n == 0:
                continue
            label = f"{j.get('name', jid)} ({n} module hits)"
            opts.append(f"<option value='{esc(jid)}'>{esc(label)}</option>")
        return "".join(opts) or "<option value=''>No finished CVE jobs with MSF modules yet</option>"

    @app.get("/exploit")
    def exploit_page():
        exploit_state = ("<span class='tag-msf ex'>exploitation enabled</span>" if allow_exploit
                         else "<span class='tag-msf' style='background:var(--surface2)'>check-only — exploitation disabled</span>")
        gate_note = ("" if allow_exploit else
                     " Live <b>Exploit</b> is disabled; restart with <code>--allow-exploit</code> to enable it. "
                     "<b>Check</b> always works.")
        body = f"""{EXTRA_CSS}{EXPLOIT_CSS}
<section class="card pad">
 <div class="alert warn">⚠ <div>Only modules linked to <b>exact / range</b> version matches appear here.
 Target, RPORT and CVE are pre-filled from the scan. Run Check / Exploit only against systems you are authorised to test.{gate_note}</div></div>
 <div class=filterbar>
  <label style="font-size:13px;font-weight:700">Job</label>
  <select id=job style="min-width:260px;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--surface2);color:var(--ink)">
   {_job_options_html()}
  </select>
  <input type=search id=q placeholder="Filter by host, CVE, module…">
  <label style="font-size:13px"><input type=checkbox id=onlyex checked> exploits only</label>
  <span style="margin-left:auto">{exploit_state}</span>
 </div>
 <label class=opt style="margin:6px 0 2px"><input type=checkbox id=authz>
  <span><b>I am authorised to test these targets.</b> Required before running Check or Exploit.</span></label>
 <div id=list class=empty>Select a finished scan job above.</div>
</section>
"""
        script = token_js() + f"const LHOST_DEFAULT={_primary_ip()!r};const ALLOW_EXPLOIT={str(bool(allow_exploit)).lower()};" + r"""
const list=document.getElementById('list'), job=document.getElementById('job'), q=document.getElementById('q'),
 onlyex=document.getElementById('onlyex'), authz=document.getElementById('authz');
let cache=null;

function rowHtml(item){
  const f=item.finding, mods=item.modules||[], aux=item.aux||[];
  const all=[...mods.map(m=>({...m,_kind:'exploit'})), ...aux.map(m=>({...m,_kind:'aux'}))];
  if(!all.length) return '';
  return all.map((m,i)=>{
    const id=`c${f.cve_id.replace(/[^A-Za-z0-9]/g,'')}_${i}_${(m.module||'').replace(/[^A-Za-z0-9]/g,'').slice(-12)}`;
    const kind=m._kind==='exploit'?'<span class="tag-msf ex">exploit</span>':'<span class="tag-msf ax">auxiliary</span>';
    const chk=m.check?'<span class="tag-msf chk">has check</span>':'';
    const rport=m.rport!=null&&m.rport!==''?m.rport:(f.port||'');
    const targets=(m.targets&&m.targets.length)?m.targets.map((t,ti)=>`<option value="${ti}">${esc(t)}</option>`).join(''):'<option value="0">0</option>';
    const desc=m.description?`<p style="color:var(--ink2);font-size:13.5px;margin:6px 0 0">${esc(m.description).slice(0,420)}</p>`:'';
    return `<article class=xcard data-q="${esc((f.host+' '+f.port+' '+f.cve_id+' '+(m.module||'')+' '+(m.name||'')+' '+f.product).toLowerCase())}" data-kind="${m._kind}">
<div class=head>
 <div>
  <div class=mod>${esc(m.module||'')}</div>
  <div style="margin-top:4px;font-weight:700">${esc(m.name||m.module||'')}</div>
  ${desc}
 </div>
 <div>${kind} ${chk} <span class="tag-msf" style="background:var(--surface2)">${esc(m.rank||'')}</span></div>
</div>
<div class=meta>
 <span><b>Host</b> ${esc(f.host)}</span>
 <span><b>Port</b> ${esc(String(f.port))}/${esc(f.protocol||'tcp')}</span>
 <span><b>Product</b> ${esc(f.product)} ${esc(f.version||'')}</span>
 <span><b>CVE</b> ${esc(f.cve_id)}</span>
 <span><b>Match</b> ${esc(f.match_type)} ${esc(f.match_detail||'')}</span>
</div>
<div class=opts>
 <div><label>RHOSTS</label><input id="${id}_rhost" value="${esc(f.host)}"></div>
 <div><label>RPORT</label><input id="${id}_rport" value="${esc(String(rport))}"></div>
 <div><label>TARGET</label><select id="${id}_target">${targets}</select></div>
 <div><label>PAYLOAD (optional)</label><input id="${id}_payload" placeholder="leave blank for module default"></div>
 <div><label>LHOST (reverse payloads)</label><input id="${id}_lhost" value="${esc(LHOST_DEFAULT)}"></div>
</div>
<div class=actions>
 <button class="btn" type=button data-act=check data-id="${id}" data-mod="${esc(m.module||'')}" ${m.check?'':'disabled title=Module has no check method'}>Run check</button>
 <button class="btn" type=button data-act=run data-id="${id}" data-mod="${esc(m.module||'')}" data-kind="${m._kind}">${m._kind==='exploit'?'Exploit':'Run auxiliary'}</button>
 <button class="btn ghost" type=button data-act=rc data-id="${id}" data-mod="${esc(m.module||'')}">Copy resource script</button>
</div>
<div class=rc id="${id}_rc"></div>
<pre class=out id="${id}_out"></pre>
</article>`;
  }).join('');
}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

async function loadJob(){
  const id=job.value;
  list.innerHTML='<div class=empty>Loading…</div>';
  cache=null;
  if(!id){list.innerHTML='<div class=empty>No finished job with MSF modules.</div>';return}
  const r=await fetch('/exploit/data/'+id);
  if(!r.ok){list.innerHTML='<div class=empty>Could not load job.</div>';return}
  cache=await r.json();
  render();
}
function render(){
  if(!cache){return}
  const qq=(q.value||'').trim().toLowerCase();
  const only=onlyex.checked;
  let html='';
  for(const item of cache.items){
    const mods=only?item.modules:(item.modules||[]).concat([]);
    const aux=only?[]:(item.aux||[]);
    const probe={finding:item.finding,modules:mods,aux:aux};
    const block=rowHtml(probe);
    if(!block) continue;
    if(qq){
      const tmp=document.createElement('div');tmp.innerHTML=block;
      const keep=[...tmp.children].filter(el=>(el.dataset.q||'').includes(qq));
      if(!keep.length) continue;
      html+=keep.map(el=>el.outerHTML).join('');
    } else html+=block;
  }
  list.innerHTML=html||'<div class=empty>No matching modules for this filter.</div>';
}
job.onchange=loadJob; q.oninput=render; onlyex.onchange=render;
if(job.value) loadJob();

document.addEventListener('click', async e=>{
  const btn=e.target.closest('[data-act]'); if(!btn) return;
  const id=btn.dataset.id, mod=btn.dataset.mod, act=btn.dataset.act, kind=btn.dataset.kind||'exploit';
  const rhost=document.getElementById(id+'_rhost').value.trim();
  const rport=document.getElementById(id+'_rport').value.trim();
  const target=document.getElementById(id+'_target').value;
  const payload=document.getElementById(id+'_payload').value.trim();
  const lhost=document.getElementById(id+'_lhost').value.trim();
  const out=document.getElementById(id+'_out');
  const rcEl=document.getElementById(id+'_rc');
  if(act==='rc'){
    const lines=['use '+mod, 'set RHOSTS '+rhost, 'set RPORT '+rport, 'set TARGET '+target];
    if(payload) lines.push('set PAYLOAD '+payload);
    if(lhost) lines.push('set LHOST '+lhost);
    lines.push('check','# run  (uncomment to execute)');
    const text=lines.join('\\n');
    rcEl.textContent=text;
    try{await navigator.clipboard.writeText(text); rcEl.textContent=text+'\\n\\n(copied)';}catch(_){}
    return;
  }
  if(!authz.checked){ out.style.display='block'; out.textContent='Tick "I am authorised to test these targets" first.'; return; }
  if(act==='run' && !ALLOW_EXPLOIT){ out.style.display='block';
    out.textContent='Live Exploit is disabled. Restart the server with --allow-exploit, or use Run check.'; return; }
  out.style.display='block'; out.textContent=act==='run'?'Launching module via msfconsole…':'Starting msfconsole check…';
  btn.disabled=true;
  try{
    const r=await fetch('/exploit/run',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
      body:JSON.stringify({module:mod, action:act, kind:kind, rhost:rhost, rport:rport, target:target, payload:payload, lhost:lhost, authorized:true})});
    const j=await r.json();
    out.textContent=(j.output||j.error||JSON.stringify(j));
  }catch(err){ out.textContent=String(err); }
  btn.disabled=false;
});
"""
        return page("Metasploit workbench", body, nav_active="exploit",
                    subtitle="Exact-version matches only — pre-filled RHOSTS / RPORT from the scan, then Check or Exploit.",
                    script=script)

    @app.get("/exploit/data/<jid>")
    def exploit_data(jid):
        j = get_job(jid)
        if j.get("state") != "done" or j.get("tls"):
            return jsonify(error="Job not ready"), 400
        items = []
        for f, mods, aux in _exploitable_rows(j.get("findings") or []):
            items.append({
                "finding": {
                    "host": f.host, "port": f.port, "protocol": f.protocol,
                    "product": f.product, "version": f.version, "raw_version": f.raw_version,
                    "cve_id": f.cve_id, "match_type": f.match_type, "match_detail": f.match_detail,
                    "risk": f.risk, "title": f.title,
                },
                "modules": mods,
                "aux": aux,
            })
        return jsonify(job=jid, name=j.get("name"), items=items)

    @app.post("/exploit/run")
    def exploit_run():
        check_csrf()
        data = request.get_json(silent=True) or {}
        module = (data.get("module") or "").strip()
        action = (data.get("action") or "check").strip().lower()
        rhost = (data.get("rhost") or "").strip()
        rport = str(data.get("rport") or "").strip()
        target = str(data.get("target") or "0").strip()
        payload = (data.get("payload") or "").strip()
        lhost = (data.get("lhost") or "").strip()
        if action not in ("check", "run"):
            return jsonify(error="action must be check or run"), 400
        # Both Check and Exploit are active against the target: require explicit authorisation.
        if not data.get("authorized"):
            return jsonify(error="You must confirm authorisation to test these targets."), 403
        # Launching a module can open a session; keep it off unless the operator opted in,
        # and only from the local machine (so an exposed UI can't fire exploits).
        if action == "run":
            if not allow_exploit:
                return jsonify(error="Live exploitation is disabled. Restart with --allow-exploit to enable it."), 403
            if not _is_loopback(request.remote_addr):
                return jsonify(error="Live exploitation is only allowed from the local machine "
                                     "(use an SSH tunnel, not a public bind)."), 403
        # Strict validation: every value below is written into an msfconsole resource script,
        # where a stray newline would inject extra console commands. Reject anything unusual.
        if not module or not re.match(r"^(exploit|auxiliary|post)/[A-Za-z0-9_/\-]+$", module):
            return jsonify(error="Invalid module path"), 400
        if not rhost or not re.match(r"^[A-Za-z0-9][A-Za-z0-9.:_\-]{0,64}$", rhost):
            return jsonify(error="Invalid RHOSTS"), 400
        if rport and not re.match(r"^\d{1,5}$", rport):
            return jsonify(error="Invalid RPORT"), 400
        if not re.match(r"^\d{1,4}$", target):
            return jsonify(error="Invalid TARGET (expected a target index)"), 400
        if payload and not re.match(r"^[A-Za-z0-9][A-Za-z0-9/._\-]{0,96}$", payload):
            return jsonify(error="Invalid PAYLOAD name"), 400
        if lhost and not re.match(r"^[A-Za-z0-9][A-Za-z0-9.:_\-]{0,64}$", lhost):
            return jsonify(error="Invalid LHOST"), 400

        import shutil
        import subprocess
        import tempfile
        msf = shutil.which("msfconsole")
        if not msf:
            return jsonify(error="msfconsole not found on PATH. Install metasploit-framework."), 400

        lines = [
            f"use {module}",
            f"setg RHOSTS {rhost}",
            f"set RHOSTS {rhost}",
        ]
        if rport:
            lines += [f"setg RPORT {rport}", f"set RPORT {rport}"]
        lines.append(f"set TARGET {target}")
        if payload:
            lines.append(f"set PAYLOAD {payload}")
        if lhost:
            lines += [f"setg LHOST {lhost}", f"set LHOST {lhost}"]
        if action == "check":
            lines.append("check")
        else:
            lines.append("run")
        lines.append("exit -y")
        rc_body = "\n".join(lines) + "\n"

        try:
            with tempfile.NamedTemporaryFile("w", suffix=".rc", delete=False) as tf:
                tf.write(rc_body)
                rc_path = tf.name
            proc = subprocess.run(
                [msf, "-q", "-n", "-r", rc_path],
                capture_output=True, text=True, timeout=180,
                env={**os.environ, "MSF_DATABASE_CONFIG": os.environ.get("MSF_DATABASE_CONFIG", "")},
            )
            out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
            # trim banner noise a bit
            cleaned = []
            for line in out.splitlines():
                if line.startswith("[*] Processing") or "Starting the Metasploit" in line:
                    continue
                cleaned.append(line)
            return jsonify(ok=True, output="\n".join(cleaned).strip() or out, returncode=proc.returncode)
        except subprocess.TimeoutExpired:
            return jsonify(error="msfconsole timed out after 180s"), 504
        except OSError as e:
            return jsonify(error=str(e)), 500
        finally:
            try:
                os.unlink(rc_path)
            except Exception:
                pass

    return app
