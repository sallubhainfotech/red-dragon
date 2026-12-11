#!/usr/bin/env python3
"""cvecorr - correlate scanner XML (Nmap / Nessus / generic) with NVD CVEs by EXACT version,
and flag which CVEs have a Metasploit exploit module (exploitable true/false) and Exploit-DB entries.

Usage:
  python3 run.py scan  scan.xml [-o report.html] [--json out.json] [--csv out.csv]
  python3 run.py web   [--host 127.0.0.1] [--port 5000]
  python3 run.py update-db
  python3 run.py check
"""
import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvecorr import __version__  # noqa: E402
from cvecorr.nvd import NVDClient, DEFAULT_CACHE  # noqa: E402
from cvecorr.exploits import ExploitIndex, update_db  # noqa: E402
from cvecorr import config, scanner  # noqa: E402


def log(msg):
    print(msg, file=sys.stderr)


def common(p):
    p.add_argument("--api-key", help="NVD API key (or set env NVD_API_KEY)")
    p.add_argument("--cache-dir", default=str(DEFAULT_CACHE), help="cache directory (default ~/.cache/cvecorr)")
    p.add_argument("--cache-hours", type=int, default=24, help="reuse NVD answers for this many hours")
    p.add_argument("--offline", action="store_true", help="use cached NVD data only")
    p.add_argument("--msf-db", help="path to modules_metadata_base.json")
    p.add_argument("--edb-csv", help="path to Exploit-DB files_exploits.csv")


def build(args):
    key, source = config.resolve_key(args.api_key)
    nvd = NVDClient(api_key=key, cache_dir=args.cache_dir, ttl_hours=args.cache_hours,
                    offline=args.offline, log=log)
    nvd.key_source = source
    if not nvd.api_key and not args.offline:
        log("  [nvd] no API key: running at 5 requests / 30s. Get a free key: "
            "https://nvd.nist.gov/developers/request-an-api-key  then save it in the web UI "
            "(Settings) or: python3 run.py key --set YOUR-KEY")
    exploits = ExploitIndex(msf_path=args.msf_db, edb_path=args.edb_csv, cache_dir=args.cache_dir, log=log)
    return nvd, exploits


def cmd_scan(args):
    from cvecorr.parsers import parse_file

    fmt, services = parse_file(args.file)
    log(f"[+] {args.file}: detected {fmt} format, {len(services)} open service(s)")
    return _correlate_and_write(services, fmt, args.file, args, stem=Path(args.file).stem)


def _correlate_and_write(services, fmt, source_name, args, stem="scan", xml_bytes=None):
    from cvecorr.matcher import Correlator
    from cvecorr import report

    nvd, exploits = build(args)
    corr = Correlator(nvd, exploits, include_wildcard=args.include_wildcard, log=log)

    def prog(i, n, s):
        log(f"  [{i}/{n}] {s.host}:{s.port} {s.product} {s.version}".rstrip())

    findings, summary = corr.correlate(services, progress=prog)
    if getattr(args, "min_cvss", 0):
        findings = [f for f in findings if (f.cvss_score or 0) >= args.min_cvss]
    if getattr(args, "only_exploitable", False):
        findings = [f for f in findings if f.msf_exploitable]
    meta = report.meta_for(source_name, fmt, exploits)

    report.print_console(findings, summary, color=sys.stdout.isatty() and not getattr(args, "no_color", False))
    out_html = getattr(args, "output", None) or f"{stem}_cve_report.html"
    Path(out_html).write_text(report.to_html(findings, summary, meta), encoding="utf-8")
    log(f"\n[+] HTML report: {out_html}")
    if xml_bytes and getattr(args, "save_xml", None):
        Path(args.save_xml).write_bytes(xml_bytes)
        log(f"[+] Scan XML: {args.save_xml}")
    if getattr(args, "json", None):
        Path(args.json).write_text(report.to_json(findings, summary, meta), encoding="utf-8")
        log(f"[+] JSON: {args.json}")
    if getattr(args, "csv", None):
        Path(args.csv).write_text(report.to_csv(findings), encoding="utf-8")
        log(f"[+] CSV: {args.csv}")
    return 0


def cmd_scanrun(args):
    from cvecorr import scanner
    from cvecorr.parsers import parse_file as _parse

    tools = scanner.available_tools()
    if not tools.get(args.engine):
        log(f"[!] {args.engine} is not installed. Installed: "
            f"{', '.join(n for n, p in tools.items() if p) or 'none'}")
        return 2
    targets, bad = scanner.parse_targets(" ".join(args.targets))
    if bad:
        log(f"[!] Ignoring invalid targets: {', '.join(bad)}")
    if not targets:
        log("[!] No valid targets.")
        return 2
    if not args.yes_i_am_authorized:
        log("[!] Refusing to scan. Re-run with --yes-i-am-authorized to confirm you have permission "
            "to scan these targets.")
        return 2
    flags = []
    if args.pn:
        flags.append("-Pn")
    if args.syn:
        flags.append("-sS")
    log(f"[+] {args.engine} scanning {len(targets)} target(s)…")
    try:
        fmt, xml = scanner.run_scan(args.engine, targets, tools=tools, profile=args.profile, ports=args.ports or "",
                                    extra_flags=flags, on_phase=lambda t: log("  " + t),
                                    on_line=lambda ln: log("    " + ln) if args.verbose else None,
                                    timeout=args.timeout)
    except scanner.ScanError as e:
        log(f"[!] {e}")
        return 1
    services = _parse(xml)[1]
    log(f"[+] scan produced {len(services)} open service(s)")
    return _correlate_and_write(services, fmt, f"{args.engine} scan", args, stem=args.engine, xml_bytes=xml)


def cmd_tlsscan(args):
    from cvecorr import tlsscan, tlsreport
    tools = tlsscan.available_tls_tools()
    if not tools.get(args.engine):
        log(f"[!] {args.engine} is not installed. Available: "
            f"{', '.join(n for n, p in tools.items() if p) or 'none'}")
        return 2
    text = " ".join(args.targets)
    if args.infile:
        text += "\n" + Path(args.infile).read_text(errors="replace")
    endpoints, bad = tlsscan.parse_endpoints(text, args.ports)
    if bad:
        log(f"[!] Skipped invalid: {', '.join(bad[:8])}")
    if not endpoints:
        log("[!] No valid endpoints.")
        return 2
    if not args.yes_i_am_authorized:
        log("[!] Refusing to scan. Re-run with --yes-i-am-authorized to confirm permission.")
        return 2
    log(f"[+] {args.engine} scanning {len(endpoints)} endpoint(s)…")
    try:
        findings, summaries, _ = tlsscan.run_tls_scan(
            args.engine, endpoints, tools=tools,
            on_progress=lambda d, t, ep: log(f"  [{d}/{t}] {ep.target}"),
            timeout=args.timeout, workers=args.workers)
    except tlsscan.ScanError as e:
        log(f"[!] {e}")
        return 1
    tlsreport.print_console(findings, summaries, color=sys.stdout.isatty() and not args.no_color)
    meta = tlsreport.meta_for(args.engine, len(summaries))
    out_html = args.output or "tls_report.html"
    Path(out_html).write_text(tlsreport.to_html(findings, summaries, meta, nav=False), encoding="utf-8")
    log(f"\n[+] HTML report: {out_html}")
    if args.json:
        Path(args.json).write_text(tlsreport.to_json(findings, summaries, meta), encoding="utf-8")
        log(f"[+] JSON: {args.json}")
    if args.csv:
        Path(args.csv).write_text(tlsreport.to_csv(findings), encoding="utf-8")
        log(f"[+] CSV: {args.csv}")
    return 0


def cmd_web(args):
    from cvecorr.web import create_app
    nvd, exploits = build(args)
    allow_exploit = getattr(args, "allow_exploit", False)
    if allow_exploit and args.host not in ("127.0.0.1", "localhost", "::1"):
        log("[!] Refusing --allow-exploit with a non-loopback --host. Bind to 127.0.0.1 and use an SSH tunnel.")
        return 2
    # Authentication is on by default: seed the redadmin/redadmin admin on first run.
    # ensure_default_user() must run BEFORE auth_enabled() — on a fresh config there are no
    # users yet, so auth_enabled() is only true *after* the seed.
    seeded = config.ensure_default_user()
    if config.auth_enabled():
        if seeded:
            log("[+] Login enabled. Default admin: redadmin / redadmin (you'll be asked to change it on first sign-in).")
        else:
            log("[+] Login enabled. Sign in on the web page (disable with: python3 run.py user --disable).")
    else:
        log("[!] Login is DISABLED — the web UI runs open. Enable it with: python3 run.py user --enable")
    app = create_app(nvd, exploits, allow_exploit=allow_exploit)
    log(f"[+] Open http://{args.host}:{args.port}/ in your browser")
    if allow_exploit:
        log("[!] Live Metasploit exploitation is ENABLED (--allow-exploit). Local requests only.")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


def cmd_update(args):
    update_db(cache_dir=args.cache_dir, log=log)
    return 0


def cmd_check(args):
    nvd, exploits = build(args)
    print(f"cvecorr {__version__}")
    print(f"NVD API key : {('set (' + nvd.key_source + ')') if nvd.api_key else 'NOT set (slow mode)'}")
    print(f"Config file : {config.config_path()}")
    try:
        code = nvd.ping()
        print(f"NVD API     : HTTP {code} {'OK' if code == 200 else '(check key / network)'}")
    except Exception as e:
        print(f"NVD API     : unreachable ({e})")
    print(f"Metasploit  : {exploits.msf_path if exploits.msf_loaded else 'NOT found'}")
    print(f"Exploit-DB  : {exploits.edb_path if exploits.edb_loaded else 'NOT found'}")

    import shutil
    import subprocess
    # Scanners
    for name in ("nmap", "rustscan", "masscan", "naabu"):
        print(f"{name:<12}: {shutil.which(name) or 'NOT found'}")
    # SSL/TLS
    for name in ("sslscan", "testssl.sh", "testssl"):
        p = shutil.which(name)
        if p:
            print(f"{name:<12}: {p}")
            break
    else:
        print(f"{'sslscan':<12}: NOT found  (also tried testssl.sh)")
    # Naabu/Nuclei prerequisites
    go = shutil.which("go")
    go_ver = ""
    if go:
        try:
            go_ver = "  " + subprocess.run([go, "version"], capture_output=True, text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            go_ver = ""
    print(f"{'Go':<12}: {(go + go_ver) if go else 'NOT found  (Naabu/Nuclei need Go 1.21+ to build)'}")
    libpcap = _has_libpcap()
    print(f"{'libpcap':<12}: {'found' if libpcap else 'NOT found  (Linux: apt install libpcap-dev; Windows: Npcap)'}")
    print(f"{'nuclei':<12}: {shutil.which('nuclei') or 'NOT found  (apt install nuclei, or go install …/nuclei/v3)'}")
    return 0


def _has_libpcap():
    import ctypes.util
    import os
    if ctypes.util.find_library("pcap"):
        return True
    return any(os.path.exists(p) for p in (
        "/usr/lib/x86_64-linux-gnu/libpcap.so", "/usr/lib/libpcap.so",
        "/usr/lib/x86_64-linux-gnu/libpcap.a", "/usr/local/lib/libpcap.so"))


def cmd_key(args):
    if args.set:
        if not config.valid_key_format(args.set):
            log("That does not look like an NVD API key (expected something like xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).")
            return 2
        config.save_key(args.set)
        print(f"Saved to {config.config_path()} (permissions 600)")
    elif args.remove:
        config.remove_key()
        print("Saved key removed.")
    key, source = config.resolve_key()
    print(f"Current key: {config.mask(key) or 'none'}{'  (from ' + source + ')' if source else ''}")
    if os.environ.get("NVD_API_KEY") and (args.set or args.remove):
        print("Note: NVD_API_KEY is set in your environment and takes priority over the saved key.")
    return 0


def cmd_user(args):
    import getpass
    if args.disable:
        config.disable_auth()
        print("Web login disabled — the UI runs open. Re-enable with: python3 run.py user --enable")
        return 0
    if args.enable:
        seeded = config.enable_auth()
        if seeded:
            print("Web login enabled. Default admin: redadmin / redadmin (change it on first sign-in).")
        else:
            print("Web login enabled. Existing users are active again.")
        return 0
    if args.delete:
        if config.delete_user(args.delete):
            print(f"Removed user '{args.delete}'.")
            return 0
        log(f"No such user: {args.delete}")
        return 2
    if args.set:
        role = args.role if args.role in config.ROLES else "user"
        pw = args.password
        if not pw:
            pw = getpass.getpass("Password: ")
            if pw != getpass.getpass("Confirm password: "):
                log("Passwords did not match.")
                return 2
        if len(pw) < 6:
            log("Password must be at least 6 characters.")
            return 2
        existed = config.get_user(args.set) is not None
        config.add_user(args.set, pw, role=role, must_change=bool(args.must_change))
        verb = "updated" if existed else "created"
        print(f"User '{args.set}' {verb} as {role}. The UI requires sign-in.")
        return 0
    # No action: list users / status.
    if config.auth_disabled():
        print("Web login: DISABLED (UI runs open). Enable with: python3 run.py user --enable")
        return 0
    users = config.users()
    if not users:
        print("Web login: ENABLED (default). On first `python3 run.py web` the admin "
              "redadmin / redadmin is created (change it on first sign-in).")
        return 0
    print("Web login: ENABLED")
    for u in users:
        flag = "  ⚠ temp password" if u.get("must_change") else ""
        print(f"  - {u['user']}  [{u.get('role', 'user')}]{flag}")
    print("Add one with:  python3 run.py user --set USERNAME --role user|admin")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Exact-version CVE correlation for scanner XML output")
    ap.add_argument("--version", action="version", version=f"cvecorr {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="correlate one XML file")
    s.add_argument("file", help="Nmap -oX / Nessus .nessus / other scanner XML")
    s.add_argument("-o", "--output", help="HTML report path (default <input>_cve_report.html)")
    s.add_argument("--json", help="also write JSON")
    s.add_argument("--csv", help="also write CSV")
    s.add_argument("--min-cvss", type=float, default=0, help="only show CVEs with CVSS >= this")
    s.add_argument("--only-exploitable", action="store_true", help="only CVEs with a Metasploit exploit module")
    s.add_argument("--include-wildcard", action="store_true",
                   help="also include CVEs NVD marks as 'all versions' (name-only, noisy)")
    s.add_argument("--no-color", action="store_true")
    common(s)
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("scanrun", help="run a scanner (nmap/rustscan/masscan/naabu) then correlate")
    r.add_argument("targets", nargs="+", help="IPs, CIDR ranges or hostnames")
    r.add_argument("--engine", default="nmap", choices=list(scanner.ENGINES))
    r.add_argument("--profile", default="standard", choices=["quick", "standard", "full", "custom"])
    r.add_argument("--ports", help="port list, e.g. 80,443,8000-8100 (required for --profile custom)")
    r.add_argument("--pn", action="store_true", help="skip host discovery (-Pn)")
    r.add_argument("--syn", action="store_true", help="SYN scan (-sS, needs root)")
    r.add_argument("--timeout", type=int, default=3600, help="max scan seconds (default 3600)")
    r.add_argument("--save-xml", help="write the raw scan XML to this path")
    r.add_argument("--verbose", action="store_true", help="stream scanner output")
    r.add_argument("--yes-i-am-authorized", action="store_true",
                   help="confirm you are permitted to scan these targets (required)")
    r.add_argument("-o", "--output", help="HTML report path")
    r.add_argument("--json", help="also write JSON")
    r.add_argument("--csv", help="also write CSV")
    r.add_argument("--min-cvss", type=float, default=0)
    r.add_argument("--only-exploitable", action="store_true")
    r.add_argument("--include-wildcard", action="store_true")
    r.add_argument("--no-color", action="store_true")
    common(r)
    r.set_defaults(func=cmd_scanrun)

    t = sub.add_parser("tlsscan", help="scan endpoints for SSL/TLS issues (sslscan/testssl.sh)")
    t.add_argument("targets", nargs="*", help="host, host:port, ip:port or CIDR")
    t.add_argument("--engine", default="sslscan", choices=["sslscan", "testssl"])
    t.add_argument("--ports", default="443", help="default port(s) when a target has none")
    t.add_argument("--infile", help="file with endpoints, one per line")
    t.add_argument("--workers", type=int, default=8, help="concurrent scans")
    t.add_argument("--timeout", type=int, default=300, help="per-endpoint seconds")
    t.add_argument("--yes-i-am-authorized", action="store_true", help="confirm permission (required)")
    t.add_argument("-o", "--output", help="HTML report path")
    t.add_argument("--json", help="also write JSON")
    t.add_argument("--csv", help="also write CSV")
    t.add_argument("--no-color", action="store_true")
    t.set_defaults(func=cmd_tlsscan)

    w = sub.add_parser("web", help="local web UI (scan, upload, SSL/TLS, settings)")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=5000)
    w.add_argument("--allow-exploit", action="store_true",
                   help="enable live Metasploit exploitation from the workbench (local requests only; default off)")
    common(w)
    w.set_defaults(func=cmd_web)

    u = sub.add_parser("update-db", help="download latest Metasploit metadata + Exploit-DB CSV to cache")
    u.add_argument("--cache-dir", default=str(DEFAULT_CACHE))
    u.set_defaults(func=cmd_update)

    k = sub.add_parser("key", help="show, save or remove the saved NVD API key")
    g = k.add_mutually_exclusive_group()
    g.add_argument("--set", metavar="KEY", help="save this key")
    g.add_argument("--remove", action="store_true", help="delete the saved key")
    k.set_defaults(func=cmd_key)

    u = sub.add_parser("user", help="manage web UI logins (add/remove users, roles, enable/disable)")
    ug = u.add_mutually_exclusive_group()
    ug.add_argument("--set", metavar="USERNAME", help="create/replace a user (prompts for a password)")
    ug.add_argument("--delete", metavar="USERNAME", help="remove a user")
    ug.add_argument("--disable", action="store_true", help="turn the login off (UI runs open again)")
    ug.add_argument("--enable", action="store_true", help="turn the login on (seeds redadmin/redadmin if empty)")
    u.add_argument("--role", choices=("admin", "user"), default="user",
                   help="role for --set: admin (full access, manage users) or user (scan + reports). Default: user")
    u.add_argument("--password", help="password for --set (otherwise prompted; prompting is safer)")
    u.add_argument("--must-change", action="store_true",
                   help="force the user to set a new password on first login")
    u.set_defaults(func=cmd_user)

    c = sub.add_parser("check", help="check API key, NVD reachability and local exploit DBs")
    common(c)
    c.set_defaults(func=cmd_check)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        log("\nInterrupted (cached NVD answers are kept; re-run continues fast).")
        return 130


if __name__ == "__main__":
    sys.exit(main())
