"""Run a port/service scan with an installed scanner and return Nmap-format XML.

The XML this produces feeds straight into parsers.parse_file, so a live scan and an
uploaded file reach the same correlation and dashboard.

Safety: every external tool is run with an argument LIST (never a shell string), so
target text cannot inject a command. Targets are validated against an allow-list of
IPs, CIDRs and hostnames, a leading '-' is rejected, and a '--' separator is placed
before targets so none can be read as a flag. The caller is still responsible for
being authorised to scan the targets; the web UI requires that to be confirmed.

Engines:
  nmap     -sV service/version scan -> Nmap XML directly.
  rustscan fast port sweep, hands the open ports to nmap -sV (needs nmap installed).
  masscan  very fast port discovery, then nmap -sV on just the ports found.
  naabu    fast port discovery (ProjectDiscovery), then nmap -sV on just the ports found.
"""
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ENGINES = ("nmap", "rustscan", "masscan", "naabu")

PROFILES = {
    "quick": {"label": "Quick (top 100 ports)", "nmap": ["-F", "-T4"]},
    "standard": {"label": "Standard (top 1000 ports)", "nmap": ["-T4"]},
    "full": {"label": "Full (all 65535 ports, slow)", "nmap": ["-p-", "-T4"]},
    "custom": {"label": "Custom port list", "nmap": ["-T4"]},
}

_TARGET = re.compile(r"^[A-Za-z0-9._:/-]+$")
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?\.)*"
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?$")
_PORTS = re.compile(r"^(\d{1,5}(-\d{1,5})?)(,\d{1,5}(-\d{1,5})?)*$")


class ScanError(RuntimeError):
    pass


def available_tools():
    """{'nmap': '/usr/bin/nmap' or None, ...}."""
    return {name: shutil.which(name) for name in ENGINES}


def valid_target(t: str) -> bool:
    t = (t or "").strip()
    if not t or t.startswith("-") or not _TARGET.match(t):
        return False
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        pass
    return bool(_HOSTNAME.match(t))


def parse_targets(text: str):
    """Split a free-text box into (valid_targets, rejected_tokens), de-duplicated."""
    good, bad, seen = [], [], set()
    for tok in re.split(r"[\s,]+", (text or "").strip()):
        if not tok or tok in seen:
            continue
        seen.add(tok)
        (good if valid_target(tok) else bad).append(tok)
    return good, bad


def valid_ports(p: str) -> bool:
    if not p or not _PORTS.match(p):
        return False
    return all(0 < int(n) <= 65535 for n in re.findall(r"\d+", p))


def _check_ports(ports):
    if ports and not valid_ports(ports):
        raise ScanError("Invalid port list. Use forms like 80,443,8000-8100.")


def build_nmap_cmd(nmap_bin, targets, profile="standard", ports="", extra_flags=None, out_path="out.xml"):
    """Pure command builder (easy to unit-test). Returns an argument list."""
    if profile not in PROFILES:
        raise ScanError(f"Unknown profile: {profile}")
    _check_ports(ports)
    cmd = [nmap_bin, "-sV", "-oX", str(out_path), "--stats-every", "2s"]
    cmd += list(PROFILES[profile]["nmap"]) if profile != "custom" else list(PROFILES["custom"]["nmap"])
    if profile == "custom":
        if not ports:
            raise ScanError("Custom profile needs a port list.")
        cmd += ["-p", ports]
    elif ports:
        cmd += ["-p", ports]
    for f in (extra_flags or []):
        if f in ("-Pn", "-sS", "-sT", "-sU", "-O", "-A", "--open"):
            cmd.append(f)
    cmd.append("--")
    cmd += targets
    return cmd


def build_rustscan_cmd(bin_, targets, ports="", out_path="out.xml", batch=1500):
    _check_ports(ports)
    cmd = [bin_, "-a", ",".join(targets), "-b", str(batch), "--accessible"]
    if ports:
        cmd += ["-p", ports]
    cmd += ["--", "-sV", "-oX", str(out_path)]     # rustscan passes everything after -- to nmap
    return cmd


def build_masscan_cmd(bin_, targets, ports="", out_path="masscan.xml", rate=1000):
    cmd = [bin_, "-oX", str(out_path), "--rate", str(rate)]
    cmd += ["-p", ports if ports else "1-1024"]
    cmd.append("--")
    cmd += targets
    return cmd


def build_naabu_cmd(bin_, targets, ports="", out_path="naabu.json", top_ports=1000):
    """Naabu (ProjectDiscovery) port discovery -> JSON lines. Args as a list, never a shell."""
    _check_ports(ports)
    cmd = [bin_, "-host", ",".join(targets), "-json", "-silent", "-o", str(out_path)]
    if ports:
        cmd += ["-p", ports]
    else:
        cmd += ["-top-ports", str(top_ports)]
    return cmd


def _run(cmd, on_line=None, timeout=3600, stop=None):
    """Run a command, stream combined output line by line, enforce a timeout and a stop flag."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, bufsize=1)
    except FileNotFoundError:
        raise ScanError(f"{cmd[0]} is not installed.")
    except OSError as e:
        raise ScanError(f"Could not start {cmd[0]}: {e}")
    start = time.time()
    tail = []
    try:
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                tail = (tail + [line])[-6:]
                if on_line:
                    on_line(line)
            if stop and stop():
                proc.terminate()
                raise ScanError("Scan cancelled.")
            if time.time() - start > timeout:
                proc.terminate()
                raise ScanError(f"Scan exceeded the {timeout}s time limit and was stopped.")
    finally:
        try:
            if proc.stdout:
                proc.stdout.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    if proc.returncode not in (0, None) and proc.returncode != 0:
        # nmap returns non-zero when some hosts are down; only fail if no XML was produced
        return proc.returncode, "\n".join(tail)
    return 0, "\n".join(tail)


def _ports_from_masscan(xml_path):
    """Pull {host: 'p1,p2,...'} out of masscan XML so nmap can version-scan just those ports."""
    hosts = {}
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError):
        return hosts
    for host in root.iter("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else None
        if not ip:
            continue
        for port in host.iter("port"):
            st = port.find("state")
            if st is not None and st.get("state") == "open":
                hosts.setdefault(ip, []).append(port.get("portid"))
    return {ip: ",".join(ps) for ip, ps in hosts.items() if ps}


def _ports_from_naabu(json_path):
    """Parse naabu's JSON lines into {host: 'p1,p2,...'}."""
    hosts = {}
    try:
        text = Path(json_path).read_text(errors="replace")
    except OSError:
        return hosts
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        host = rec.get("host") or rec.get("ip")
        port = rec.get("port")
        if host and port:
            hosts.setdefault(str(host), []).append(str(port))
    return {h: ",".join(ps) for h, ps in hosts.items() if ps}


def run_scan(engine, targets, tools=None, profile="standard", ports="", extra_flags=None,
             on_phase=None, on_line=None, timeout=3600, stop=None):
    """Run `engine` against `targets` and return (format, xml_bytes) ready for parse_file.

    on_phase(text) is called when the phase changes; on_line(text) for each tool output line.
    """
    tools = tools or available_tools()
    bin_ = tools.get(engine)
    if not bin_:
        raise ScanError(f"{engine} is not installed on this machine.")
    if not targets:
        raise ScanError("No valid targets to scan.")

    def phase(t):
        if on_phase:
            on_phase(t)

    with tempfile.TemporaryDirectory(prefix="cvecorr_scan_") as td:
        out = Path(td) / "scan.xml"

        if engine == "nmap":
            phase(f"Running nmap -sV on {len(targets)} target(s)…")
            _run(build_nmap_cmd(bin_, targets, profile, ports, extra_flags, out),
                 on_line=on_line, timeout=timeout, stop=stop)

        elif engine == "rustscan":
            phase(f"Running rustscan on {len(targets)} target(s), then nmap -sV on the open ports…")
            _run(build_rustscan_cmd(bin_, targets, ports, out), on_line=on_line, timeout=timeout, stop=stop)

        elif engine == "masscan":
            mass = Path(td) / "masscan.xml"
            phase("Running masscan to find open ports…")
            _run(build_masscan_cmd(bin_, targets, ports, mass), on_line=on_line, timeout=timeout, stop=stop)
            found = _ports_from_masscan(mass)
            if not found:
                raise ScanError("masscan found no open ports on the given targets/ports.")
            nmap_bin = (tools or {}).get("nmap")
            if not nmap_bin:
                raise ScanError("masscan found ports but nmap is needed for version detection and is not installed.")
            all_ports = ",".join(sorted({p for ps in found.values() for p in ps.split(",")}, key=int))
            phase(f"masscan found open ports on {len(found)} host(s); running nmap -sV on ports {all_ports[:60]}…")
            _run(build_nmap_cmd(nmap_bin, list(found), "custom", all_ports, extra_flags, out),
                 on_line=on_line, timeout=timeout, stop=stop)

        elif engine == "naabu":
            naabu_out = Path(td) / "naabu.json"
            phase("Running naabu to find open ports…")
            _run(build_naabu_cmd(bin_, targets, ports, naabu_out), on_line=on_line, timeout=timeout, stop=stop)
            found = _ports_from_naabu(naabu_out)
            if not found:
                raise ScanError("naabu found no open ports on the given targets/ports.")
            nmap_bin = (tools or {}).get("nmap")
            if not nmap_bin:
                raise ScanError("naabu found ports but nmap is needed for version detection and is not installed.")
            all_ports = ",".join(sorted({p for ps in found.values() for p in ps.split(",")}, key=int))
            phase(f"naabu found open ports on {len(found)} host(s); running nmap -sV on ports {all_ports[:60]}…")
            _run(build_nmap_cmd(nmap_bin, list(found), "custom", all_ports, extra_flags, out),
                 on_line=on_line, timeout=timeout, stop=stop)
        else:
            raise ScanError(f"Unknown engine: {engine}")

        if not out.exists() or out.stat().st_size == 0:
            raise ScanError("The scan finished but produced no XML output. "
                            "Check that the targets are reachable and that you have permission to scan them.")
        return "nmap", out.read_bytes()
