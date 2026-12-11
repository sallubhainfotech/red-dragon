<p align="center">
  <img src="docs/banner.png" alt="Red Dragon — CVE Correlation Scanner" width="100%">
</p>

# Red Dragon — CVE Correlation Scanner

*(package name: cvecorr)*

> ⚠️ **Authorised use only.** Red Dragon runs active scans and, optionally, Metasploit modules. Use it only against
> systems you own or have explicit written permission to test. Unauthorised scanning or exploitation is illegal in
> most jurisdictions. You are responsible for how you use this tool.

## Quick start (clone & run)

Python 3.8+ required. Works on Kali/Linux, macOS and Windows.

```bash
# 1. clone
git clone https://github.com/sallubhainfotech/red-dragon.git
cd red-dragon

# 2. install everything Red Dragon needs (nmap, metasploit, exploitdb, Go, libpcap, naabu, nuclei)
bash install.sh                   # checks what you already have and installs ONLY what's missing (safe to re-run)
#    (just the Python deps instead? python3 -m pip install -r requirements.txt)

# 3. (recommended) add a free NVD API key — speeds up lookups ~10x
python3 run.py key --set YOUR-NVD-API-KEY      # get one at https://nvd.nist.gov/developers/request-an-api-key

# 4. launch the web UI  ← the main way to use Red Dragon
python3 run.py web                 # then open http://127.0.0.1:5000
```

Open **http://127.0.0.1:5000** and you get the full workbench: **Scan**, **Upload**, **SSL/TLS**, **Exploit**,
**About** and **Settings**. `run.py web` is the primary interface — start here.

### Command line (scriptable / headless)

Everything the UI does is also available from the CLI (same `run.py` entry point) for automation and CI:

```bash
python3 run.py check                           # verify API key, NVD, and which scanners/DBs are installed
python3 run.py scan samples/sample_nmap.xml    # correlate an existing Nmap/Nessus/Advanced-Port-Scanner XML
python3 run.py scanrun 10.0.0.0/24 --engine nmap --yes-i-am-authorized   # live scan + correlate
python3 run.py tlsscan 10.0.0.5:443 --engine sslscan --yes-i-am-authorized
```

**External tools** (optional, auto-detected when present): `nmap`, `rustscan`, `masscan`, `naabu` for live scanning;
`sslscan`, `testssl.sh` for the SSL/TLS page; `nuclei` for runtime validation; `metasploit-framework`, `exploitdb` for
exploitability data and the Metasploit workbench. Red Dragon runs fine without them — those features simply stay disabled
until the tool is installed. (Naabu and Nuclei also need Go 1.21+ and libpcap — see their sections below.)

**On a VPS**, reach the web UI through an SSH tunnel rather than binding to a public address:
```bash
ssh -L 5000:127.0.0.1:5000 user@your-vps      # then open http://127.0.0.1:5000 locally
```

## Screenshots

| Risk dashboard | SSL/TLS report | Metasploit workbench |
|---|---|---|
| ![Risk dashboard](docs/dashboard.png) | ![SSL/TLS report](docs/tls.png) | ![Metasploit workbench](docs/exploit.png) |

Run a scan (or upload a scanner XML file from Nmap, Nessus or another scanner). For every open service, cvecorr:

1. reads **target, port, product and version** from the XML
2. turns it into the NVD CPE name (e.g. `vsftpd 2.3.4` → `vsftpd_project:vsftpd`)
3. pulls that product's CVEs from **NVD API 2.0** and keeps only the CVEs whose affected-version data covers **your exact version**
4. flags **`msf_exploitable` true/false** from the local Metasploit module database, links each module to its **Rapid7 page** (how the module works, options, targets), and lists Exploit-DB IDs and CISA KEV status
5. explains every issue in **plain English**: a simple title ("vsftpd 2.3.4: Hidden backdoor"), what it means, who can attack, and how to fix
6. gives every item a **risk rating**: Critical, High, Medium, Low or Informational, shown on a colourful dashboard
7. writes a console summary plus the HTML dashboard, JSON and CSV

## Why the matching is exact, not name-only

NVD describes affected software in two ways, and cvecorr checks both against your version:

| NVD says | Example | Your version | Result |
|---|---|---|---|
| a single version | `vsftpd:2.3.4` | 2.3.4 | ✅ **exact** |
| | | 3.0.5 | ❌ not reported |
| a version range | `openssh` ≥ 8.5, < 9.8 | 9.6p1 | ✅ **range** |
| | | 9.8p1 | ❌ not reported |
| "all versions" (`*`, no bounds) | — | any | ❌ dropped by default (that would be a name-only match). `--include-wildcard` turns it on. |

Version comparison handles `7.2p2`, `1.0.1f`, `2.0rc1 < 2.0`, `5.0.51a-3ubuntu5` (→ `5.0.51a`), and Debian epochs.
Fuzzy Nmap guesses like `Samba 3.X - 4.X`, and services with no version, are **skipped** and listed as such, never guessed.

**Distro builds:** when a banner says Ubuntu, Debian, RHEL and so on, the finding is marked *distro build*. Distributions backport security fixes without changing the upstream version (OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 is already patched for CVE-2024-6387, for example), so check the package changelog before you report it.

**Exploitable flag:** `TRUE` means a Metasploit **exploit** module references the CVE. Auxiliary/scanner modules are listed but do not set the flag. If the Metasploit DB is not found, the flag is `unknown`, never `false`.

## Setup (Kali)

```bash
git clone https://github.com/sallubhainfotech/red-dragon.git && cd red-dragon
bash install.sh                   # installs only what's missing: nmap, metasploit, exploitdb, Go, libpcap, naabu, nuclei
                                  # (setup.sh also works — it just calls install.sh)
python3 run.py key --set YOUR-KEY # free key: https://nvd.nist.gov/developers/request-an-api-key
                                  # (or save it in the web UI: Settings)
python3 run.py check              # shows API key, NVD reachability, MSF + Exploit-DB paths
```

The API key is optional, but without it NVD allows only 5 requests per 30 seconds, so each new product takes about 6 seconds. With a key it is about 10× faster. Results are cached for 24 hours in `~/.cache/cvecorr`, so re-runs are instant.

## Use

```bash
# 1. scan (version detection is required: -sV)
nmap -sV -oX target.xml 192.168.56.101

# 2a. command line
python3 run.py scan target.xml                        # console + target_cve_report.html
python3 run.py scan target.xml --json out.json --csv out.csv
python3 run.py scan target.xml --min-cvss 7 --only-exploitable

# 2b. browser UI (Scan page runs the scanner; Upload page takes an existing file)
python3 run.py web                                    # open http://127.0.0.1:5000
```

On a VPS, reach the web UI through an SSH tunnel (`ssh -L 5000:127.0.0.1:5000 root@VPS`) rather than binding
`--host 0.0.0.0`. The UI requires a login by default (default admin `redadmin`/`redadmin`, changed on first sign-in —
see **Authentication & users** below), but a tunnel is still the safe way to reach a remote instance.

## NVD API key

* **Web UI:** Settings → paste the key → **Test and save**. The key is checked against NVD before it is saved,
  and used immediately. **Test current key** and **Remove saved key** are on the same page.
* **CLI:** `python3 run.py key --set KEY`, `python3 run.py key --remove`, `python3 run.py key` (shows the masked key).
* Stored in `~/.config/cvecorr/config.json` with permissions 600. Priority: `--api-key` flag, then the
  `NVD_API_KEY` environment variable, then the saved key.

## Authentication & users

The web UI **requires a login by default**. On first `python3 run.py web` it seeds a default admin:

```
username: redadmin
password: redadmin
```

You are **prompted to set a new password** the first time you sign in — the tool stays locked until you do. After that
you land on the full workbench.

**Roles**

| Role    | Can do |
|---------|--------|
| `user`  | Run scans (Scan / Upload / SSL-TLS / Nuclei), view and download reports, change **their own** password |
| `admin` | Everything a user can, **plus** add/remove users, assign roles, and manage the NVD API key |

**Managing users** — admins do it in **Settings**: a *Users* table (add a user with a role of `user` or `admin`, remove
users) and a *Your password* card (change password with confirmation). New users get a one-time password and must set
their own on first login. The same is available from the CLI:

```bash
python3 run.py user --set alice --role user      # create/replace a user (prompts for a password)
python3 run.py user --set bob --role admin       # create an admin
python3 run.py user --delete alice               # remove a user
python3 run.py user                              # list users and status
python3 run.py user --disable                    # turn the login OFF (UI runs open again)
python3 run.py user --enable                     # turn the login back ON (re-seeds redadmin if empty)
```

Every page and API call requires signing in at **`/login`**, and a **Logout** link (with a ★ for admins) appears in the
nav. Sessions are cookie-based and **persist across page navigation and server restarts** (the session secret is stored
in the config file), so you stay logged in as you move between Scan / SSL/TLS / Nuclei / Exploit. Passwords are stored as
a PBKDF2-SHA256 hash (200k rounds) with a per-user salt — never in plain text. Logins, user management and API calls are
all CSRF-protected.

> Authentication is a convenience gate, not a hardened multi-user system. Still bind to `127.0.0.1` and reach a remote
> instance over an SSH tunnel; don't expose the UI directly to the internet.

## SSL/TLS scanner

The **SSL/TLS** page (and `tlsscan` on the CLI) checks endpoints for weak protocols, weak ciphers, known TLS
vulnerabilities and certificate problems, each with an impact and a fix. It wraps two reliable Kali tools:

| Engine | Needs | Notes |
|---|---|---|
| **sslscan** | sslscan | Fast; the default. Best for a list of hosts. |
| **testssl.sh** | testssl.sh | Thorough; named vulnerabilities with CVEs. Slower per host. |

Input is a list of `host`, `host:port`, `ip:port` or CIDR ranges — typed in, or uploaded as a file. Checks include
SSLv2/SSLv3 and deprecated TLS 1.0/1.1, RC4/3DES/export/NULL/anonymous ciphers and weak Diffie-Hellman, Heartbleed,
POODLE, ROBOT, SWEET32, CRIME, insecure renegotiation, and certificate expiry/self-signed/weak-key/weak-signature.

```bash
python3 run.py tlsscan 10.0.0.5 host.example:8443 192.168.1.0/24 --engine sslscan --yes-i-am-authorized
python3 run.py tlsscan --infile endpoints.txt --engine testssl --yes-i-am-authorized --json tls.json
```

Install the scanners on Kali: `sudo apt install sslscan` and/or `testssl.sh`.

## Risk ratings and plain English

| Rating | When | Meaning |
|---|---|---|
| Critical | CVSS 9.0+ | Fix immediately |
| High | CVSS 7.0–8.9 | Fix this week |
| Medium | CVSS 4.0–6.9 (and CVEs NVD has not scored yet, marked "not yet scored") | Plan a fix |
| Low | CVSS below 4.0 | Fix when convenient |
| Informational | open services with no matching CVE, or no exact version to check | For awareness |

The plain-English text is rule-based and offline (`cvecorr/explain.py`): the NVD description and CWE weakness
pick the category (backdoor, remote code execution, path traversal, login bypass, data leak, crash…), the CVSS
vector gives "who can attack" (network or local, login needed or not, user interaction), and the NVD version range
gives "how to fix" (e.g. "Upgrade OpenSSH to version 9.8 or later"). Where available, the official name from CISA
KEV or the Metasploit module is shown as "also known as". The original NVD text is always under *Technical details*.

Try it straight away with the bundled sample: `python3 run.py scan samples/sample_nmap.xml`

Other commands:

* `python3 run.py scanrun <targets> --engine nmap --yes-i-am-authorized` runs a scan and reports in one step (see above).
* `python3 run.py update-db` downloads the latest Metasploit metadata and Exploit-DB CSV into the cache. Use it on machines without those packages; on Kali, apt keeps them updated.
* `--offline` uses cached NVD data only.

## Scan from the tool

cvecorr can drive a scanner for you and feed the result straight into the report. It wraps tools you already have:

| Engine | Needs | What it does |
|---|---|---|
| **nmap** | nmap | Service/version scan (`-sV`) → Nmap XML. The baseline. |
| **rustscan** | rustscan + nmap | Very fast port sweep, hands the open ports to nmap for versions. |
| **masscan** | masscan + nmap | Fastest port discovery, then nmap `-sV` on just the ports found. |
| **naabu** | naabu + nmap | Fast port discovery (ProjectDiscovery), then nmap `-sV` on just the ports found. |

Install what you want (Kali: `sudo apt install nmap rustscan masscan`; names vary by distro). The **Scan** page and
the **Settings** page both show which engines are detected.

**Naabu prerequisites:** Naabu needs **Go 1.21+**, **libpcap** (`libpcap-dev` on Linux, Npcap on Windows) and **nmap**.
```bash
sudo apt install naabu                 # Kali, if packaged
# or build it:
sudo apt install golang libpcap-dev
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
export PATH=$PATH:$HOME/go/bin          # add to ~/.zshrc or ~/.bashrc
```
Naabu's SYN scan needs **root or `CAP_NET_RAW`**; without it, it falls back to a slower connect scan (the Scan page notes this).

**In the browser:** open the **Scan** page, enter targets (IPs, CIDR ranges or hostnames), pick the engine and depth,
tick *I am authorised to scan these targets*, and press **Start scan**. You can download the raw scan XML from the report.

**On the command line:**

```bash
python3 run.py scanrun 192.168.56.0/24 --engine nmap --profile standard --yes-i-am-authorized
python3 run.py scanrun 10.0.0.5 --engine rustscan --save-xml scan.xml --yes-i-am-authorized
python3 run.py scanrun 192.168.56.0/24 --engine naabu --yes-i-am-authorized   # discover ports, then nmap -sV
```

## Nuclei scan (runtime validation)

The **Nuclei** page uses [Nuclei](https://github.com/projectdiscovery/nuclei) to actively confirm findings. Upload an
Nmap or Nessus XML and Red Dragon:

1. parses the services (host, port, product, version),
2. turns HTTP/HTTPS services into URLs and the rest into `host:port`,
3. correlates versions to CVEs, then runs Nuclei by **service tags** (apache, nginx, ssh, ftp…) — or, if you tick the
   box, **only the templates for the CVE IDs it matched**,
4. marks any CVE that Nuclei validates as **Confirmed**, linking it back to the correlation.

Options: severity filter, rate limit, and "only templates for CVEs we matched". The page needs the login (if set), is
CSRF-protected, requires the *I am authorised* checkbox, and streams progress like the Scan page. Results table: template
ID, name, severity, host:port, matched-at, CVE, Confirmed.

A **live terminal** on the page streams Nuclei's progress (`-stats` output) in real time while the scan runs, so you can
watch what it's doing. The page also shows a **"What's eligible for Nuclei"** table — every parsed service with a host and
open port is tested (web services as URLs, everything else as `host:port`), and detected products (apache, nginx, ssh,
mysql, ftp, smb, rdp, wordpress…) additionally trigger that service's focused template tag.

**Install Nuclei:**
```bash
sudo apt install nuclei
# or:  go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```

`--yes-i-am-authorized` is required: cvecorr will not scan without it. Targets are validated (IP/CIDR/hostname only)
and every tool is run with an argument list, never a shell, so target text cannot inject a command.

> **Only scan systems you own or have written permission to test.** Port scanning without authorisation is illegal
> in many places. On a shared VPS, reach the web UI through an SSH tunnel rather than exposing it.

## Supported input

| Format | What is read |
|---|---|
| Nmap `-oX` | open ports, `product`, `version`, `<cpe>`; NSE banners (e.g. `http-server-header`) when the version is missing |
| Nessus `.nessus` | SSH, HTTP and FTP banners in plugin output, plus versioned CPEs from plugin 45590 |
| Advanced Port Scanner | its `<Advanced_Port_scanner>` export; splits the combined product+version field (e.g. `Microsoft IIS httpd 10.0`, `Samba smbd 4.6.2`) and fills service names from well-known ports |
| Any other XML | heuristics: elements with a port plus product/version attributes or child tags, the IP from the nearest parent, and banner text like `Server: Apache/2.4.49` |

## Metasploit workbench

The **Exploit** page lists the Metasploit modules tied to your exact-version findings, with RHOSTS/RPORT/CVE
pre-filled from the scan. For each module you can:

- **Run check** — runs the module's `check` method (non-intrusive verification).
- **Exploit / Run auxiliary** — runs the module. **LHOST** is auto-filled with this machine's IP for reverse payloads.
- **Copy resource script** — copies a ready `.rc` you can run with `msfconsole -r`.

**Safety model** (this launches real modules, so it is gated):

- Every run requires ticking **"I am authorised to test these targets."**
- Live exploitation is **off by default**. Start the server with `--allow-exploit` to enable the *Exploit* action;
  *check* always works:
  ```bash
  python3 run.py web --allow-exploit      # local requests only
  ```
- Even when enabled, exploitation is refused unless the request comes from **localhost**, and `--allow-exploit` is
  rejected together with a non-loopback `--host` — so an exposed UI can never fire exploits. Use an SSH tunnel.
- All module options are strictly validated before they reach the resource script.

## Output columns

`host, port, product, version, nvd_cpe, cve, cvss, severity, match_type (exact/range), match_detail (e.g. ">= 2.4.0, < 2.4.28"), conditional (NVD AND-config, only on a given platform), cisa_kev, msf_exploitable, msf_modules, exploitdb_ids, backport_warning`

## Project layout

```
run.py                 CLI: scan | web | update-db | check
cvecorr/parsers.py     Nmap / Nessus / generic XML -> services
cvecorr/cpe.py         CPE parsing, scanner product -> NVD vendor:product (ALIASES table)
cvecorr/versions.py    version cleaning + comparison
cvecorr/nvd.py         NVD API 2.0 client (rate limit, retries, cache)
cvecorr/matcher.py     exact/range matching against NVD configurations
cvecorr/exploits.py    Metasploit + Exploit-DB lookups
cvecorr/explain.py     plain-English title, summary, who can attack, how to fix
cvecorr/report.py      console / HTML dashboard / JSON / CSV
cvecorr/ui.py          shared styles for the dashboard and web pages
cvecorr/config.py      saved NVD API key
cvecorr/scanner.py     run nmap/rustscan/masscan/naabu -> Nmap XML (safe arg lists)
cvecorr/nuclei.py      run nuclei against parsed services, confirm matched CVEs
cvecorr/tlsscan.py     run sslscan/testssl.sh -> SSL/TLS findings (impact + fix)
cvecorr/tlsreport.py   SSL/TLS dashboard / JSON / CSV
cvecorr/ui.py          shared styles, branding and navigation
cvecorr/web.py         Flask UI: Scan, Upload, SSL/TLS, Nuclei, Exploit, About, Settings (+ login)
tests/                 offline tests: python3 -m unittest discover -s tests -v
```

**Adding products:** if a service shows "product not found in NVD", add the scanner's product name to `ALIASES` in `cvecorr/cpe.py` with NVD's vendor and product. You can find those on nvd.nist.gov under Products → CPE Search.

## Cross-platform

The code is plain Python 3.8+ with no Linux-only calls. On Windows or macOS, run `pip install -r requirements.txt` and then `python run.py update-db` to fetch the exploit databases, because the Kali paths will not exist there.

## About me

Built and maintained by **CyberDexter** — a penetration tester focused on offensive security, now expanding into
cloud and AI/LLM security. Red Dragon started as a personal upskilling project to make vulnerability triage faster
during engagements: turn a raw scan into a prioritised, plain-English, client-ready picture in minutes.

- **GitHub:** [@sallubhainfotech](https://github.com/sallubhainfotech)
- **Blog:** https://medium.com/@sulmanfarooq531
- **Website:** https://cyberdexter.io

Feedback, issues and pull requests are welcome. If Red Dragon is useful to you, a ⭐ on the repo is appreciated.

> Red Dragon is for **authorised security testing only**. See the notice at the top of this README.
