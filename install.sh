#!/usr/bin/env bash
# Red Dragon — prerequisite installer.
# Installs ONLY what this tool needs, and SKIPS anything already present.
#   bash install.sh
# Safe to re-run: every tool is checked first and skipped if found.
set -u

GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; DIM=$'\033[2m'; OFF=$'\033[0m'
ok(){   echo "${GREEN}[skip]${OFF} $1 already installed ($(command -v "$2"))"; }
add(){  echo "${YELLOW}[get ]${OFF} installing $1 …"; }
miss(){ echo "${RED}[warn]${OFF} $1"; }
have(){ command -v "$1" >/dev/null 2>&1; }

SUDO=""; [ "$(id -u)" -ne 0 ] && have sudo && SUDO="sudo"
APT=""; have apt-get && APT="$SUDO apt-get"

echo "=== Red Dragon prerequisites ==="
echo "${DIM}Checking what you already have; only missing tools are installed.${OFF}"
echo

# Refresh apt once (quietly) only if we have apt and may need it.
if [ -n "$APT" ]; then $APT update -qq 2>/dev/null || true; fi

apt_install(){ [ -n "$APT" ] && $APT install -y "$@" >/dev/null 2>&1; }

# ---------------------------------------------------------------- Python deps
echo "— Python packages"
if python3 -c "import requests, flask, defusedxml" 2>/dev/null; then
  echo "${GREEN}[skip]${OFF} python3 requests/flask/defusedxml present"
else
  add "python3 requests / flask / defusedxml"
  apt_install python3-requests python3-flask python3-defusedxml \
    || python3 -m pip install --quiet --break-system-packages requests flask defusedxml 2>/dev/null \
    || miss "install python packages manually: pip install requests flask defusedxml"
fi

# ---------------------------------------------------------------- nmap (required)
echo "— Nmap (service/version detection — required)"
if have nmap; then ok "nmap" nmap
else add "nmap"; apt_install nmap || miss "install nmap manually (https://nmap.org/download)"; fi

# ---------------------------------------------------------------- Metasploit
echo "— Metasploit Framework (exploit metadata + workbench)"
if have msfconsole; then ok "metasploit-framework" msfconsole
else
  add "metasploit-framework"
  apt_install metasploit-framework \
    || miss "install Metasploit manually (https://docs.metasploit.com/docs/using-metasploit/getting-started/nightly-installers.html)"
fi

# ---------------------------------------------------------------- Exploit-DB
echo "— Exploit-DB / searchsploit (local exploit correlation)"
if have searchsploit; then ok "exploitdb" searchsploit
else add "exploitdb"; apt_install exploitdb || miss "install exploitdb manually (https://gitlab.com/exploit-database/exploitdb)"; fi

# ---------------------------------------------------------------- Go (for ProjectDiscovery tools)
echo "— Go 1.21+ (needed to build Naabu/Nuclei if apt has no package)"
GO_OK=0
if have go; then ok "go" go; GO_OK=1
else
  add "golang"
  if apt_install golang && have go; then GO_OK=1
  else miss "Go not installed — get it from https://go.dev/dl/ (1.21+) if Naabu/Nuclei below fail"; fi
fi
# Make sure Go-installed binaries are on PATH for this run and future shells.
GOBIN="$(go env GOPATH 2>/dev/null)/bin"; [ -z "$GOBIN" ] && GOBIN="$HOME/go/bin"
case ":$PATH:" in *":$GOBIN:"*) :;; *) export PATH="$PATH:$GOBIN";; esac

# ---------------------------------------------------------------- libpcap (Naabu dependency)
echo "— libpcap (Naabu packet capture)"
if ldconfig -p 2>/dev/null | grep -q "libpcap"; then echo "${GREEN}[skip]${OFF} libpcap present"
else add "libpcap-dev"; apt_install libpcap-dev libpcap0.8 || miss "install libpcap-dev manually (Windows: Npcap)"; fi

# ---------------------------------------------------------------- Naabu (ProjectDiscovery)
echo "— Naabu (fast port discovery)"
if have naabu; then ok "naabu" naabu
else
  add "naabu"
  if apt_install naabu && have naabu; then :
  elif [ "$GO_OK" = "1" ]; then
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest 2>/dev/null \
      && echo "${GREEN}[ok  ]${OFF} naabu installed to $GOBIN" \
      || miss "naabu go install failed — check Go + libpcap"
  else miss "cannot install naabu without apt package or Go"; fi
fi

# ---------------------------------------------------------------- Nuclei (ProjectDiscovery)
echo "— Nuclei (runtime validation)"
if have nuclei; then ok "nuclei" nuclei
else
  add "nuclei"
  if apt_install nuclei && have nuclei; then :
  elif [ "$GO_OK" = "1" ]; then
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null \
      && echo "${GREEN}[ok  ]${OFF} nuclei installed to $GOBIN" \
      || miss "nuclei go install failed — check Go"
  else miss "cannot install nuclei without apt package or Go"; fi
fi
# Templates (only if nuclei is now available; cheap no-op when already current).
if have nuclei; then echo "  updating Nuclei templates…"; nuclei -update-templates >/dev/null 2>&1 || true; fi

# ---------------------------------------------------------------- Optional scanners
echo "— Optional extras (nice to have; skipped if absent)"
for pair in "rustscan:rustscan" "masscan:masscan" "sslscan:sslscan" "testssl.sh:testssl.sh"; do
  bin="${pair%%:*}"; pkg="${pair##*:}"
  if have "$bin"; then ok "$bin" "$bin"
  else apt_install "$pkg" && have "$bin" && echo "${GREEN}[ok  ]${OFF} $bin installed" || echo "${DIM}[opt ] $bin not installed (optional)${OFF}"; fi
done

[ -f run.py ] && chmod +x run.py 2>/dev/null || true

echo
echo "=== Summary ==="
for t in nmap msfconsole searchsploit naabu nuclei go; do
  if have "$t"; then echo "  ${GREEN}✓${OFF} $t"; else echo "  ${RED}✗${OFF} $t (missing)"; fi
done
if [ "$GOBIN" ] && ! (echo "$PATH" | grep -q "$GOBIN"); then
  echo "  ${YELLOW}!${OFF} add Go bins to PATH permanently:  echo 'export PATH=\$PATH:$GOBIN' >> ~/.zshrc"
fi
echo
echo "Next:"
echo "  1) python3 run.py key --set <your-nvd-api-key>   (free: https://nvd.nist.gov/developers/request-an-api-key)"
echo "  2) python3 run.py check                          (verifies everything above)"
echo "  3) python3 run.py web                            (open http://127.0.0.1:5000)"
echo
echo "${DIM}Note: Naabu/Nuclei SYN scanning needs root or CAP_NET_RAW; otherwise a slower connect scan is used.${OFF}"
