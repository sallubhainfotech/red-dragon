#!/usr/bin/env bash
# One-time setup on Kali Linux. Run:  bash setup.sh
set -e
echo "[*] Installing Python packages and local exploit databases (needs sudo)"
sudo apt-get update -qq
sudo apt-get install -y python3-requests python3-flask python3-defusedxml exploitdb metasploit-framework nmap
echo "[*] Optional extra scanners (skip if you only want nmap):"
sudo apt-get install -y rustscan masscan 2>/dev/null || echo "    (rustscan/masscan not in apt here - install manually if you want them)"
echo "[*] SSL/TLS scanners:"
sudo apt-get install -y sslscan testssl.sh 2>/dev/null || echo "    (install sslscan / testssl.sh manually if missing)"

# --- Naabu + Nuclei (ProjectDiscovery). Need Go 1.21+, libpcap and nmap. ---
echo "[*] Naabu / Nuclei prerequisites (Go 1.21+, libpcap, nmap):"
sudo apt-get install -y golang libpcap-dev 2>/dev/null || echo "    (install golang + libpcap-dev manually)"
echo "[*] Naabu + Nuclei (via apt if available, else 'go install'):"
if ! sudo apt-get install -y naabu nuclei 2>/dev/null; then
  if command -v go >/dev/null 2>&1; then
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest || echo "    (naabu go install failed)"
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || echo "    (nuclei go install failed)"
    echo "    Add Go binaries to PATH:  export PATH=\$PATH:\$HOME/go/bin   (add to ~/.zshrc or ~/.bashrc)"
  else
    echo "    (Go not found - install Go 1.21+ then: go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest)"
  fi
fi
command -v nuclei >/dev/null 2>&1 && { echo "[*] Updating Nuclei templates:"; nuclei -update-templates 2>/dev/null || true; }
echo "    Note: Naabu SYN scanning needs root or CAP_NET_RAW; otherwise it falls back to a slower connect scan."
chmod +x run.py
echo
echo "[+] Done. Next steps:"
echo "    1) Get a free NVD API key: https://nvd.nist.gov/developers/request-an-api-key"
echo "       python3 run.py key --set your-key-here   (or Settings in the web UI)"
echo "    2) python3 run.py check"
echo "    3) python3 run.py scan samples/sample_nmap.xml     (or your own nmap -sV -oX file)"
echo "    4) python3 run.py web    -> open http://127.0.0.1:5000 (Scan / Upload / SSL-TLS / Nuclei / Exploit / Settings)"
