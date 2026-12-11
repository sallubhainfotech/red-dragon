#!/usr/bin/env bash
# One-time setup on Kali Linux. Run:  bash setup.sh
set -e
echo "[*] Installing Python packages and local exploit databases (needs sudo)"
sudo apt-get update -qq
sudo apt-get install -y python3-requests python3-flask python3-defusedxml exploitdb metasploit-framework nmap
echo "[*] Optional extra scanners (skip if you only want nmap):"
sudo apt-get install -y rustscan masscan amass 2>/dev/null || echo "    (rustscan/masscan/amass not in apt here - install manually if you want them)"
echo "[*] SSL/TLS scanners:"
sudo apt-get install -y sslscan testssl.sh 2>/dev/null || echo "    (install sslscan / testssl.sh manually if missing)"
chmod +x run.py
echo
echo "[+] Done. Next steps:"
echo "    1) Get a free NVD API key: https://nvd.nist.gov/developers/request-an-api-key"
echo "       python3 run.py key --set your-key-here   (or Settings in the web UI)"
echo "    2) python3 run.py check"
echo "    3) python3 run.py scan samples/sample_nmap.xml     (or your own nmap -sV -oX file)"
echo "    4) python3 run.py web    -> open http://127.0.0.1:5000 (Scan / Upload / Settings)"
