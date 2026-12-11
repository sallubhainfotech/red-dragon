#!/usr/bin/env bash
# Red Dragon setup. This now delegates to install.sh, which checks what you
# already have and installs only what is missing (nmap, metasploit, exploitdb,
# Go, libpcap, Naabu, Nuclei, and optional extra scanners). Safe to re-run.
cd "$(dirname "$0")"
exec bash install.sh
