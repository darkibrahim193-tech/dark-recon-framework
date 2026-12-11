#!/usr/bin/env bash
# DARK-RECON-FRAMEWORK v4.0.6 installer
# By DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert
# Core tool needs only Python 3.8+ (standard library).
# Optional external tools: nmap, nikto, whois, dig, curl.
set -e
cd "$(dirname "$0")"
chmod +x dark-recon.sh

echo "[*] Checking Python 3..."
if command -v python3 >/dev/null 2>&1; then
    echo "[+] $(python3 --version)"
else
    echo "[-] python3 not found. Install it first:"
    echo "    Kali/Parrot/NetHunter/Debian: sudo apt install python3"
    echo "    Arch Linux:                    sudo pacman -S python"
    echo "    Phone terminal (root-free):    pkg install python"
    exit 1
fi

echo "[*] Checking optional tools (nmap, nikto, whois, dig, curl)..."
MISSING=""
for tool in nmap nikto whois dig curl; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "[+] $tool found"
    else
        echo "[!] $tool not found (optional, used by some menu options)"
        MISSING="$MISSING $tool"
    fi
done

if [ -n "$MISSING" ]; then
    echo
    echo "Install the optional tools with one of:"
    echo "    Kali/Parrot/NetHunter/Debian: sudo apt install nmap nikto whois dnsutils curl"
    echo "    Arch Linux:                    sudo pacman -S nmap nikto whois bind curl"
    echo "    Phone terminal (root-free):    pkg install nmap nikto whois dnsutils curl"
fi

mkdir -p output
[ -f config/config.yaml ] || cp config/config.yaml.example config/config.yaml 2>/dev/null || true
echo
echo "[+] DARK-RECON-FRAMEWORK v4.0.6 is ready."
echo "[+] Run it with: ./dark-recon.sh"
