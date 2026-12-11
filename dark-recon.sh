#!/usr/bin/env bash
# DARK-RECON-FRAMEWORK v4.0.6 - main entry point
# By DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert
set -e
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
    echo "[-] python3 is not installed."
    echo "    Kali/Parrot/NetHunter/Debian: sudo apt install python3"
    echo "    Arch Linux:                    sudo pacman -S python"
    echo "    Phone terminal (root-free):    pkg install python"
    exit 1
fi
exec python3 main.py "$@"
