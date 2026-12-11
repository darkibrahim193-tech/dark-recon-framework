<p align="center"><img src="logo.jpg" alt="DARK IBRAHIM" width="180"></p>

# DARK-RECON-FRAMEWORK v4.0.6

**By DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert**

An interactive CLI recon menu framework for authorized penetration testing
and bug bounty work. One menu, 22 professional modules: domain and OSINT
recon, network scanning, web checks, API/cloud/container security, JWT/OAuth
review, WAF detection and more. Every run saves a timestamped report in the
`output/` folder.

- GitHub: https://github.com/darkibrahim193-tech/dark-recon-framework
- Website: https://darkibrahim193-tech.github.io/
- Telegram: @Hunter_1B4H14
- License: MIT
- Platforms: Kali Linux, Parrot OS, NetHunter, Arch Linux, root-free phone
  terminal environments
- Core engine: Python 3.8+ standard library, zero third-party dependencies

## Demo

<p align="center"><img src="demo.png" alt="DARK-RECON-FRAMEWORK menu" width="420"></p>

## Menu

```
[RECON]
 1. Domain Recon (subdomains, WHOIS, DNS)
 2. Person / OSINT Recon

[SCANNING]
 3. Generate Target List
 4. CIDR Range Scan
 5. List-based Scan
 6. Single IP / Range / URL Scan
 7. Nmap + NSE Scripts

[WEB]
 8. IDOR Check
 9. Open Multiple URLs in Browser
10. Nikto Scan
11. SSL/TLS Check

[DEV/API SECURITY]
12. API Security Test
13. Cloud Security Check
14. Container Security Check
15. OAuth / JWT Security
16. Open Redirect Scanner
17. Sensitive Information Leak Finder
18. WAF Detection
19. Web & API Combined Scan

[MISC]
20. XML Parse Tool
21. Payload Generator
22. Update Check
23. Exit
```

## Features

- **Domain Recon** — DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA), WHOIS
  lookup, and concurrent subdomain enumeration with wildcard detection.
- **Person / OSINT Recon** — public username presence checks across 11
  platforms, email format + MX verification, ready-made search links.
- **Scanning** — target list generation from CIDR/range/domain, concurrent
  TCP connect scanning with banner grabbing, list-based scans, and Nmap
  profiles including safe NSE scripts (banner, http-title, ssl-cert,
  http-headers).
- **Web** — IDOR comparison with status/size/hash analysis, bulk URL opener,
  Nikto integration, and full SSL/TLS certificate inspection (protocol,
  cipher, SANs, expiry, hostname match). A local SSL-INSPECTOR install next
  to this folder is detected and offered automatically.
- **Dev/API Security** — API header/CORS/OPTIONS/rate-limit checks, cloud
  provider fingerprinting and storage bucket public-access status checks,
  Dockerfile and docker-compose static analysis, JWT decoding with claim
  review and OAuth authorization URL review (a local DARK-JWT-INSPECTOR
  install is detected and offered), open redirect scanning, sensitive
  information leak finding with secret redaction, WAF fingerprinting, and a
  combined web & API posture score.
- **Misc** — XXE-safe XML parsing with tag search, unique-marker payload
  generation with encoding transforms, and a GitHub release update check.
- Every active scan asks for explicit authorization confirmation first.
- Timestamped reports are saved to `output/` after every module run.
- Configuration through `config/config.yaml` and `DARKRECON_*` environment
  variables. No API keys or secrets are stored in the code.

## Installation

### Kali Linux / Parrot OS / NetHunter / Debian

```bash
sudo apt update
sudo apt install python3 nmap nikto whois dnsutils curl
git clone https://github.com/darkibrahim193-tech/dark-recon-framework.git
cd dark-recon-framework
chmod +x dark-recon.sh install.sh
./install.sh
./dark-recon.sh
```

### Arch Linux

```bash
sudo pacman -S python nmap nikto whois bind curl
git clone https://github.com/darkibrahim193-tech/dark-recon-framework.git
cd dark-recon-framework
chmod +x dark-recon.sh install.sh
./install.sh
./dark-recon.sh
```

### Phone terminal (root-free)

```bash
pkg install python nmap nikto whois dnsutils curl
git clone https://github.com/darkibrahim193-tech/dark-recon-framework.git
cd dark-recon-framework
chmod +x dark-recon.sh install.sh
./install.sh
./dark-recon.sh
```

The core framework runs with Python 3 alone. Nmap and Nikto power menu
options 7 and 10; `whois` and `dig` are used when present, with built-in
fallbacks otherwise.

## Usage

Run `./dark-recon.sh`, pick a number from the menu, and follow the prompts.
Reports land in `output/` with a timestamp in the file name.

```bash
./dark-recon.sh --version
./dark-recon.sh --help
```

Optional configuration: copy `config/config.yaml.example` to
`config/config.yaml`, or export environment variables such as
`DARKRECON_TIMEOUT=15`. For the IDOR check with your own test account, export
`DARKRECON_AUTH_HEADER` with your authorization header value.

## Project structure

```
dark-recon-framework/
├── dark-recon.sh        # main entry point
├── main.py              # menu controller
├── modules/
│   ├── common.py        # validation, authorization gate, HTTP/DNS, reports
│   ├── recon.py         # options 1-2
│   ├── scanning.py      # options 3-7
│   ├── web.py           # options 8-11
│   ├── devsec.py        # options 12-19
│   └── misc.py          # options 20-22
├── config/              # config.yaml.example, .env.example
├── output/              # timestamped reports
├── tests/               # offline unit tests
├── install.sh
├── requirements.txt
├── LICENSE
└── README.md
```

## Disclaimer

This tool is strictly for authorized penetration testing and bug bounty work
on systems you own or have written permission to test. Using it against any
system without permission is illegal. DARK IBRAHIM is not responsible for any
misuse of this tool.

---

# বাংলা নির্দেশিকা

**DARK-RECON-FRAMEWORK v4.0.6 — তৈরি করেছেন DARK IBRAHIM, Bug Bounty Hunter
& Cyber Security Expert**

এটি একটি ইন্টারঅ্যাক্টিভ CLI রিকন মেনু ফ্রেমওয়ার্ক, অনুমোদিত পেনিট্রেশন
টেস্টিং ও বাগ বাউন্টি কাজের জন্য। একটি মেনুতেই ২২টি প্রফেশনাল মডিউল:
ডোমেইন ও OSINT রিকন, নেটওয়ার্ক স্ক্যানিং, ওয়েব চেক, API/ক্লাউড/কন্টেইনার
সিকিউরিটি, JWT/OAuth রিভিউ, WAF ডিটেকশনসহ আরও অনেক কিছু। প্রতিটি রানের
রিপোর্ট টাইমস্ট্যাম্পসহ `output/` ফোল্ডারে সেভ হয়।

## ইনস্টলেশন

Kali Linux / Parrot OS / NetHunter-এ:

```bash
sudo apt update
sudo apt install python3 nmap nikto whois dnsutils curl
git clone https://github.com/darkibrahim193-tech/dark-recon-framework.git
cd dark-recon-framework
chmod +x dark-recon.sh install.sh
./install.sh
./dark-recon.sh
```

Arch Linux-এ `sudo pacman -S python nmap nikto whois bind curl` এবং ফোনের
রুট-ফ্রি টার্মিনালে `pkg install python nmap nikto whois dnsutils curl`
ব্যবহার করুন, তারপর উপরের বাকি কমান্ডগুলো একইভাবে চালান।

## ব্যবহার

`./dark-recon.sh` চালিয়ে মেনু থেকে নম্বর সিলেক্ট করুন এবং নির্দেশনা অনুসরণ
করুন। প্রতিটি অ্যাক্টিভ স্ক্যানের আগে অনুমতির নিশ্চিতকরণ চাওয়া হয়। রিপোর্ট
`output/` ফোল্ডারে পাবেন।

## ডিসক্লেইমার

এই টুল শুধুমাত্র অনুমোদিত পেনিট্রেশন টেস্টিং ও বাগ বাউন্টি কাজের জন্য —
নিজের সিস্টেমে অথবা লিখিত অনুমতি আছে এমন সিস্টেমেই ব্যবহার করুন। অনুমতি
ছাড়া কোনো সিস্টেমে এই টুল ব্যবহার করা বেআইনি। কোনো অপব্যবহারের জন্য
DARK IBRAHIM দায়ী থাকবেন না।

**Follow DARK IBRAHIM for more tools.**
