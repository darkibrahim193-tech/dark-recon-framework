"""Shared helpers for DARK-RECON-FRAMEWORK.

Validation, authorization gate, logging, HTTP helper, DNS helper,
dependency checks and configuration loading. English only.
"""
import ipaddress
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

VERSION = "4.0.6"
BRAND = "DARK IBRAHIM"
GITHUB_REPO = "darkibrahim193-tech/dark-recon-framework"
WEBSITE = "https://darkibrahim193-tech.github.io/"

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
CONFIG_DIR = os.path.join(BASE_DIR, "config")

MAX_CIDR_HOSTS = 1024
MAX_BULK_URLS = 20
HTTP_TIMEOUT = 10
MAX_BODY_BYTES = 512 * 1024

METADATA_IPS = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

# ---------------------------------------------------------------- colors
def _color_enabled():
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()

class C:
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

def paint(text, color):
    if _color_enabled():
        return f"{color}{text}{C.RESET}"
    return text

def ok(text):
    print(paint(f"[+] {text}", C.GREEN))

def info(text):
    print(paint(f"[*] {text}", C.CYAN))

def warn(text):
    print(paint(f"[!] {text}", C.YELLOW))

def err(text):
    print(paint(f"[-] {text}", C.RED))

BANNER_ART = [
    r" ___   _   ___  _  __  ___  ___  ___  ___  _  _",
    r"|   \ /_\ | _ \| |/ / | _ \| __|/ __/ _ \| \| |",
    r"| |) / _ \|   /| ' <  |   /| _|| (_| (_) | .` |",
    r"|___/_/ \_\_|_\_|_\_\ |_|_\|___|\___\___/|_|\_|",
]

BANNER_WIDTH = 52

def _boxed(text, color):
    inner = BANNER_WIDTH - 2
    return (paint("║", C.CYAN) + paint(text.center(inner), color)
            + paint("║", C.CYAN))

def show_banner():
    inner = BANNER_WIDTH - 2
    print()
    print(paint("╔" + "═" * inner + "╗", C.CYAN))
    art_width = max(len(line) for line in BANNER_ART)
    left = (inner - art_width) // 2
    for line in BANNER_ART:
        body = (" " * left + line).ljust(inner)
        print(paint("║", C.CYAN) + paint(body, C.BOLD + C.GREEN)
              + paint("║", C.CYAN))
    print(paint("╠" + "═" * inner + "╣", C.CYAN))
    print(_boxed(f"DARK-RECON-FRAMEWORK  |  v{VERSION}", C.BOLD + C.YELLOW))
    print(_boxed(f"By {BRAND} - Bug Bounty Hunter", C.CYAN))
    print(_boxed("Cyber Security Expert", C.CYAN))
    print(_boxed("Authorized testing and bug bounty use only.", C.YELLOW))
    print(paint("╚" + "═" * inner + "╝", C.CYAN))
    print()

# ---------------------------------------------------------------- prompts
def ask(prompt):
    try:
        return input(paint(prompt, C.CYAN)).strip()
    except KeyboardInterrupt:
        print()
        return ""

def ask_yes_no(prompt, default=False):
    suffix = " [y/N]: " if not default else " [Y/n]: "
    answer = ask(prompt + suffix).lower()
    if not answer:
        return default
    return answer in ("y", "yes")

def authorize(target):
    """Explicit authorization gate before any active probing."""
    print()
    warn(f"Target: {target}")
    warn("Only test systems you own or have written permission to test.")
    if ask_yes_no("Do you have authorization to test this target?"):
        return True
    err("Authorization not confirmed. Operation cancelled.")
    return False

# ---------------------------------------------------------------- validation
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_SHELL_META = set(";&|`$(){}<>\\\n\r\t '\"!*?~#")

def is_valid_domain(value):
    if not value or len(value) > 253:
        return False
    return bool(_DOMAIN_RE.match(value.rstrip(".")))

def is_valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False

def is_metadata_target(value):
    """Block cloud metadata endpoints from every active check."""
    if not value:
        return False
    v = value.strip().lower()
    host = v
    if "://" in v:
        host = urllib.parse.urlparse(v).hostname or ""
    host = host.strip("[]").rstrip(".")
    if host in METADATA_HOSTS or host in METADATA_IPS:
        return True
    if is_valid_ip(host) and host in METADATA_IPS:
        return True
    return False

def validate_target_token(value):
    """Reject shell metacharacters and option-injection style input."""
    if not value:
        return False, "empty target"
    if value.startswith("-"):
        return False, "target must not start with '-'"
    bad = [ch for ch in value if ch in _SHELL_META]
    if bad:
        return False, f"target contains invalid character: {bad[0]!r}"
    if is_metadata_target(value):
        return False, "cloud metadata endpoints are blocked"
    return True, ""

def normalize_url(value, default_scheme="https"):
    """Return a normalized http(s) URL or None when invalid."""
    if not value:
        return None
    value = value.strip()
    if any(ch in value for ch in " \t\n\r"):
        return None
    if "://" not in value:
        value = f"{default_scheme}://{value}"
    try:
        parts = urllib.parse.urlparse(value)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    host = parts.hostname
    if not host:
        return None
    if not (is_valid_domain(host) or is_valid_ip(host) or host == "localhost"):
        return None
    if is_metadata_target(value):
        return None
    return value

def parse_cidr(value, max_hosts=MAX_CIDR_HOSTS):
    """Parse CIDR / range / single IP into a host list with a hard cap.

    Returns (hosts, error). Accepts '10.0.0.0/24', '10.0.0.1-10.0.0.20',
    '10.0.0.1-20' and a single IP.
    """
    value = (value or "").strip()
    if not value:
        return None, "empty range"
    valid, why = validate_target_token(value)
    if not valid:
        return None, why
    hosts = []
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            count = net.num_addresses
            if count > max_hosts:
                return None, (f"range has {count} addresses; maximum allowed "
                              f"is {max_hosts}. Use a smaller range.")
            hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
        elif "-" in value:
            start_s, end_s = value.split("-", 1)
            start = ipaddress.ip_address(start_s.strip())
            end_s = end_s.strip()
            if is_valid_ip(end_s):
                end = ipaddress.ip_address(end_s)
            elif end_s.isdigit() and start.version == 4:
                parts = str(start).split(".")
                parts[3] = end_s
                end = ipaddress.ip_address(".".join(parts))
            else:
                return None, "invalid range end"
            if int(end) < int(start):
                return None, "range end is before range start"
            count = int(end) - int(start) + 1
            if count > max_hosts:
                return None, (f"range has {count} addresses; maximum allowed "
                              f"is {max_hosts}. Use a smaller range.")
            hosts = [str(ipaddress.ip_address(int(start) + i)) for i in range(count)]
        elif is_valid_ip(value):
            hosts = [value]
        else:
            return None, "not a valid IP, CIDR or range"
    except ValueError as exc:
        return None, f"invalid range: {exc}"
    blocked = [h for h in hosts if h in METADATA_IPS]
    if blocked:
        hosts = [h for h in hosts if h not in METADATA_IPS]
        if not hosts:
            return None, "cloud metadata endpoints are blocked"
    return hosts, ""

def dedupe(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out

# ---------------------------------------------------------------- config
def _parse_simple_yaml(text):
    """Parse the flat key: value subset used by config.yaml.example."""
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        value = value.split("#", 1)[0].strip().strip('"').strip("'")
        if value.lower() in ("true", "false"):
            value = value.lower() == "true"
        elif value.isdigit():
            value = int(value)
        data[key.strip()] = value
    return data

def load_config():
    """config/config.yaml (optional) + DARKRECON_* environment overrides."""
    config = {
        "timeout": HTTP_TIMEOUT,
        "threads": 50,
        "output_dir": OUTPUT_DIR,
        "user_agent": f"DARK-RECON-FRAMEWORK/{VERSION} (authorized testing)",
    }
    path = os.path.join(CONFIG_DIR, "config.yaml")
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                config.update(_parse_simple_yaml(fh.read()))
        except OSError:
            pass
    for key in list(config):
        env = os.environ.get(f"DARKRECON_{key.upper()}")
        if env is not None:
            config[key] = int(env) if str(config[key]).isdigit() else env
    return config

CONFIG = load_config()

# ---------------------------------------------------------------- reporting
class Report:
    """Collects output lines and saves a timestamped file in output/."""

    def __init__(self, module_name, title):
        self.module_name = module_name
        self.lines = [
            f"DARK-RECON-FRAMEWORK v{VERSION} - {title}",
            f"By {BRAND}",
            f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "-" * 60,
        ]

    def add(self, line=""):
        self.lines.append(str(line))
        print(line)

    def section(self, title):
        self.add()
        self.add(f"== {title} ==")

    def save(self):
        out_dir = CONFIG.get("output_dir") or OUTPUT_DIR
        if not os.path.isabs(out_dir):
            out_dir = os.path.join(BASE_DIR, out_dir)
        try:
            os.makedirs(out_dir, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            path = os.path.join(out_dir, f"{self.module_name}-{stamp}.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(self.lines) + "\n")
            ok(f"Report saved: {path}")
            return path
        except OSError as exc:
            err(f"Could not save report: {exc}")
            return None

# ---------------------------------------------------------------- dependencies
INSTALL_HINTS = {
    "nmap": ("sudo apt install nmap", "sudo pacman -S nmap", "pkg install nmap"),
    "nikto": ("sudo apt install nikto", "sudo pacman -S nikto", "pkg install nikto"),
    "curl": ("sudo apt install curl", "sudo pacman -S curl", "pkg install curl"),
    "whois": ("sudo apt install whois", "sudo pacman -S whois", "pkg install whois"),
    "dig": ("sudo apt install dnsutils", "sudo pacman -S bind", "pkg install dnsutils"),
    "docker": ("sudo apt install docker.io", "sudo pacman -S docker", "-"),
    "podman": ("sudo apt install podman", "sudo pacman -S podman", "-"),
}

def check_dep(name, required=True):
    """Return path if present; otherwise print install suggestions."""
    path = shutil.which(name)
    if path:
        return path
    level = err if required else warn
    level(f"'{name}' is not installed.")
    hints = INSTALL_HINTS.get(name)
    if hints:
        print("  Install it with one of:")
        print(f"    Kali/Parrot/NetHunter/Debian: {hints[0]}")
        print(f"    Arch Linux:                    {hints[1]}")
        if hints[2] != "-":
            print(f"    Phone terminal (root-free):    {hints[2]}")
    return None

def run_command(args, timeout=300):
    """Run a command with list args only. Returns (rc, stdout+stderr)."""
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return -1, f"Command timed out after {timeout}s."
    except OSError as exc:
        return -1, f"Could not run {args[0]}: {exc}"

# ---------------------------------------------------------------- HTTP
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def http_request(url, method="GET", headers=None, timeout=None,
                 max_bytes=MAX_BODY_BYTES):
    """Single HTTP request, redirects are NOT followed automatically.

    Returns dict: status, headers (lowercase name -> value), header_list,
    body (bytes, capped), url, error.
    """
    timeout = timeout or int(CONFIG.get("timeout", HTTP_TIMEOUT))
    result = {"status": None, "headers": {}, "header_list": [],
              "body": b"", "url": url, "error": None}
    if is_metadata_target(url):
        result["error"] = "cloud metadata endpoints are blocked"
        return result
    req_headers = {"User-Agent": CONFIG.get("user_agent", "DARK-RECON")}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, method=method, headers=req_headers)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as resp:
            result["status"] = resp.status
            result["header_list"] = list(resp.headers.items())
            result["body"] = resp.read(max_bytes)
    except urllib.error.HTTPError as exc:
        result["status"] = exc.code
        result["header_list"] = list(exc.headers.items()) if exc.headers else []
        try:
            result["body"] = exc.read(max_bytes)
        except Exception:
            result["body"] = b""
    except Exception as exc:  # DNS, TLS, timeout, refused, ...
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    for name, value in result["header_list"]:
        key = name.lower()
        if key in result["headers"]:
            result["headers"][key] += ", " + value
        else:
            result["headers"][key] = value
    return result

def header_values(resp, name):
    return [v for k, v in resp["header_list"] if k.lower() == name.lower()]

# ---------------------------------------------------------------- DNS
_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
           "MX": 15, "TXT": 16, "AAAA": 28}

def _encode_dns_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii", "ignore")
    return out + b"\x00"

def _decode_dns_name(data, offset):
    labels = []
    jumped = False
    jump_offset = None
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                jump_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (jump_offset if jumped else offset)

def dns_query_stdlib(name, rtype, server="8.8.8.8", timeout=5):
    """Minimal DNS query over UDP using only the standard library."""
    qtype = _QTYPES.get(rtype.upper())
    if not qtype:
        return []
    txid = int(time.time()) & 0xFFFF
    packet = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    packet += _encode_dns_name(name) + struct.pack(">HH", qtype, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return []
    if len(data) < 12:
        return []
    _, _, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    for _ in range(qd):
        _, offset = _decode_dns_name(data, offset)
        offset += 4
    answers = []
    for _ in range(an):
        if offset >= len(data):
            break
        _, offset = _decode_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype_code, _, _, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata_start = offset
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        try:
            if rtype_code == 1 and rdlen == 4:
                answers.append(socket.inet_ntoa(rdata))
            elif rtype_code == 28 and rdlen == 16:
                answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif rtype_code in (2, 5, 12):
                answers.append(_decode_dns_name(data, rdata_start)[0])
            elif rtype_code == 15 and rdlen > 2:
                pref = struct.unpack(">H", rdata[:2])[0]
                answers.append(f"{pref} {_decode_dns_name(data, rdata_start + 2)[0]}")
            elif rtype_code == 16:
                texts = []
                pos = 0
                while pos < len(rdata):
                    ln = rdata[pos]
                    texts.append(rdata[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
                    pos += 1 + ln
                answers.append("".join(texts))
            elif rtype_code == 6:
                mname, pos = _decode_dns_name(data, rdata_start)
                rname, _ = _decode_dns_name(data, pos)
                answers.append(f"{mname} {rname}")
        except Exception:
            continue
    return answers

def dns_query(name, rtype):
    """dig when available, stdlib DNS otherwise, getaddrinfo for A."""
    if shutil.which("dig"):
        rc, out = run_command(
            ["dig", "+short", "+time=5", "+tries=1", name, rtype], timeout=20)
        if rc == 0:
            return [ln.strip() for ln in out.splitlines() if ln.strip()]
    answers = dns_query_stdlib(name, rtype)
    if answers:
        return answers
    if rtype.upper() == "A":
        try:
            infos = socket.getaddrinfo(name, None, socket.AF_INET)
            return dedupe([i[4][0] for i in infos])
        except OSError:
            return []
    return []

def resolve_host(name):
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET)
        return dedupe([i[4][0] for i in infos])
    except OSError:
        return []

# ---------------------------------------------------------------- misc
_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key ID"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "API secret key"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key"),
    (re.compile(r"(?i)(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
     "Hardcoded credential assignment"),
]

def find_secrets(text):
    """Return [(label, redacted_match)] - secrets are never shown in full."""
    found = []
    for pattern, label in _SECRET_PATTERNS:
        for match in pattern.finditer(text or ""):
            value = match.group(0)
            redacted = value[:4] + "***REDACTED***" if len(value) > 4 else "***"
            found.append((label, redacted))
    return found

def pause():
    ask("\nPress Enter to return to the menu...")
