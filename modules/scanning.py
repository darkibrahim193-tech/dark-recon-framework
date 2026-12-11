"""[SCANNING] 3-7. Target lists, TCP scanning and Nmap integration."""
import concurrent.futures
import os
import socket

from . import common as c

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
    995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]
PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def generate_targets(spec):
    """CIDR / range / single IP / domain -> host list. Returns (hosts, err)."""
    spec = (spec or "").strip()
    if c.is_valid_domain(spec):
        ips = c.resolve_host(spec)
        if not ips:
            return None, f"could not resolve {spec}"
        return ips, ""
    return c.parse_cidr(spec)


def read_target_file(path):
    if not os.path.isfile(path):
        return None, f"file not found: {path}"
    targets = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    except OSError as exc:
        return None, str(exc)
    expanded = []
    for target in targets:
        hosts, error = generate_targets(target)
        if error:
            return None, f"{target}: {error}"
        expanded.extend(hosts)
        if len(expanded) > c.MAX_CIDR_HOSTS:
            return None, (f"target list exceeds {c.MAX_CIDR_HOSTS} hosts; "
                          "split it into smaller lists.")
    return c.dedupe(expanded), ""


def tcp_connect(host, port, timeout=2.0, grab_banner=True):
    """Return (port, banner) when open, else None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = ""
            if grab_banner:
                sock.settimeout(1.5)
                try:
                    if port in (80, 8080):
                        sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = sock.recv(256)
                    banner = data.decode("utf-8", "replace").strip()
                    banner = banner.splitlines()[0][:120] if banner else ""
                except OSError:
                    banner = ""
            return port, banner
    except OSError:
        return None


def scan_host(host, ports=None, timeout=2.0, threads=50):
    ports = ports or COMMON_PORTS
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(tcp_connect, host, p, timeout) for p in ports]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
    return sorted(open_ports)


def _scan_hosts_report(report, hosts):
    for host in hosts:
        if host in c.METADATA_IPS:
            report.add(f"{host}: blocked (cloud metadata)")
            continue
        c.info(f"Scanning {host} ({len(COMMON_PORTS)} common ports)...")
        open_ports = scan_host(host)
        if open_ports:
            for port, banner in open_ports:
                service = PORT_SERVICES.get(port, "unknown")
                line = f"{host}:{port} OPEN ({service})"
                if banner:
                    line += f"  banner: {banner}"
                report.add(line)
        else:
            report.add(f"{host}: no common ports open")


def run_generate_target_list():
    print(c.paint("\n[3] Generate Target List", c.C.BOLD))
    spec = c.ask("Enter CIDR / range / IP / domain "
                 "(e.g. 192.168.1.0/24 or 10.0.0.1-50): ")
    hosts, error = generate_targets(spec)
    if error:
        c.err(error)
        return
    report = c.Report("target-list", f"Target List: {spec}")
    for host in hosts:
        report.add(host)
    report.add(f"Total targets: {len(hosts)}")
    path = report.save()
    if path and c.ask_yes_no("Also save a clean list file for option 5?"):
        clean = path.replace(".txt", "-list.txt")
        try:
            with open(clean, "w", encoding="utf-8") as fh:
                fh.write("\n".join(hosts) + "\n")
            c.ok(f"Clean target list saved: {clean}")
        except OSError as exc:
            c.err(str(exc))


def run_cidr_scan():
    print(c.paint("\n[4] CIDR Range Scan", c.C.BOLD))
    spec = c.ask("Enter CIDR range (e.g. 192.168.1.0/24): ")
    hosts, error = c.parse_cidr(spec)
    if error:
        c.err(error)
        return
    if not c.authorize(spec):
        return
    report = c.Report("cidr-scan", f"CIDR Scan: {spec}")
    report.add(f"Hosts to scan: {len(hosts)}")
    _scan_hosts_report(report, hosts)
    report.save()


def run_list_scan():
    print(c.paint("\n[5] List-based Scan", c.C.BOLD))
    path = c.ask("Enter path to target list file (one target per line): ")
    hosts, error = read_target_file(path)
    if error:
        c.err(error)
        return
    if not c.authorize(f"{len(hosts)} hosts from {path}"):
        return
    report = c.Report("list-scan", f"List Scan: {path}")
    report.add(f"Hosts to scan: {len(hosts)}")
    _scan_hosts_report(report, hosts)
    report.save()


def run_single_scan():
    print(c.paint("\n[6] Single IP / Range / URL Scan", c.C.BOLD))
    target = c.ask("Enter IP, range, domain or URL: ")
    if target.startswith(("http://", "https://")) or "/" in target.split(".")[-1]:
        url = c.normalize_url(target)
        if not url:
            c.err("Invalid URL.")
            return
        if not c.authorize(url):
            return
        report = c.Report("single-scan", f"URL Scan: {url}")
        resp = c.http_request(url)
        if resp["error"]:
            report.add(f"Request failed: {resp['error']}")
        else:
            report.add(f"Status: {resp['status']}")
            for name, value in resp["header_list"]:
                report.add(f"{name}: {value}")
            report.add(f"Body size: {len(resp['body'])} bytes")
            title = _extract_title(resp["body"])
            if title:
                report.add(f"Page title: {title}")
        report.save()
        return
    hosts, error = generate_targets(target)
    if error:
        c.err(error)
        return
    if not c.authorize(target):
        return
    report = c.Report("single-scan", f"Scan: {target}")
    _scan_hosts_report(report, hosts)
    report.save()


def _extract_title(body):
    import re
    match = re.search(rb"<title[^>]*>(.*?)</title>", body or b"",
                      re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1).decode("utf-8", "replace").strip()[:200]
    return ""


NMAP_PROFILES = {
    "1": ("Quick scan (top 100 ports)", ["-T4", "--top-ports", "100"]),
    "2": ("Service + version detection", ["-sV", "-T4"]),
    "3": ("Safe NSE scripts (banner, http-title, ssl-cert, http-headers)",
          ["-sV", "--script", "banner,http-title,ssl-cert,http-headers"]),
    "4": ("Full TCP port scan", ["-p-", "-T4"]),
    "5": ("OS detection (needs root)", ["-O", "-T4"]),
}


def build_nmap_args(profile_key, target):
    profile = NMAP_PROFILES.get(profile_key)
    if not profile:
        return None
    return ["nmap"] + profile[1] + [target]


def run_nmap():
    print(c.paint("\n[7] Nmap + NSE Scripts", c.C.BOLD))
    if not c.check_dep("nmap"):
        return
    target = c.ask("Enter target IP / domain / CIDR: ")
    valid, why = c.validate_target_token(target)
    if not valid or not (c.is_valid_ip(target) or c.is_valid_domain(target)
                         or "/" in target):
        c.err(f"Invalid target. {why}")
        return
    if "/" in target:
        _, error = c.parse_cidr(target)
        if error:
            c.err(error)
            return
    for key, (name, _) in NMAP_PROFILES.items():
        print(f"  {key}. {name}")
    choice = c.ask("Select profile [1-5]: ")
    args = build_nmap_args(choice, target)
    if not args:
        c.err("Invalid profile selection.")
        return
    if not c.authorize(target):
        return
    report = c.Report("nmap", f"Nmap: {target}")
    report.add("Command: " + " ".join(args))
    c.info("Running nmap, please wait...")
    rc, out = c.run_command(args, timeout=900)
    for line in out.splitlines():
        report.add(line)
    report.add(f"Exit code: {rc}")
    report.save()
