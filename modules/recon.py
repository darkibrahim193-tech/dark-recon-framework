"""[RECON] 1. Domain Recon  2. Person / OSINT Recon."""
import concurrent.futures
import re
import shutil
import socket
import urllib.parse

from . import common as c

SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2", "ns3",
    "blog", "shop", "api", "dev", "staging", "test", "admin", "portal",
    "vpn", "remote", "mx", "mx1", "mx2", "cpanel", "whm", "autodiscover",
    "m", "mobile", "app", "apps", "cdn", "static", "assets", "img",
    "images", "media", "files", "download", "docs", "support", "help",
    "forum", "news", "beta", "demo", "sandbox", "git", "gitlab", "jenkins",
    "ci", "jira", "wiki", "intranet", "internal", "secure", "login",
    "auth", "sso", "oauth", "account", "accounts", "dashboard", "panel",
    "server", "host", "cloud", "db", "database", "mysql", "sql", "backup",
    "old", "new", "v1", "v2", "rest", "graphql", "ws", "socket", "chat",
    "video", "stream", "live", "pay", "payment", "billing", "crm", "erp",
    "hr", "office", "exchange", "owa", "gateway", "proxy", "firewall",
]

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def whois_query(domain, timeout=10):
    """WHOIS via the whois command, else socket port 43 with one referral."""
    if shutil.which("whois"):
        rc, out = c.run_command(["whois", domain], timeout=60)
        if rc == 0 and out.strip():
            return out.strip()
    tld = domain.rsplit(".", 1)[-1].lower()
    server = {
        "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
        "org": "whois.pir.org", "io": "whois.nic.io", "co": "whois.nic.co",
        "bd": "whois.btcl.net.bd", "uk": "whois.nic.uk",
    }.get(tld, "whois.iana.org")
    text = _whois_socket(server, domain, timeout)
    referral = re.search(r"(?:ReferralServer|whois):\s*(?:whois://)?([\w.-]+)",
                         text, re.IGNORECASE)
    if referral and referral.group(1).lower() != server:
        deeper = _whois_socket(referral.group(1), domain, timeout)
        if deeper.strip():
            text = deeper
    return text.strip()


def _whois_socket(server, query, timeout):
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode())
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("utf-8", "replace")
    except OSError as exc:
        return f"WHOIS lookup failed: {exc}"


def check_wildcard(domain):
    probe = f"darkrecon-nonexistent-{abs(hash(domain)) % 99999}.{domain}"
    return bool(c.resolve_host(probe))


def enumerate_subdomains(domain, wordlist=None, threads=50):
    words = wordlist or SUBDOMAIN_WORDLIST
    found = []

    def check(word):
        host = f"{word}.{domain}"
        ips = c.resolve_host(host)
        return (host, ips) if ips else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        for result in pool.map(check, words):
            if result:
                found.append(result)
    return sorted(found)


def run_domain_recon():
    print(c.paint("\n[1] Domain Recon", c.C.BOLD))
    domain = c.ask("Enter domain (example.com): ").lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    if not c.is_valid_domain(domain):
        c.err("Invalid domain name.")
        return
    if c.is_metadata_target(domain):
        c.err("Cloud metadata endpoints are blocked.")
        return
    if not c.authorize(domain):
        return
    report = c.Report("domain-recon", f"Domain Recon: {domain}")

    report.section("DNS Records")
    for rtype in DNS_RECORD_TYPES:
        answers = c.dns_query(domain, rtype)
        if answers:
            for answer in answers:
                report.add(f"{rtype:6} {answer}")
        else:
            report.add(f"{rtype:6} (no records)")

    report.section("WHOIS")
    whois_text = whois_query(domain)
    interesting = [
        ln.strip() for ln in whois_text.splitlines()
        if re.match(r"(?i)(domain name|registrar|creation date|created|"
                    r"expiry|expiration|registry expiry|updated date|"
                    r"name server|status|registrant org)", ln.strip())
    ]
    for line in (interesting or whois_text.splitlines()[:30]):
        if line.strip():
            report.add(line.strip())

    report.section("Subdomain Enumeration")
    if check_wildcard(domain):
        report.add("Wildcard DNS detected: every subdomain resolves. "
                   "Results below need manual verification.")
    c.info(f"Checking {len(SUBDOMAIN_WORDLIST)} common subdomains...")
    found = enumerate_subdomains(domain)
    if found:
        for host, ips in found:
            report.add(f"{host} -> {', '.join(ips)}")
        report.add(f"Total subdomains found: {len(found)}")
    else:
        report.add("No subdomains found from the built-in wordlist.")
    report.save()


# --------------------------------------------------------------- person OSINT
PLATFORMS = [
    ("GitHub", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("Twitter/X", "https://x.com/{u}"),
    ("Instagram", "https://www.instagram.com/{u}/"),
    ("LinkedIn", "https://www.linkedin.com/in/{u}"),
    ("YouTube", "https://www.youtube.com/@{u}"),
    ("TikTok", "https://www.tiktok.com/@{u}"),
    ("Reddit", "https://www.reddit.com/user/{u}"),
    ("Telegram", "https://t.me/{u}"),
    ("Medium", "https://medium.com/@{u}"),
    ("Dev.to", "https://dev.to/{u}"),
]

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def valid_email(email):
    return bool(EMAIL_RE.match(email or ""))


def search_urls(query):
    q = urllib.parse.quote_plus(query)
    return [
        ("Google", f"https://www.google.com/search?q={q}"),
        ("Bing", f"https://www.bing.com/search?q={q}"),
        ("DuckDuckGo", f"https://duckduckgo.com/?q={q}"),
        ("GitHub users", f"https://github.com/search?q={q}&type=users"),
    ]


def check_username(username):
    """Public profile presence check. A 200 means a profile page may exist."""
    results = []

    def check(item):
        name, template = item
        url = template.format(u=urllib.parse.quote(username))
        resp = c.http_request(url, method="GET", timeout=8, max_bytes=4096)
        return name, url, resp["status"], resp["error"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(check, PLATFORMS))
    return results


def run_person_recon():
    print(c.paint("\n[2] Person / OSINT Recon", c.C.BOLD))
    c.info("Public information only: username presence and search links.")
    username = c.ask("Enter username (leave empty to skip): ")
    email = c.ask("Enter email (leave empty to skip): ")
    if not username and not email:
        c.err("Nothing to check.")
        return
    if username and not re.match(r"^[A-Za-z0-9_.-]{1,64}$", username):
        c.err("Invalid username characters.")
        return
    report = c.Report("person-osint", "Person / OSINT Recon")

    if username:
        report.section(f"Username presence: {username}")
        c.info("Checking public platforms...")
        for name, url, status, error in check_username(username):
            if status == 200:
                report.add(f"[POSSIBLE] {name}: {url}")
            elif status in (301, 302, 303, 307, 308):
                report.add(f"[REDIRECT {status}] {name}: {url}")
            elif status == 404:
                report.add(f"[not found] {name}")
            elif error:
                report.add(f"[check failed] {name}: {error}")
            else:
                report.add(f"[status {status}] {name}: {url}")
        report.add("Note: a POSSIBLE result means a public page answered; "
                   "verify manually that it belongs to the same person.")
        report.section("Search links")
        for name, url in search_urls(f'"{username}"'):
            report.add(f"{name}: {url}")

    if email:
        report.section(f"Email check: {email}")
        if not valid_email(email):
            report.add("Email format: INVALID")
        else:
            domain = email.rsplit("@", 1)[1]
            report.add("Email format: valid")
            mx = c.dns_query(domain, "MX")
            if mx:
                for record in mx:
                    report.add(f"MX: {record}")
                report.add("Mail server exists for this domain.")
            else:
                report.add("No MX records found for this domain.")
            for name, url in search_urls(f'"{email}"'):
                report.add(f"{name}: {url}")
    report.save()
