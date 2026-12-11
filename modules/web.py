"""[WEB] 8. IDOR  9. Bulk URL opener  10. Nikto  11. SSL/TLS check."""
import hashlib
import os
import socket
import ssl
import subprocess
import urllib.parse
import webbrowser
from datetime import datetime, timezone

from . import common as c


# ------------------------------------------------------------------- IDOR
def compare_responses(baseline, candidate):
    """Pure comparison logic. Returns (verdict, reasons)."""
    reasons = []
    if baseline["error"] or candidate["error"]:
        return "INCONCLUSIVE", ["one of the requests failed"]
    if candidate["status"] in (401, 403, 404):
        return "PROTECTED", [f"candidate returned {candidate['status']}"]
    if candidate["status"] != baseline["status"]:
        reasons.append(f"status differs: {baseline['status']} vs "
                       f"{candidate['status']}")
    base_hash = hashlib.sha256(baseline["body"]).hexdigest()
    cand_hash = hashlib.sha256(candidate["body"]).hexdigest()
    if base_hash == cand_hash:
        reasons.append("response bodies are identical")
        return "SAME CONTENT", reasons
    size_diff = abs(len(baseline["body"]) - len(candidate["body"]))
    reasons.append(f"body size: {len(baseline['body'])} vs "
                   f"{len(candidate['body'])} bytes (diff {size_diff})")
    if candidate["status"] == 200 and baseline["status"] == 200:
        reasons.append("both returned 200 with different content; if the "
                       "second object belongs to another user, this is an "
                       "IDOR POTENTIAL CANDIDATE - verify ownership manually")
        return "POTENTIAL CANDIDATE", reasons
    return "INCONCLUSIVE", reasons


def run_idor():
    print(c.paint("\n[8] IDOR Check", c.C.BOLD))
    c.info("Use a URL template with {id}, e.g. https://site.com/api/user/{id}")
    template = c.ask("Enter URL template with {id} (or first URL): ")
    if "{id}" in template:
        id_a = c.ask("Enter your own object ID: ")
        id_b = c.ask("Enter another object ID to compare: ")
        if not id_a or not id_b:
            c.err("Both IDs are required.")
            return
        url_a = template.replace("{id}", urllib.parse.quote(id_a, safe=""))
        url_b = template.replace("{id}", urllib.parse.quote(id_b, safe=""))
    else:
        url_a = template
        url_b = c.ask("Enter second URL (different object): ")
    url_a, url_b = c.normalize_url(url_a), c.normalize_url(url_b)
    if not url_a or not url_b:
        c.err("Invalid URL.")
        return
    if not c.authorize(url_a):
        return
    headers = {}
    auth = os.environ.get("DARKRECON_AUTH_HEADER", "")
    if auth:
        headers["Authorization"] = auth
        c.info("Using Authorization header from DARKRECON_AUTH_HEADER env var.")
    report = c.Report("idor", "IDOR Check")
    resp_a = c.http_request(url_a, headers=headers)
    resp_b = c.http_request(url_b, headers=headers)
    report.add(f"A: {url_a} -> status {resp_a['status']} "
               f"({len(resp_a['body'])} bytes) {resp_a['error'] or ''}")
    report.add(f"B: {url_b} -> status {resp_b['status']} "
               f"({len(resp_b['body'])} bytes) {resp_b['error'] or ''}")
    verdict, reasons = compare_responses(resp_a, resp_b)
    report.add(f"Verdict: {verdict}")
    for reason in reasons:
        report.add(f"  - {reason}")
    report.save()


# ------------------------------------------------------------- bulk opener
def validate_bulk_urls(raw_list, cap=c.MAX_BULK_URLS):
    urls, rejected = [], []
    for raw in raw_list:
        raw = raw.strip()
        if not raw:
            continue
        url = c.normalize_url(raw)
        if url:
            urls.append(url)
        else:
            rejected.append(raw)
    return urls[:cap], rejected, len(urls) > cap


def open_url(url):
    for opener in ("termux-open-url", "xdg-open"):
        path = c.shutil.which(opener)
        if path:
            subprocess.Popen([path, url],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
            return opener
    webbrowser.open(url)
    return "webbrowser"


def run_bulk_opener():
    print(c.paint("\n[9] Open Multiple URLs in Browser", c.C.BOLD))
    c.info(f"Enter one URL per line, empty line to finish (max {c.MAX_BULK_URLS}).")
    raw = []
    while True:
        line = c.ask(f"URL {len(raw) + 1}: ")
        if not line:
            break
        raw.append(line)
        if len(raw) >= c.MAX_BULK_URLS + 5:
            break
    urls, rejected, truncated = validate_bulk_urls(raw)
    for bad in rejected:
        c.warn(f"Skipped invalid URL: {bad}")
    if truncated:
        c.warn(f"Only the first {c.MAX_BULK_URLS} URLs will be opened.")
    if not urls:
        c.err("No valid URLs.")
        return
    for url in urls:
        print(f"  {url}")
    if not c.ask_yes_no(f"Open {len(urls)} URL(s) in the browser?"):
        c.info("Cancelled.")
        return
    for url in urls:
        try:
            method = open_url(url)
            c.ok(f"Opened ({method}): {url}")
        except Exception as exc:
            c.err(f"Could not open {url}: {exc}")


# ------------------------------------------------------------------- Nikto
def build_nikto_args(target_url):
    return ["nikto", "-h", target_url, "-nointeractive", "-Tuning", "x"]


def run_nikto():
    print(c.paint("\n[10] Nikto Scan", c.C.BOLD))
    if not c.check_dep("nikto"):
        return
    target = c.ask("Enter target URL (https://example.com): ")
    url = c.normalize_url(target)
    if not url:
        c.err("Invalid URL.")
        return
    if not c.authorize(url):
        return
    report = c.Report("nikto", f"Nikto: {url}")
    args = build_nikto_args(url)
    report.add("Command: " + " ".join(args))
    c.info("Running nikto, please wait...")
    rc, out = c.run_command(args, timeout=1800)
    for line in out.splitlines():
        report.add(line)
    report.add(f"Exit code: {rc}")
    report.save()


# ---------------------------------------------------------------- SSL/TLS
def find_local_ssl_inspector():
    candidates = [
        os.path.join(os.path.dirname(c.BASE_DIR), "ssl-inspector",
                     "ssl_inspector.py"),
        os.path.join(c.BASE_DIR, "ssl-inspector", "ssl_inspector.py"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def cert_days_remaining(not_after, now=None):
    """not_after: datetime. Returns whole days until expiry."""
    now = now or datetime.now(timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return (not_after - now).days


def parse_cert_date(value):
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def inspect_tls(host, port=443, timeout=10):
    """Real TLS handshake inspection. Returns a dict of findings."""
    result = {"host": host, "port": port, "error": None}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                result["protocol"] = tls.version()
                cipher = tls.cipher()
                result["cipher"] = cipher[0] if cipher else None
                result["cipher_bits"] = cipher[2] if cipher else None
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"certificate verification failed: {exc}"
        # Retry without verification to still report certificate details.
        context = ssl._create_unverified_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    result["protocol"] = tls.version()
                    cipher = tls.cipher()
                    result["cipher"] = cipher[0] if cipher else None
                    cert = tls.getpeercert()
        except OSError as exc2:
            result["error"] = str(exc2)
            return result
    except OSError as exc:
        result["error"] = str(exc)
        return result
    result["subject"] = dict(x[0] for x in cert.get("subject", ()))
    result["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
    result["san"] = [v for k, v in cert.get("subjectAltName", ())
                     if k == "DNS"]
    result["not_before"] = cert.get("notBefore")
    result["not_after"] = cert.get("notAfter")
    expiry = parse_cert_date(cert.get("notAfter", ""))
    result["days_remaining"] = cert_days_remaining(expiry) if expiry else None
    result["hostname_match"] = _hostname_matches(host, result["san"],
                                                 result["subject"])
    return result


def _hostname_matches(host, san_list, subject):
    names = san_list or ([subject.get("commonName")] if subject.get("commonName") else [])
    for name in names:
        if not name:
            continue
        if name == host:
            return True
        if name.startswith("*.") and host.endswith(name[1:]) \
                and host.count(".") == name.count("."):
            return True
    return False


def run_ssl_check():
    print(c.paint("\n[11] SSL/TLS Check", c.C.BOLD))
    local_tool = find_local_ssl_inspector()
    if local_tool:
        c.info(f"Local SSL-INSPECTOR found: {local_tool}")
        if c.ask_yes_no("Run your SSL-INSPECTOR tool instead?"):
            rc, out = c.run_command(["python3", local_tool], timeout=600)
            print(out)
            return
    target = c.ask("Enter host or URL (example.com): ")
    host = target.replace("https://", "").replace("http://", "").split("/")[0]
    port = 443
    if ":" in host:
        host, _, port_s = host.partition(":")
        if port_s.isdigit():
            port = int(port_s)
    if not (c.is_valid_domain(host) or c.is_valid_ip(host)):
        c.err("Invalid host.")
        return
    if c.is_metadata_target(host):
        c.err("Cloud metadata endpoints are blocked.")
        return
    if not c.authorize(host):
        return
    report = c.Report("ssl-check", f"SSL/TLS Check: {host}:{port}")
    result = inspect_tls(host, port)
    if result["error"] and "protocol" not in result:
        report.add(f"TLS connection failed: {result['error']}")
        report.save()
        return
    if result["error"]:
        report.add(f"WARNING: {result['error']}")
    report.add(f"Protocol: {result.get('protocol')}")
    report.add(f"Cipher: {result.get('cipher')} "
               f"({result.get('cipher_bits')} bits)")
    subject = result.get("subject", {})
    issuer = result.get("issuer", {})
    report.add(f"Subject CN: {subject.get('commonName', '-')}")
    report.add(f"Issuer: {issuer.get('organizationName', '-')} / "
               f"{issuer.get('commonName', '-')}")
    report.add(f"SANs: {', '.join(result.get('san', [])) or '-'}")
    report.add(f"Valid from: {result.get('not_before')}")
    report.add(f"Valid until: {result.get('not_after')}")
    days = result.get("days_remaining")
    if days is not None:
        state = "EXPIRED" if days < 0 else ("expires soon" if days < 30 else "valid")
        report.add(f"Days remaining: {days} ({state})")
    report.add(f"Hostname match: {'yes' if result.get('hostname_match') else 'NO'}")
    if result.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
        report.add("Finding: outdated TLS protocol in use.")
    report.save()
