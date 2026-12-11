"""[DEV/API SECURITY] 12-19. API, cloud, container, JWT/OAuth, redirect,
sensitive-info, WAF and combined web/API checks."""
import base64
import json
import os
import re
import time
import urllib.parse

from . import common as c
from .web import inspect_tls

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def check_security_headers(headers):
    """Return (present, missing) lists of friendly header names."""
    present, missing = [], []
    for key, label in SECURITY_HEADERS.items():
        (present if key in headers else missing).append(label)
    return present, missing


def cors_verdict(headers, sent_origin):
    """Pure CORS analysis. Returns list of finding strings."""
    findings = []
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if not acao:
        findings.append("No CORS headers returned for a foreign Origin.")
    elif acao == "*":
        findings.append("Access-Control-Allow-Origin: * (any site can read "
                        "responses without credentials).")
        if acac == "true":
            findings.append("POTENTIAL CANDIDATE: wildcard origin combined "
                            "with Allow-Credentials: true.")
    elif acao == sent_origin:
        if acac == "true":
            findings.append("POTENTIAL CANDIDATE: arbitrary Origin is "
                            "reflected AND credentials are allowed.")
        else:
            findings.append("Origin is reflected without credentials; "
                            "verify the allowlist logic.")
    else:
        findings.append(f"CORS restricted to: {acao}")
    return findings


def cookie_findings(header_list):
    findings = []
    for name, value in header_list:
        if name.lower() != "set-cookie":
            continue
        cookie_name = value.split("=", 1)[0].strip()
        low = value.lower()
        flags = []
        if "httponly" not in low:
            flags.append("missing HttpOnly")
        if "secure" not in low:
            flags.append("missing Secure")
        if "samesite" not in low:
            flags.append("missing SameSite")
        if flags:
            findings.append(f"Cookie '{cookie_name}': {', '.join(flags)}")
        else:
            findings.append(f"Cookie '{cookie_name}': HttpOnly, Secure and "
                            "SameSite all set.")
    return findings


# --------------------------------------------------------------- 12 API
def run_api_security():
    print(c.paint("\n[12] API Security Test", c.C.BOLD))
    target = c.ask("Enter API base URL (https://api.example.com): ")
    url = c.normalize_url(target)
    if not url:
        c.err("Invalid URL.")
        return
    if not c.authorize(url):
        return
    report = c.Report("api-security", f"API Security: {url}")

    resp = c.http_request(url)
    report.section("Base response")
    if resp["error"]:
        report.add(f"Request failed: {resp['error']}")
        report.save()
        return
    report.add(f"Status: {resp['status']}")
    present, missing = check_security_headers(resp["headers"])
    report.add(f"Security headers present: {', '.join(present) or 'none'}")
    report.add(f"Security headers missing: {', '.join(missing) or 'none'}")
    for finding in cookie_findings(resp["header_list"]):
        report.add(finding)

    report.section("CORS check")
    evil_origin = "https://darkrecon-test.example.com"
    cors_resp = c.http_request(url, headers={"Origin": evil_origin})
    for finding in cors_verdict(cors_resp["headers"], evil_origin):
        report.add(finding)

    report.section("OPTIONS methods")
    opt = c.http_request(url, method="OPTIONS")
    allow = opt["headers"].get("allow") or \
        opt["headers"].get("access-control-allow-methods", "")
    report.add(f"OPTIONS status: {opt['status']}, Allow: {allow or '-'}")
    if allow and any(m in allow.upper() for m in ("PUT", "DELETE", "TRACE")):
        report.add("Note: write/dangerous methods advertised; verify they "
                   "require authentication and authorization.")

    report.section("Rate-limit headers")
    rl = {k: v for k, v in resp["headers"].items()
          if "ratelimit" in k or "rate-limit" in k or k == "retry-after"}
    report.add(str(rl) if rl else "No rate-limit headers observed.")

    endpoint = c.ask("Enter a protected endpoint path to test without auth "
                     "(e.g. /api/users/me, empty to skip): ")
    if endpoint:
        test_url = urllib.parse.urljoin(url.rstrip("/") + "/",
                                        endpoint.lstrip("/"))
        test_url = c.normalize_url(test_url)
        if test_url:
            unauth = c.http_request(test_url)
            report.section("Unauthenticated access check")
            report.add(f"{test_url} -> {unauth['status']} "
                       f"({len(unauth['body'])} bytes)")
            if unauth["status"] == 200 and len(unauth["body"]) > 2:
                report.add("POTENTIAL CANDIDATE: endpoint answered 200 "
                           "without credentials. Verify the data is meant "
                           "to be public.")
            elif unauth["status"] in (401, 403):
                report.add("Authentication is enforced on this endpoint.")
    report.save()


# --------------------------------------------------------------- 13 Cloud
CLOUD_CNAME_SIGNATURES = [
    ("amazonaws.com", "AWS"), ("cloudfront.net", "AWS CloudFront"),
    ("azurewebsites.net", "Microsoft Azure"), ("cloudapp.net", "Microsoft Azure"),
    ("googleusercontent.com", "Google Cloud"), ("appspot.com", "Google App Engine"),
    ("herokuapp.com", "Heroku"), ("netlify.app", "Netlify"),
    ("vercel.app", "Vercel"), ("github.io", "GitHub Pages"),
    ("firebaseapp.com", "Firebase"), ("digitaloceanspaces.com", "DigitalOcean"),
]


def cloud_provider_from_cname(cnames):
    for cname in cnames:
        low = cname.lower()
        for suffix, provider in CLOUD_CNAME_SIGNATURES:
            if suffix in low:
                return provider
    return None


def bucket_urls(name):
    safe = urllib.parse.quote(name, safe="-")
    return [
        ("AWS S3", f"https://{safe}.s3.amazonaws.com/"),
        ("Google Cloud Storage", f"https://storage.googleapis.com/{safe}"),
        ("Azure Blob", f"https://{safe}.blob.core.windows.net/"),
    ]


def run_cloud_security():
    print(c.paint("\n[13] Cloud Security Check", c.C.BOLD))
    print("  1. Fingerprint cloud provider from a domain (CNAME)")
    print("  2. Check public access status of a storage bucket name")
    choice = c.ask("Select [1-2]: ")
    report = c.Report("cloud-security", "Cloud Security Check")
    if choice == "1":
        domain = c.ask("Enter domain: ").lower()
        if not c.is_valid_domain(domain):
            c.err("Invalid domain.")
            return
        cnames = c.dns_query(domain, "CNAME")
        report.add(f"Domain: {domain}")
        report.add(f"CNAME records: {cnames or 'none'}")
        provider = cloud_provider_from_cname(cnames)
        report.add(f"Cloud provider fingerprint: {provider or 'not detected'}")
        for rtype in ("A", "NS"):
            report.add(f"{rtype}: {c.dns_query(domain, rtype) or 'none'}")
    elif choice == "2":
        name = c.ask("Enter bucket/container name you own: ").strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9.-]{1,62}$", name):
            c.err("Invalid bucket name.")
            return
        if not c.authorize(f"bucket '{name}'"):
            return
        report.add(f"Bucket name: {name}")
        for provider, url in bucket_urls(name):
            resp = c.http_request(url, method="HEAD")
            status = resp["status"]
            if resp["error"]:
                verdict = f"check failed ({resp['error']})"
            elif status == 200:
                verdict = ("POTENTIAL CANDIDATE: publicly listable/readable "
                           "(status 200). Verify this is intentional.")
            elif status in (401, 403):
                verdict = f"exists, access denied (status {status}) - good"
            elif status == 404:
                verdict = "not found (status 404)"
            else:
                verdict = f"status {status}"
            report.add(f"{provider}: {url} -> {verdict}")
        report.add("Status-only check: no bucket content was downloaded.")
    else:
        c.err("Invalid selection.")
        return
    report.save()


# --------------------------------------------------------------- 14 Container
def analyze_dockerfile(text):
    findings = []
    lines = [ln.strip() for ln in (text or "").splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    has_user = False
    for line in lines:
        upper = line.upper()
        if upper.startswith("FROM "):
            image = line[5:].strip().split()[0]
            if ":" not in image or image.endswith(":latest"):
                findings.append(f"Base image '{image}' uses the 'latest' "
                                "tag; pin an exact version.")
            if "@sha256:" not in image:
                findings.append(f"Base image '{image}' is not pinned by digest.")
        elif upper.startswith("USER "):
            has_user = True
            if line[5:].strip() in ("root", "0"):
                findings.append("Container runs as root (USER root).")
        elif upper.startswith("ENV "):
            if re.search(r"(?i)(password|secret|token|api[_-]?key)\s*=", line):
                findings.append("Secret-looking value set in ENV; use "
                                "build secrets or a secret manager instead.")
        elif upper.startswith("ADD ") and "http" in line:
            findings.append("ADD from a remote URL; prefer COPY with a "
                            "verified checksum.")
        elif upper.startswith("EXPOSE "):
            findings.append(f"Exposed port(s): {line[7:].strip()}")
        if "curl" in line and ("| sh" in line or "| bash" in line):
            findings.append("Pipe-to-shell install pattern (curl | sh); "
                            "verify the script before executing it.")
    if not has_user:
        findings.append("No USER instruction: container defaults to root.")
    if not any(ln.upper().startswith("HEALTHCHECK") for ln in lines):
        findings.append("No HEALTHCHECK instruction defined.")
    return findings


def analyze_compose(text):
    findings = []
    low = (text or "").lower()
    if "privileged: true" in low:
        findings.append("privileged: true gives the container full host access.")
    if "network_mode: host" in low or "network_mode: \"host\"" in low:
        findings.append("network_mode: host shares the host network namespace.")
    if re.search(r"(?i)(password|secret|token)\s*[:=]\s*\S+", text or ""):
        findings.append("Secret-looking value in compose file; move it to "
                        "an .env file that stays out of version control.")
    if ":latest" in low:
        findings.append("An image uses the 'latest' tag; pin exact versions.")
    if "/var/run/docker.sock" in low:
        findings.append("Docker socket is mounted into a container; that "
                        "grants host-level control.")
    return findings


def run_container_security():
    print(c.paint("\n[14] Container Security Check", c.C.BOLD))
    path = c.ask("Enter path to Dockerfile or docker-compose.yml: ")
    if not os.path.isfile(path):
        c.err(f"File not found: {path}")
        return
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        c.err(str(exc))
        return
    report = c.Report("container-security", f"Container Security: {path}")
    is_compose = "compose" in os.path.basename(path).lower() or \
        "services:" in text
    findings = analyze_compose(text) if is_compose else analyze_dockerfile(text)
    report.add(f"File type: {'docker-compose' if is_compose else 'Dockerfile'}")
    if findings:
        for finding in findings:
            report.add(f"- {finding}")
    else:
        report.add("No findings from the static checks.")
    report.section("Container runtime on this machine")
    for tool in ("docker", "podman"):
        found = c.check_dep(tool, required=False)
        if found:
            rc, out = c.run_command([tool, "--version"], timeout=15)
            report.add(out.strip() or f"{tool}: {found}")
    report.save()


# --------------------------------------------------------------- 15 JWT/OAuth
def find_local_jwt_inspector():
    parent = os.path.dirname(c.BASE_DIR)
    for name in ("dark-jwt-inspector", "DARK-JWT-INSPECTOR"):
        for entry in ("main.py", "dark_jwt_inspector.py", "jwt_inspector.py"):
            path = os.path.join(parent, name, entry)
            if os.path.isfile(path):
                return path
    return None


def decode_jwt(token):
    """Decode (never crack) a JWT. Returns dict with header/payload/findings."""
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return {"error": "not a three-part JWT"}
    decoded = {}
    for label, part in (("header", parts[0]), ("payload", parts[1])):
        padded = part + "=" * (-len(part) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded)
            decoded[label] = json.loads(raw.decode("utf-8"))
        except Exception:
            return {"error": f"could not decode JWT {label}"}
    findings = []
    alg = str(decoded["header"].get("alg", "")).lower()
    if alg == "none":
        findings.append("CRITICAL: alg=none - unsigned token.")
    elif alg.startswith("hs"):
        findings.append(f"Symmetric algorithm ({alg.upper()}): the signing "
                        "secret must be long and random.")
    if "kid" in decoded["header"]:
        findings.append("kid header present: verify it cannot be abused for "
                        "path traversal or SQL injection on the server.")
    payload = decoded["payload"]
    now = int(time.time())
    exp = payload.get("exp")
    if exp is None:
        findings.append("No exp claim: token does not expire.")
    elif isinstance(exp, (int, float)):
        if exp < now:
            findings.append(f"Token EXPIRED at {int(exp)} (now {now}).")
        else:
            findings.append(f"Token expires in {int(exp - now)} seconds.")
    if payload.get("iat") and exp and isinstance(exp, (int, float)):
        lifetime = int(exp - payload["iat"])
        if lifetime > 86400:
            findings.append(f"Long token lifetime: {lifetime} seconds "
                            "(over 24 hours).")
    for claim in ("iss", "aud", "sub"):
        if claim not in payload:
            findings.append(f"Missing '{claim}' claim.")
    decoded["findings"] = findings
    decoded["signature_present"] = bool(parts[2])
    return decoded


def review_oauth_url(url):
    """Static review of an OAuth authorization URL's parameters."""
    findings = []
    params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    if not params:
        return ["No query parameters found in the URL."]
    if params.get("response_type") == "token":
        findings.append("response_type=token (implicit flow): prefer "
                        "authorization code flow with PKCE.")
    if "state" not in params:
        findings.append("Missing 'state' parameter (CSRF protection).")
    if "code_challenge" not in params:
        findings.append("Missing PKCE 'code_challenge'.")
    elif params.get("code_challenge_method", "plain") == "plain":
        findings.append("PKCE method is 'plain'; use S256.")
    redirect = params.get("redirect_uri", "")
    if redirect:
        parsed = urllib.parse.urlparse(redirect)
        if parsed.scheme != "https" and parsed.hostname not in ("localhost",):
            findings.append("redirect_uri is not HTTPS.")
        if "*" in redirect:
            findings.append("redirect_uri contains a wildcard.")
    else:
        findings.append("No redirect_uri parameter present.")
    if "client_secret" in params:
        findings.append("client_secret exposed in the URL.")
    return findings or ["No issues found in the authorization URL parameters."]


def run_jwt_oauth():
    print(c.paint("\n[15] OAuth / JWT Security", c.C.BOLD))
    local_tool = find_local_jwt_inspector()
    if local_tool:
        c.info(f"Local DARK-JWT-INSPECTOR found: {local_tool}")
        if c.ask_yes_no("Run your DARK-JWT-INSPECTOR tool instead?"):
            rc, out = c.run_command(["python3", local_tool], timeout=600)
            print(out)
            return
    print("  1. Decode and review a JWT")
    print("  2. Review an OAuth authorization URL")
    choice = c.ask("Select [1-2]: ")
    report = c.Report("jwt-oauth", "OAuth / JWT Security")
    if choice == "1":
        token = c.ask("Paste the JWT: ")
        result = decode_jwt(token)
        if result.get("error"):
            c.err(result["error"])
            return
        report.add("Header: " + json.dumps(result["header"], indent=2))
        report.add("Payload: " + json.dumps(result["payload"], indent=2))
        report.add(f"Signature present: {result['signature_present']}")
        for finding in result["findings"]:
            report.add(f"- {finding}")
    elif choice == "2":
        url = c.ask("Paste the OAuth authorization URL: ")
        for finding in review_oauth_url(url):
            report.add(f"- {finding}")
    else:
        c.err("Invalid selection.")
        return
    report.save()


# --------------------------------------------------------------- 16 Redirect
REDIRECT_PARAMS = ["url", "redirect", "redirect_uri", "next", "return",
                   "returnUrl", "continue", "dest", "destination", "goto",
                   "target", "redir", "callback", "forward", "location"]
MARKER_HOST = "darkrecon-redirect-test.example.com"


def redirect_verdict(status, location, marker_host=MARKER_HOST):
    """Pure verdict logic for one redirect probe."""
    if status in (301, 302, 303, 307, 308) and location:
        host = urllib.parse.urlparse(location).hostname or ""
        if host == marker_host:
            return ("POTENTIAL CANDIDATE: server redirected to the external "
                    f"marker host ({location}). Verify manually.")
        return f"Redirects to same-site/other location: {location}"
    return f"No redirect (status {status})."


def run_open_redirect():
    print(c.paint("\n[16] Open Redirect Scanner", c.C.BOLD))
    target = c.ask("Enter target URL (https://example.com/page): ")
    url = c.normalize_url(target)
    if not url:
        c.err("Invalid URL.")
        return
    if not c.authorize(url):
        return
    report = c.Report("open-redirect", f"Open Redirect: {url}")
    marker = f"https://{MARKER_HOST}/"
    separator = "&" if "?" in url else "?"
    for param in REDIRECT_PARAMS:
        probe = f"{url}{separator}{param}={urllib.parse.quote(marker, safe='')}"
        resp = c.http_request(probe)
        if resp["error"]:
            report.add(f"{param}: request failed ({resp['error']})")
            continue
        verdict = redirect_verdict(resp["status"],
                                   resp["headers"].get("location", ""))
        if "POTENTIAL" in verdict or "Redirects" in verdict:
            report.add(f"{param}: {verdict}")
    report.add("Parameters with no redirect response are not listed.")
    report.save()


# --------------------------------------------------------------- 17 Sensitive
SENSITIVE_PATHS = [
    "/.env", "/.git/config", "/.git/HEAD", "/wp-config.php.bak",
    "/config.php.bak", "/backup.zip", "/backup.sql", "/db.sql",
    "/.aws/credentials", "/.svn/entries", "/server-status",
    "/phpinfo.php", "/info.php", "/.DS_Store", "/composer.json",
    "/package.json", "/.dockerignore", "/Dockerfile", "/adminer.php",
    "/debug", "/actuator/env", "/swagger-ui.html", "/api-docs",
]
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def scan_page_for_leaks(text):
    """Return (secret_findings, emails) with secrets redacted."""
    secrets = c.find_secrets(text or "")
    emails = sorted(set(EMAIL_PATTERN.findall(text or "")))[:20]
    return secrets, emails


def run_sensitive_finder():
    print(c.paint("\n[17] Sensitive Information Leak Finder", c.C.BOLD))
    target = c.ask("Enter target URL (https://example.com): ")
    url = c.normalize_url(target)
    if not url:
        c.err("Invalid URL.")
        return
    if not c.authorize(url):
        return
    report = c.Report("sensitive-info", f"Sensitive Info: {url}")

    report.section("Page content scan (secrets are redacted)")
    resp = c.http_request(url)
    if resp["error"]:
        report.add(f"Request failed: {resp['error']}")
    else:
        text = resp["body"].decode("utf-8", "replace")
        secrets, emails = scan_page_for_leaks(text)
        if secrets:
            for label, redacted in secrets:
                report.add(f"POTENTIAL CANDIDATE: {label} in page: {redacted}")
        else:
            report.add("No leaked key patterns found in the page.")
        if emails:
            report.add(f"Email addresses in page: {', '.join(emails)}")

    report.section("Sensitive path check (status only, nothing downloaded)")
    base = f"{urllib.parse.urlparse(url).scheme}://" \
           f"{urllib.parse.urlparse(url).netloc}"
    for path in SENSITIVE_PATHS:
        probe = c.http_request(base + path, method="HEAD", max_bytes=0)
        status = probe["status"]
        if status == 200:
            report.add(f"POTENTIAL CANDIDATE: {path} answered 200 - "
                       "verify manually what it exposes.")
        elif status in (401, 403):
            report.add(f"{path}: protected (status {status})")
    report.add("Paths answering 404 are not listed.")
    report.save()


# --------------------------------------------------------------- 18 WAF
WAF_SIGNATURES = [
    ("Cloudflare", ["cf-ray", "cf-cache-status"], ["__cf_bm", "cf_clearance"],
     ["cloudflare"]),
    ("Akamai", ["x-akamai-transformed", "akamai-grn"], ["ak_bmsc"],
     ["akamai"]),
    ("AWS WAF / CloudFront", ["x-amz-cf-id", "x-amzn-requestid"],
     ["aws-waf-token"], ["awselb"]),
    ("Sucuri", ["x-sucuri-id", "x-sucuri-cache"], ["sucuri_cloudproxy"],
     ["sucuri"]),
    ("Imperva / Incapsula", ["x-iinfo"], ["incap_ses", "visid_incap"],
     ["incapsula", "imperva"]),
    ("F5 BIG-IP", [], ["bigipserver", "f5_cspm"], ["big-ip"]),
    ("ModSecurity", [], ["mod_security"], ["mod_security", "modsecurity"]),
    ("Wordfence", [], ["wfvt_"], ["wordfence"]),
    ("Barracuda", [], ["barra_counter_session"], ["barracuda"]),
    ("Fastly", ["x-fastly-request-id", "fastly-restarts"], [], ["fastly"]),
]


def detect_waf(headers, header_list, body_text=""):
    """Pure signature matching. Returns list of detected WAF names."""
    detected = []
    cookie_text = " ".join(v for k, v in header_list
                           if k.lower() == "set-cookie").lower()
    server = headers.get("server", "").lower()
    body_low = (body_text or "").lower()
    for name, header_names, cookie_names, body_marks in WAF_SIGNATURES:
        hit = any(h in headers for h in header_names)
        hit = hit or any(cn in cookie_text for cn in cookie_names)
        hit = hit or any(mark in server for mark in body_marks)
        hit = hit or any(mark in body_low for mark in body_marks)
        if hit:
            detected.append(name)
    return detected


def run_waf_detection():
    print(c.paint("\n[18] WAF Detection", c.C.BOLD))
    target = c.ask("Enter target URL (https://example.com): ")
    url = c.normalize_url(target)
    if not url:
        c.err("Invalid URL.")
        return
    if not c.authorize(url):
        return
    report = c.Report("waf-detection", f"WAF Detection: {url}")
    resp = c.http_request(url)
    if resp["error"]:
        report.add(f"Request failed: {resp['error']}")
        report.save()
        return
    report.add(f"Status: {resp['status']}")
    report.add(f"Server header: {resp['headers'].get('server', '-')}")
    detected = detect_waf(resp["headers"], resp["header_list"],
                          resp["body"].decode("utf-8", "replace")[:5000])
    if detected:
        for name in detected:
            report.add(f"WAF/CDN detected: {name}")
    else:
        report.add("No known WAF signature in this benign response. "
                   "A WAF may still be present without visible signatures.")
    report.save()


# --------------------------------------------------------------- 19 Combined
def combined_score(present_headers, tls_ok, waf_detected, cors_findings,
                   cookie_issue_count):
    """Simple 0-100 posture score from the combined checks."""
    score = 0
    score += len(present_headers) * 8          # up to 48
    score += 25 if tls_ok else 0
    score += 10 if waf_detected else 0
    if not any("POTENTIAL" in f for f in cors_findings):
        score += 10
    score += max(0, 7 - cookie_issue_count * 2)
    return min(score, 100)


def run_combined_scan():
    print(c.paint("\n[19] Web & API Combined Scan", c.C.BOLD))
    target = c.ask("Enter target URL (https://example.com): ")
    url = c.normalize_url(target)
    if not url:
        c.err("Invalid URL.")
        return
    if not c.authorize(url):
        return
    report = c.Report("combined-scan", f"Combined Scan: {url}")
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname

    resp = c.http_request(url)
    if resp["error"]:
        report.add(f"Request failed: {resp['error']}")
        report.save()
        return
    report.section("HTTP")
    report.add(f"Status: {resp['status']}")
    report.add(f"Server: {resp['headers'].get('server', '-')}")
    present, missing = check_security_headers(resp["headers"])
    report.add(f"Security headers present: {', '.join(present) or 'none'}")
    report.add(f"Security headers missing: {', '.join(missing) or 'none'}")
    cookies = cookie_findings(resp["header_list"])
    for finding in cookies:
        report.add(finding)
    cookie_issues = sum(1 for f in cookies if "missing" in f)

    report.section("CORS")
    evil_origin = "https://darkrecon-test.example.com"
    cors_resp = c.http_request(url, headers={"Origin": evil_origin})
    cors = cors_verdict(cors_resp["headers"], evil_origin)
    for finding in cors:
        report.add(finding)

    report.section("WAF")
    detected = detect_waf(resp["headers"], resp["header_list"],
                          resp["body"].decode("utf-8", "replace")[:5000])
    report.add(f"Detected: {', '.join(detected) if detected else 'none visible'}")

    report.section("TLS")
    tls_ok = False
    if parsed.scheme == "https":
        tls = inspect_tls(host, parsed.port or 443)
        if tls.get("protocol"):
            report.add(f"Protocol: {tls['protocol']}, cipher: {tls.get('cipher')}")
            report.add(f"Certificate days remaining: {tls.get('days_remaining')}")
            report.add(f"Hostname match: {tls.get('hostname_match')}")
            tls_ok = bool(tls.get("hostname_match")) and \
                (tls.get("days_remaining") or 0) > 0 and not tls.get("error")
        else:
            report.add(f"TLS check failed: {tls.get('error')}")
    else:
        report.add("Site is served over plain HTTP.")

    score = combined_score(present, tls_ok, bool(detected), cors, cookie_issues)
    report.section("Summary")
    report.add(f"Security posture score: {score}/100")
    report.save()
