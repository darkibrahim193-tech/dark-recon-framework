"""[MISC] 20. XML Parse  21. Payload Generator  22. Update Check."""
import base64
import html
import json
import os
import re
import secrets
import urllib.parse
import xml.etree.ElementTree as ET

from . import common as c


# --------------------------------------------------------------- 20 XML
def parse_xml_safe(text):
    """XXE-safe parse: DOCTYPE and ENTITY declarations are rejected."""
    if not text or not text.strip():
        return None, "empty input"
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return None, "DOCTYPE/ENTITY declarations are rejected (XXE protection)"
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return None, f"XML parse error: {exc}"
    return root, ""


def xml_tree_lines(root, max_depth=6):
    lines = []

    def walk(elem, depth):
        if depth > max_depth:
            return
        indent = "  " * depth
        attrs = " ".join(f'{k}="{v}"' for k, v in elem.attrib.items())
        text = (elem.text or "").strip()
        line = f"{indent}<{elem.tag}"
        if attrs:
            line += f" {attrs}"
        line += ">"
        if text:
            line += f" {text[:120]}"
        lines.append(line)
        for child in elem:
            walk(child, depth + 1)

    walk(root, 0)
    return lines


def xml_find_tags(root, tag):
    results = []
    for elem in root.iter():
        if elem.tag.lower() == tag.lower() or \
                elem.tag.lower().endswith("}" + tag.lower()):
            results.append((elem.tag, (elem.text or "").strip(),
                            dict(elem.attrib)))
    return results


def run_xml_parse():
    print(c.paint("\n[20] XML Parse Tool", c.C.BOLD))
    print("  1. Parse an XML file")
    print("  2. Paste XML text")
    choice = c.ask("Select [1-2]: ")
    if choice == "1":
        path = c.ask("Enter XML file path: ")
        if not os.path.isfile(path):
            c.err(f"File not found: {path}")
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            c.err(str(exc))
            return
    elif choice == "2":
        c.info("Paste XML, finish with an empty line:")
        lines = []
        while True:
            line = c.ask("")
            if not line:
                break
            lines.append(line)
        text = "\n".join(lines)
    else:
        c.err("Invalid selection.")
        return
    root, error = parse_xml_safe(text)
    if error:
        c.err(error)
        return
    report = c.Report("xml-parse", "XML Parse")
    report.add(f"Root element: {root.tag}")
    report.section("Structure")
    for line in xml_tree_lines(root):
        report.add(line)
    tag = c.ask("Search for a tag name (empty to skip): ")
    if tag:
        matches = xml_find_tags(root, tag)
        report.section(f"Tag search: {tag}")
        if matches:
            for name, text_value, attrs in matches:
                report.add(f"<{name}> {attrs} {text_value[:200]}")
        else:
            report.add("No matching tags.")
    report.save()


# --------------------------------------------------------------- 21 Payloads
def unique_marker():
    return "darkrecon" + secrets.token_hex(4)


def marker_payloads(marker=None):
    """Benign unique-marker strings for authorized reflection testing.

    Each string only carries a unique marker so the tester can confirm
    whether input is reflected and in which context. Nothing executes
    an attack by itself.
    """
    marker = marker or unique_marker()
    return marker, {
        "Plain reflection marker": marker,
        "HTML context marker": f"<b>{marker}</b>",
        "Attribute context marker": f'"{marker}',
        "Script context marker": f"';var {marker}=1;//",
        "URL parameter marker": f"?{marker}=1",
        "Comment context marker": f"<!--{marker}-->",
        "SQL context marker": f"' {marker} '",
        "Template context marker": "{{" + marker + "}}",
    }


def encode_variants(text):
    return {
        "URL encoded": urllib.parse.quote(text, safe=""),
        "Double URL encoded": urllib.parse.quote(
            urllib.parse.quote(text, safe=""), safe=""),
        "Base64": base64.b64encode(text.encode()).decode(),
        "HTML entities": html.escape(text),
        "Hex": text.encode().hex(),
        "Unicode escape": "".join(f"\\u{ord(ch):04x}" for ch in text),
    }


def run_payload_generator():
    print(c.paint("\n[21] Payload Generator", c.C.BOLD))
    c.warn("For authorized testing and education only. Use these marker "
           "strings only on systems you own or have permission to test.")
    report = c.Report("payload-generator", "Payload Generator")
    marker, payloads = marker_payloads()
    report.add(f"Unique marker for this session: {marker}")
    report.section("Reflection marker strings")
    for name, value in payloads.items():
        report.add(f"{name}: {value}")
    report.add("Search the response for the marker to confirm reflection "
               "and identify the output context.")
    custom = c.ask("Enter your own text to encode (empty to skip): ")
    if custom:
        report.section("Encoding transforms")
        for name, value in encode_variants(custom).items():
            report.add(f"{name}: {value}")
    report.save()


# --------------------------------------------------------------- 22 Update
def parse_version(value):
    parts = re.findall(r"\d+", value or "")
    return tuple(int(p) for p in parts[:3]) or (0,)


def is_newer(remote, local=c.VERSION):
    return parse_version(remote) > parse_version(local)


def check_for_update(repo=c.GITHUB_REPO, timeout=10):
    """Query the GitHub releases API. Returns (status, message)."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    resp = c.http_request(url, headers={"Accept": "application/vnd.github+json"},
                          timeout=timeout)
    if resp["status"] == 404:
        return "not-published", ("No public release found yet for "
                                 f"{repo}. You are running v{c.VERSION}.")
    if resp["error"] or resp["status"] != 200:
        return "error", (f"Update check could not complete "
                         f"(status {resp['status']}, {resp['error'] or ''}). "
                         f"You are running v{c.VERSION}.")
    try:
        data = json.loads(resp["body"].decode("utf-8", "replace"))
    except ValueError:
        return "error", "Update check returned unreadable data."
    tag = data.get("tag_name", "")
    if is_newer(tag):
        return "update-available", (f"New version available: {tag} "
                                    f"(you have v{c.VERSION}).\n"
                                    f"Download: {data.get('html_url', '')}")
    return "up-to-date", f"You are on the latest version (v{c.VERSION})."


def run_update_check():
    print(c.paint("\n[22] Update Check", c.C.BOLD))
    c.info(f"Current version: v{c.VERSION}")
    c.info("Checking GitHub for a newer release...")
    status, message = check_for_update()
    report = c.Report("update-check", "Update Check")
    report.add(message)
    report.add(f"Repository: https://github.com/{c.GITHUB_REPO}")
    report.save()
