#!/usr/bin/env python3
"""DARK-RECON-FRAMEWORK v4.0.6 - interactive CLI recon menu.

By DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert
Authorized penetration testing and bug bounty use only.
"""
import sys

from modules import common as c
from modules import devsec, misc, recon, scanning, web

MENU = [
    ("RECON", [
        (1, "Domain Recon (subdomains, WHOIS, DNS)", recon.run_domain_recon),
        (2, "Person / OSINT Recon", recon.run_person_recon),
    ]),
    ("SCANNING", [
        (3, "Generate Target List", scanning.run_generate_target_list),
        (4, "CIDR Range Scan", scanning.run_cidr_scan),
        (5, "List-based Scan", scanning.run_list_scan),
        (6, "Single IP / Range / URL Scan", scanning.run_single_scan),
        (7, "Nmap + NSE Scripts", scanning.run_nmap),
    ]),
    ("WEB", [
        (8, "IDOR Check", web.run_idor),
        (9, "Open Multiple URLs in Browser", web.run_bulk_opener),
        (10, "Nikto Scan", web.run_nikto),
        (11, "SSL/TLS Check", web.run_ssl_check),
    ]),
    ("DEV/API SECURITY", [
        (12, "API Security Test", devsec.run_api_security),
        (13, "Cloud Security Check", devsec.run_cloud_security),
        (14, "Container Security Check", devsec.run_container_security),
        (15, "OAuth / JWT Security", devsec.run_jwt_oauth),
        (16, "Open Redirect Scanner", devsec.run_open_redirect),
        (17, "Sensitive Information Leak Finder", devsec.run_sensitive_finder),
        (18, "WAF Detection", devsec.run_waf_detection),
        (19, "Web & API Combined Scan", devsec.run_combined_scan),
    ]),
    ("MISC", [
        (20, "XML Parse Tool", misc.run_xml_parse),
        (21, "Payload Generator", misc.run_payload_generator),
        (22, "Update Check", misc.run_update_check),
        (23, "Exit", None),
    ]),
]

ACTIONS = {num: fn for _, items in MENU for num, _, fn in items}


def show_menu():
    for category, items in MENU:
        print(c.paint(f"[{category}]", c.C.BOLD + c.C.CYAN))
        for num, label, _ in items:
            print(f"  {c.paint(f'{num:>2}.', c.C.GREEN)} {label}")
        print()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv or "-v" in argv:
        print(f"DARK-RECON-FRAMEWORK v{c.VERSION} by {c.BRAND}")
        return 0
    if "--help" in argv or "-h" in argv:
        print(f"DARK-RECON-FRAMEWORK v{c.VERSION} by {c.BRAND}")
        print("Usage: ./dark-recon.sh [--version] [--help]")
        print("Run without arguments for the interactive menu.")
        print()
        show_menu()
        return 0
    c.show_banner()
    while True:
        show_menu()
        choice = c.ask("Select an option [1-23]: ")
        if not choice:
            continue
        if not choice.isdigit() or int(choice) not in ACTIONS:
            c.err("Invalid option. Enter a number between 1 and 23.")
            continue
        num = int(choice)
        if num == 23:
            c.ok(f"Goodbye. Follow {c.BRAND} for more tools.")
            return 0
        try:
            ACTIONS[num]()
            c.pause()
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print()
            c.warn("Interrupted. Returning to the menu.")
        except Exception as exc:  # a module must never crash the menu
            c.err(f"Module error: {type(exc).__name__}: {exc}")
        print()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
