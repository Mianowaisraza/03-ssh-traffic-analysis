#!/usr/bin/env python3
"""
============================================================
  Shodan Intelligence Searcher v1.0
  CEH Journey — Week 3 | Assessment 3
  Author : Muhammad Owais Raza
  GitHub : https://github.com/Mianowaisraza

  Description:
  Automates Shodan searches using predefined security
  query presets. Finds exposed devices, servers, webcams,
  printers, and vulnerable systems globally.

  Requirements:
    pip install shodan

  Setup:
    1. Get free API key: https://account.shodan.io
    2. Run: shodan init YOUR_API_KEY
    OR set environment variable:
       export SHODAN_API_KEY=your_key_here

  Usage:
    python3 shodan_searcher.py --query "apache city:Tokyo"
    python3 shodan_searcher.py --preset webcams
    python3 shodan_searcher.py --preset printers
    python3 shodan_searcher.py --preset all --output report.txt
    python3 shodan_searcher.py --list-presets
    python3 shodan_searcher.py --preset webcams --manual
============================================================
"""

import argparse
import json
import os
import sys
from datetime import datetime

# ── COLORS ──────────────────────────────────────────────
R  = "\033[91m"
G  = "\033[92m"
Y  = "\033[93m"
B  = "\033[94m"
C  = "\033[96m"
W  = "\033[97m"
M  = "\033[95m"
RS = "\033[0m"

# ── SHODAN PRESETS ───────────────────────────────────────
PRESETS = {
    "webcams": {
        "description": "Find exposed webcams and surveillance cameras",
        "queries": [
            ('title:"Yawcam"',               "Yawcam webcam servers"),
            ('title:"webcamXP"',             "WebcamXP servers"),
            ('product:"IP Webcam"',          "Android IP Webcam servers"),
            ('title:"DVR Login"',            "Security DVR login pages"),
            ('has_screenshot:true port:554', "Live RTSP video streams"),
        ]
    },
    "printers": {
        "description": "Find internet-exposed printers and copiers",
        "queries": [
            ('product:"HP Printer"',         "HP printers"),
            ('product:"Xerox"',              "Xerox copiers/printers"),
            ('product:"Epson printer"',      "Epson printers"),
            ('product:"Canon printer"',      "Canon printers"),
            ('port:9100',                    "Raw print port JetDirect"),
        ]
    },
    "iot": {
        "description": "Find exposed IoT and smart home devices",
        "queries": [
            ('port:7000 "AirPlay"',          "Apple AirPlay receivers"),
            ('port:8008 "Chromecast"',       "Chromecast and Smart TVs"),
            ('product:"Yamaha"',             "Yamaha audio devices"),
            ('title:"OctoPrint"',            "3D printer controllers"),
            ('port:1883',                    "MQTT IoT brokers unencrypted"),
        ]
    },
    "databases": {
        "description": "Find exposed databases with no authentication",
        "queries": [
            ('product:"MySQL" port:3306',    "MySQL databases"),
            ('product:"MongoDB" port:27017', "MongoDB databases"),
            ('product:"PostgreSQL"',         "PostgreSQL databases"),
            ('port:6379 "redis"',            "Redis databases"),
            ('port:9200 "elasticsearch"',    "Elasticsearch instances"),
        ]
    },
    "servers": {
        "description": "Find web servers by type and location",
        "queries": [
            ('apache port:8080 city:Tokyo',          "Apache servers in Tokyo"),
            ('product:"nginx" country:CA',           "Nginx servers in Canada"),
            ('product:"Microsoft-IIS" country:IN',   "IIS servers in India"),
            ('product:"Apache Tomcat" version:"9.0.39"', "Apache Tomcat 9.0.39"),
            ('port:21 "Anonymous login allowed"',    "FTP anonymous login"),
        ]
    },
    "vulnerable": {
        "description": "Find potentially vulnerable and misconfigured systems",
        "queries": [
            ('ssl.cert.expired:true',        "Expired SSL certificates"),
            ('vuln:CVE-2021-22986',          "F5 BIG-IP RCE vulnerable"),
            ('port:23',                      "Telnet exposed unencrypted"),
            ('port:445 os:"Windows"',        "Windows SMB exposed"),
            ('http.title:"Index of /"',      "Open directory listings"),
        ]
    },
    "pakistan": {
        "description": "Security overview of Pakistani internet infrastructure",
        "queries": [
            ('country:PK port:22',                   "SSH servers in Pakistan"),
            ('country:PK port:3389',                 "RDP exposed in Pakistan"),
            ('country:PK ssl.cert.expired:true',     "Expired certs in Pakistan"),
            ('country:PK port:445',                  "SMB open in Pakistan"),
            ('country:PK port:23',                   "Telnet in Pakistan"),
        ]
    }
}

# ── OUTPUT STORAGE ───────────────────────────────────────
report_lines = []

# ── HELPERS ─────────────────────────────────────────────
def banner():
    os.system("clear")
    print(f"""{C}
╔══════════════════════════════════════════════════════════╗
║         SHODAN INTELLIGENCE SEARCHER v1.0               ║
║         CEH Journey — Week 3 | Assessment 3             ║
║         Author : Muhammad Owais Raza                    ║
║         GitHub : github.com/Mianowaisraza              ║
╚══════════════════════════════════════════════════════════╝{RS}
    """)

def divider(title):
    print(f"\n{M}{'─'*55}{RS}")
    print(f"{W}  {title}{RS}")
    print(f"{M}{'─'*55}{RS}")
    report_lines.append(f"\n{'─'*55}\n  {title}\n{'─'*55}")

def log_found(msg):
    print(f"  {G}[+]{RS} {msg}")
    report_lines.append(f"  [+] {msg}")

def log_info(msg):
    print(f"  {B}[i]{RS} {msg}")
    report_lines.append(f"  [i] {msg}")

def log_warn(msg):
    print(f"  {Y}[!]{RS} {msg}")
    report_lines.append(f"  [!] {msg}")

def log_err(msg):
    print(f"  {R}[x]{RS} {msg}")
    report_lines.append(f"  [x] {msg}")

# ── LIST PRESETS ─────────────────────────────────────────
def list_presets():
    divider("AVAILABLE PRESETS")
    for name, preset in PRESETS.items():
        print(f"\n  {G}--preset {name:<12}{RS} {preset['description']}")
        for query, desc in preset["queries"]:
            print(f"    {B}• {desc}{RS}")
            print(f"      {Y}{query}{RS}")
    print()

# ── MANUAL MODE ──────────────────────────────────────────
def manual_mode(preset_name):
    """Show queries to copy and run manually on shodan.io"""
    divider(f"MANUAL MODE — Copy these to shodan.io/search")
    print(f"\n  {Y}No API key needed for manual mode.{RS}")
    print(f"  {B}Go to: https://www.shodan.io/search{RS}\n")

    if preset_name == "all":
        presets_to_show = PRESETS
    elif preset_name in PRESETS:
        presets_to_show = {preset_name: PRESETS[preset_name]}
    else:
        log_err(f"Unknown preset: {preset_name}")
        return

    for name, preset in presets_to_show.items():
        print(f"\n  {M}[{name.upper()}]{RS} — {preset['description']}")
        print(f"  {'─'*50}")
        for query, desc in preset["queries"]:
            print(f"\n  {B}Description:{RS} {desc}")
            print(f"  {G}Query      :{RS} {W}{query}{RS}")

    print(f"\n\n  {Y}Tip: Paste each query into https://shodan.io/search{RS}")
    print(f"  {Y}     Free account gives limited results.{RS}")
    print(f"  {Y}     Use --api-key flag for automated results.{RS}\n")

# ── SHODAN SEARCH ────────────────────────────────────────
def shodan_search(api, query, description, limit=5):
    """Run one Shodan search and display results."""
    log_info(f"Query : {C}{query}{RS}")
    log_info(f"Desc  : {description}")

    try:
        results = api.search(query, limit=limit)
        total   = results["total"]
        matches = results["matches"]

        log_found(f"Total results: {W}{total:,}{RS}")
        report_lines.append(f"  Total: {total:,}")

        for match in matches[:3]:
            ip      = match.get("ip_str", "N/A")
            port    = match.get("port", "N/A")
            org     = match.get("org", "N/A")
            country = match.get("location", {}).get("country_name", "N/A")
            product = match.get("product", "")
            version = match.get("version", "")

            line = (
                f"  {C}{ip}:{port}{RS} | "
                f"{W}{org}{RS} | "
                f"{Y}{country}{RS}"
            )
            if product:
                line += f" | {G}{product} {version}{RS}"

            print(line)
            report_lines.append(
                f"  {ip}:{port} | {org} | {country} | {product} {version}"
            )

        print()
        return total

    except Exception as e:
        err = str(e)
        if "API plan" in err or "upgrade" in err.lower():
            log_warn(f"Needs paid Shodan plan: {query}")
        elif "invalid" in err.lower():
            log_warn(f"Invalid query syntax: {query}")
        else:
            log_err(f"Search error: {err}")
        return 0

# ── SAVE REPORT ──────────────────────────────────────────
def save_report(output_file):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = output_file or f"shodan_report_{timestamp}.txt"
    with open(filename, "w") as f:
        f.write("SHODAN INTELLIGENCE REPORT\n")
        f.write(f"Generated : {datetime.now()}\n")
        f.write(f"Author    : Muhammad Owais Raza\n")
        f.write(f"GitHub    : github.com/Mianowaisraza\n")
        f.write("=" * 55 + "\n\n")
        for line in report_lines:
            f.write(line + "\n")
    print(f"\n  {G}[+] Report saved → {filename}{RS}")

# ── MAIN ─────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Shodan Intelligence Searcher — by Muhammad Owais Raza",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python3 shodan_searcher.py --preset webcams
  python3 shodan_searcher.py --preset printers --output results.txt
  python3 shodan_searcher.py --query "apache city:Tokyo port:8080"
  python3 shodan_searcher.py --preset all --manual
  python3 shodan_searcher.py --list-presets
        """
    )
    parser.add_argument("--query",        "-q", help="Custom Shodan search query")
    parser.add_argument("--preset",       "-p", help="Preset name: webcams / printers / iot / databases / servers / vulnerable / pakistan / all")
    parser.add_argument("--api-key",      "-k", help="Shodan API key (or set SHODAN_API_KEY env var)")
    parser.add_argument("--output",       "-o", help="Save results to this file")
    parser.add_argument("--limit",        "-l", type=int, default=5, help="Max results per query (default: 5)")
    parser.add_argument("--manual",       "-m", action="store_true", help="Show queries for manual use — no API key needed")
    parser.add_argument("--list-presets",       action="store_true", help="Show all available presets and their queries")

    args = parser.parse_args()
    banner()

    # Show all presets
    if args.list_presets:
        list_presets()
        return

    # Manual mode — no API key needed
    if args.manual:
        preset = args.preset or "all"
        manual_mode(preset)
        return

    # Auto manual mode if no API key and preset requested
    api_key = args.api_key or os.environ.get("SHODAN_API_KEY")
    if not api_key and args.preset:
        print(f"\n  {Y}[!] No API key found — switching to manual mode{RS}")
        print(f"  {B}[i] Get free key: https://account.shodan.io{RS}")
        print(f"  {B}[i] Then: export SHODAN_API_KEY=your_key{RS}\n")
        manual_mode(args.preset)
        return

    # Need at least one action
    if not args.query and not args.preset:
        parser.print_help()
        return

    # Connect to Shodan API
    try:
        import shodan
        api  = shodan.Shodan(api_key)
        info = api.info()
        print(f"  {G}[+] Shodan connected{RS}")
        print(f"  {G}[+] Plan: {info['plan']} | Credits: {info['query_credits']}{RS}\n")
    except ImportError:
        log_err("Shodan not installed — run: pip install shodan")
        sys.exit(1)
    except Exception as e:
        log_err(f"Connection failed: {e}")
        sys.exit(1)

    total = 0

    # Custom query
    if args.query:
        divider("CUSTOM QUERY")
        total += shodan_search(api, args.query, "Custom search", args.limit)

    # Preset queries
    elif args.preset:
        if args.preset == "all":
            for name, preset in PRESETS.items():
                divider(f"{name.upper()} — {preset['description']}")
                for query, desc in preset["queries"]:
                    total += shodan_search(api, query, desc, args.limit)
        elif args.preset in PRESETS:
            preset = PRESETS[args.preset]
            divider(f"{args.preset.upper()} — {preset['description']}")
            for query, desc in preset["queries"]:
                total += shodan_search(api, query, desc, args.limit)
        else:
            log_err(f"Unknown preset: {args.preset}")
            log_info("Run --list-presets to see options")
            sys.exit(1)

    # Save if requested
    if args.output:
        save_report(args.output)

    # Summary
    print(f"\n{C}{'═'*55}{RS}")
    print(f"{G}  ✓ SEARCH COMPLETE{RS}")
    print(f"{W}  Total results : {total:,}{RS}")
    print(f"{B}  GitHub        : github.com/Mianowaisraza{RS}")
    print(f"{C}{'═'*55}{RS}\n")

if __name__ == "__main__":
    main()
