#!/usr/bin/env python3
"""
recon.py - Bug Bounty Reconnaissance Automation Tool
Author: neo79
Description: Automates initial recon steps for bug bounty targets.
             Covers subdomain enumeration, port scanning, HTTP probing,
             and basic info gathering. For use on authorised targets only.
"""

import subprocess
import sys
import os
import json
import argparse
from datetime import datetime

# ── Colours ──────────────────────────────────────────────────────────────────
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
BLUE   = "\033[94m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def banner():
    print(f"""
{BLUE}{BOLD}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
{RESET}  Bug Bounty Recon Tool — neo79
  For authorised targets only.
""")

def log(msg, level="info"):
    ts = datetime.now().strftime("%H:%M:%S")
    prefix = {
        "info":    f"{BLUE}[*]{RESET}",
        "success": f"{GREEN}[+]{RESET}",
        "warning": f"{YELLOW}[!]{RESET}",
        "error":   f"{RED}[-]{RESET}",
    }.get(level, "[?]")
    print(f"  {prefix} [{ts}] {msg}")

def check_tool(tool):
    """Check if a tool is installed."""
    result = subprocess.run(["which", tool], capture_output=True, text=True)
    return result.returncode == 0

def run_cmd(cmd, timeout=120):
    """Run a shell command and return output."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True,
            text=True, timeout=timeout
        )
        return result.stdout.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return "", 1
    except Exception as e:
        return str(e), 1

# ── Recon Modules ─────────────────────────────────────────────────────────────

def whois_lookup(domain, output_dir):
    log(f"Running WHOIS on {domain}")
    out, _ = run_cmd(f"whois {domain}")
    if out:
        path = os.path.join(output_dir, "whois.txt")
        with open(path, "w") as f:
            f.write(out)
        # Extract key fields
        for line in out.splitlines():
            for key in ["Registrar:", "Creation Date:", "Expiry Date:", "Name Server:"]:
                if key.lower() in line.lower():
                    log(line.strip(), "success")
    else:
        log("WHOIS returned no output", "warning")

def dns_enum(domain, output_dir):
    log(f"Enumerating DNS records for {domain}")
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
        out, _ = run_cmd(f"dig {domain} {rtype} +short")
        if out:
            records[rtype] = out.splitlines()
            log(f"{rtype}: {out.splitlines()}", "success")

    path = os.path.join(output_dir, "dns.json")
    with open(path, "w") as f:
        json.dump(records, f, indent=2)
    log(f"DNS records saved to {path}")

def subdomain_enum(domain, output_dir, wordlist=None):
    log(f"Subdomain enumeration for {domain}")
    subdomains = set()

    # Method 1: crt.sh (certificate transparency)
    log("Querying crt.sh for certificate transparency logs")
    out, code = run_cmd(
        f"curl -s 'https://crt.sh/?q=%.{domain}&output=json' | "
        f"python3 -c \"import sys,json; "
        f"data=json.load(sys.stdin); "
        f"[print(e['name_value']) for e in data]\" 2>/dev/null"
    )
    if out:
        for sub in out.splitlines():
            sub = sub.strip().lstrip("*.")
            if domain in sub:
                subdomains.add(sub)
        log(f"crt.sh found {len(subdomains)} subdomains", "success")

    # Method 2: subfinder (if installed)
    if check_tool("subfinder"):
        log("Running subfinder")
        out, _ = run_cmd(f"subfinder -d {domain} -silent", timeout=60)
        if out:
            for sub in out.splitlines():
                subdomains.add(sub.strip())
            log(f"subfinder added results — total: {len(subdomains)}", "success")
    else:
        log("subfinder not found — skipping (install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)", "warning")

    # Method 3: amass (if installed)
    if check_tool("amass"):
        log("Running amass (passive)")
        out, _ = run_cmd(f"amass enum -passive -d {domain}", timeout=120)
        if out:
            for sub in out.splitlines():
                subdomains.add(sub.strip())
            log(f"amass added results — total: {len(subdomains)}", "success")
    else:
        log("amass not found — skipping", "warning")

    # Save results
    path = os.path.join(output_dir, "subdomains.txt")
    with open(path, "w") as f:
        f.write("\n".join(sorted(subdomains)))
    log(f"Saved {len(subdomains)} unique subdomains to {path}", "success")
    return list(subdomains)

def http_probe(subdomains, output_dir):
    log(f"Probing {len(subdomains)} subdomains for live HTTP/S")

    if not check_tool("httpx"):
        log("httpx not found — skipping HTTP probe (install: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest)", "warning")
        return []

    sub_file = os.path.join(output_dir, "subdomains.txt")
    out_file = os.path.join(output_dir, "live_hosts.txt")

    out, _ = run_cmd(
        f"cat {sub_file} | httpx -silent -status-code -title -tech-detect -o {out_file}",
        timeout=180
    )
    live = []
    if os.path.exists(out_file):
        with open(out_file) as f:
            live = f.read().splitlines()
        log(f"Found {len(live)} live hosts", "success")
        for host in live[:10]:  # Print first 10
            log(host, "success")
        if len(live) > 10:
            log(f"... and {len(live) - 10} more. See {out_file}")
    return live

def port_scan(target, output_dir, fast=True):
    log(f"Port scanning {target}")
    if not check_tool("nmap"):
        log("nmap not found", "error")
        return

    flags = "-T4 -F" if fast else "-T4 -p-"
    out, _ = run_cmd(f"nmap {flags} -sV {target}", timeout=300)
    if out:
        path = os.path.join(output_dir, "nmap.txt")
        with open(path, "w") as f:
            f.write(out)
        # Print open ports
        for line in out.splitlines():
            if "/tcp" in line and "open" in line:
                log(line.strip(), "success")
        log(f"Full scan saved to {path}")

def take_screenshots(output_dir):
    log("Taking screenshots of live hosts")
    if not check_tool("gowitness"):
        log("gowitness not found — skipping (install: go install github.com/sensepost/gowitness@latest)", "warning")
        return

    live_file = os.path.join(output_dir, "live_hosts.txt")
    if not os.path.exists(live_file):
        log("No live hosts file found — run HTTP probe first", "warning")
        return

    screenshots_dir = os.path.join(output_dir, "screenshots")
    os.makedirs(screenshots_dir, exist_ok=True)
    run_cmd(f"gowitness file -f {live_file} --screenshot-path {screenshots_dir}", timeout=300)
    log(f"Screenshots saved to {screenshots_dir}", "success")

def generate_report(domain, output_dir):
    log("Generating summary report")
    report = {
        "target": domain,
        "scan_time": datetime.now().isoformat(),
        "files": {}
    }

    for fname in ["whois.txt", "dns.json", "subdomains.txt", "live_hosts.txt", "nmap.txt"]:
        fpath = os.path.join(output_dir, fname)
        if os.path.exists(fpath):
            with open(fpath) as f:
                content = f.read()
            count = len(content.splitlines())
            report["files"][fname] = {"lines": count, "path": fpath}

    report_path = os.path.join(output_dir, "report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n  {BOLD}{'─'*50}{RESET}")
    print(f"  {GREEN}{BOLD}Recon complete for {domain}{RESET}")
    print(f"  {'─'*50}")
    for fname, info in report["files"].items():
        print(f"  {GREEN}✓{RESET} {fname} ({info['lines']} lines) → {info['path']}")
    print(f"  {'─'*50}\n")

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    banner()

    parser = argparse.ArgumentParser(description="Bug bounty recon automation — neo79")
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--output", "-o", default="output", help="Output directory")
    parser.add_argument("--skip-ports", action="store_true", help="Skip port scanning")
    parser.add_argument("--skip-screenshots", action="store_true", help="Skip screenshots")
    parser.add_argument("--fast", action="store_true", help="Fast mode (top 100 ports only)")
    args = parser.parse_args()

    domain = args.domain.replace("https://", "").replace("http://", "").rstrip("/")
    output_dir = os.path.join(args.output, domain, datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(output_dir, exist_ok=True)

    log(f"Target: {BOLD}{domain}{RESET}")
    log(f"Output: {output_dir}")
    log(f"Time:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # Run modules
    whois_lookup(domain, output_dir)
    dns_enum(domain, output_dir)
    subdomains = subdomain_enum(domain, output_dir)
    live = http_probe(subdomains, output_dir)

    if not args.skip_ports:
        port_scan(domain, output_dir, fast=args.fast)

    if not args.skip_screenshots:
        take_screenshots(output_dir)

    generate_report(domain, output_dir)

if __name__ == "__main__":
    main()
