# recon.py — Bug Bounty Recon Automation

A Python-based reconnaissance automation tool built for bug bounty hunting. Chains together multiple recon steps into a single command — WHOIS, DNS enumeration, subdomain discovery, HTTP probing, port scanning, and screenshots.

Built and used for recon against targets on HackerOne and Intigriti.

## What it does

```
Target domain
     │
     ├── WHOIS lookup
     ├── DNS record enumeration (A, MX, NS, TXT, CNAME, SOA)
     ├── Subdomain enumeration
     │     ├── crt.sh (certificate transparency)
     │     ├── subfinder (if installed)
     │     └── amass passive (if installed)
     ├── HTTP probe → live hosts (httpx)
     ├── Port scan (nmap)
     ├── Screenshots (gowitness)
     └── JSON summary report
```

## Usage

```bash
# Basic recon
python3 recon.py example.com

# Custom output directory
python3 recon.py example.com -o ~/bugbounty/targets

# Fast mode (skip full port scan + screenshots)
python3 recon.py example.com --fast --skip-screenshots

# Skip port scanning
python3 recon.py example.com --skip-ports
```

## Output structure

```
output/
└── example.com/
    └── 20240614_200000/
        ├── whois.txt
        ├── dns.json
        ├── subdomains.txt
        ├── live_hosts.txt
        ├── nmap.txt
        ├── report.json
        └── screenshots/
```

## Dependencies

### Required
```bash
# System tools
sudo apt install nmap whois dnsutils curl python3
```

### Optional (recommended)
```bash
# subfinder
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# httpx
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# amass
go install -v github.com/owasp-amass/amass/v4/...@master

# gowitness (screenshots)
go install github.com/sensepost/gowitness@latest
```

The tool runs without optional tools installed — it skips unavailable modules and logs a warning with the install command.

## Targets used on

- DigitalOcean (HackerOne)
- Hostinger (HackerOne)
- Deriv.com (HackerOne)
- Aikido Security (Intigriti)

## Legal

Only use against targets you are authorised to test. Always check the scope section of the bug bounty program before running any tooling. Unauthorised scanning is illegal.

---

*neo79 — HackerOne / Intigriti*
