# AutoBB — Automated Bug Bounty Toolkit

[![Go Version](https://img.shields.io/badge/Go-1.21%2B-blue)](https://golang.org/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)](https://golang.org/)
[![GitHub Pages](https://img.shields.io/badge/GitHub%20Pages-Live-brightgreen)](https://farhaan-jpg.github.io/AutoBB/)

> **A fully automated bug bounty hunting tool for Windows.** Covers the complete pipeline: reconnaissance → scanning → vulnerability assessment → reporting. Designed for **authorized** bug bounty hunters testing targets they have written permission to assess.

---

## 📋 Table of Contents

- [Features](#-features)
- [Pipeline Overview](#-pipeline-overview)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Configuration](#-configuration)
- [CLI Usage](#-cli-usage)
- [Vulnerability Checks](#-vulnerability-checks)
- [Reports](#-reports)
- [Educational Content](#-educational-content)
- [API Keys & Integrations](#-api-keys--integrations)
- [Ethical Use](#-ethical-use)
- [FAQ](#-faq)
- [Contributing](#-contributing)

---

## 🚀 Features

- **End-to-end automation** — From subdomain discovery to vulnerability report in a single command
- **Progress tracking** — Real-time progress bar with ETA, phase tracking, and live finding notifications
- **Educational content** — Each vulnerability finding includes a learning description and manual testing tutorial — perfect for beginners
- **Multi-source reconnaissance** — crt.sh, SecurityTrails API, Shodan API, DNS brute-force, Wayback Machine, CommonCrawl
- **Multi-layer scanning** — TCP port scanning, directory brute-force, parameter discovery
- **Comprehensive vulnerability assessment** — XSS, SQLi, SSRF, IDOR, CORS, open redirect, security headers, API analysis, and nuclei integration
- **Multiple report formats** — HTML (styled), Markdown, JSON
- **Scope enforcement** — Built-in scope checker prevents accidental out-of-scope scanning
- **Configurable** — YAML configuration with sensible defaults
- **Deduplication** — Automatic finding deduplication by hash

---

## 🔄 Pipeline Overview

```
┌──────────┐    ┌──────────┐    ┌──────────────┐    ┌──────────┐
│  RECON   │ →  │   SCAN   │ →  │  VULNERABIL- │ →  │  REPORT  │
│          │    │          │    │  ITY ASSESS-  │    │          │
│          │    │          │    │  MENT         │    │          │
├──────────┤    ├──────────┤    ├──────────────┤    ├──────────┤
│ • Subdo- │    │ • Port   │    │ • Headers    │    │ • HTML   │
│   mains  │    │   Scan   │    │ • CORS       │    │ • Mark-  │
│ • DNS    │    │ • Direc- │    │ • Open       │    │   down   │
│ • HTTP   │    │   tory   │    │   Redirect   │    │ • JSON   │
│   Probe  │    │   Brute  │    │ • XSS        │    │          │
│ • Tech   │    │ • Screen-│    │ • SQLi       │    │          │
│   Detect │    │   shots  │    │ • SSRF       │    │          │
│ • URL    │    │ • Params │    │ • IDOR       │    │          │
│   Discov │    │          │    │ • API Fuzz   │    │          │
│          │    │          │    │ • Nuclei     │    │          │
└──────────┘    └──────────┘    └──────────────┘    └──────────┘
```

### 1. Reconnaissance
| Module | Description | Sources |
|--------|------------|---------|
| Subdomains | Discover subdomains via passive sources + DNS brute-force | crt.sh, SecurityTrails, Shodan, DNS wordlist |
| DNS Enumeration | Resolve A/AAAA/CNAME/MX/NS/TXT records | Go `net` resolver |
| HTTP Probing | Find live web servers, extract titles & status codes | Concurrent HTTP requests |
| Tech Detection | Identify 40+ technologies (servers, frameworks, CDNs) | Header + HTML fingerprinting |
| URL Discovery | Discover historical URLs from web archives | Wayback Machine CDX, CommonCrawl |

### 2. Scanning
| Module | Description |
|--------|------------|
| Port Scanning | TCP connect scan of 170+ common ports |
| Directory Brute-force | 100+ common web paths, configurable extensions |
| Parameter Discovery | 100+ common URL parameters for fuzzing |

### 3. Vulnerability Assessment
| Module | Severity | Description |
|--------|----------|------------|
| Security Headers | Medium/Info | Checks HSTS, XFO, CSP, X-Content-Type-Options, etc. |
| CORS | High/Critical | Tests for origin reflection and credential leakage |
| Open Redirect | Medium | Tests 34+ redirect parameters with URL payloads |
| XSS (Reflected) | High | 12 payload styles across common parameters |
| SQLi (Error-based) | Critical | 16 payloads, 30+ database error patterns |
| SQLi (Time-based) | Critical | 6 time-delay payloads for 4+ DBMS types |
| SSRF | High | Tests cloud metadata endpoints, internal IPs, file:// |
| IDOR | High | Numeric ID manipulation with response diff analysis |
| API Fuzzing | High/Medium | 40+ common API paths, auth bypass detection |
| Nuclei | Varies | External template-based scanner (optional) |

### 4. Reporting
- **HTML** — Styled report with severity badges, finding details, and statistics
- **Markdown** — Clean markdown suitable for GitHub wikis or documentation
- **JSON** — Machine-readable output for pipeline integration

---

## 📦 Installation

### Prerequisites

- **Go 1.21+** — [Download Go](https://go.dev/dl/)
- **Optional:** [nuclei](https://github.com/projectdiscovery/nuclei) — for template-based scanning

### Build from Source

```bash
# Clone the repository
git clone https://github.com/Farhaan-jpg/AutoBB.git
cd autobb

# Build the executable
go build -o autobb.exe .

# (Optional) Build with optimizations
go build -ldflags="-s -w" -o autobb.exe .
```

### Download Pre-built Binary

Pre-built binaries will be available in the [Releases](https://github.com/Farhaan-jpg/AutoBB/releases) page.

---

## ⚡ Quick Start

### 0. Create a config file

```yaml
# config.yaml
target:
  domains:
    - example.com
  scope:
    allowed_domains:
      - example.com
    root_domain_only: false

recon:
  subdomain_sources:
    - crtsh
    - securitytrails
    - shodan
    - bruteforce
  resolve_dns: true
  http_probe: true
  tech_detect: true
  url_discovery: true

rate_limit:
  concurrency: 20
  requests_per_second: 50
  timeout: 10
```

### 2. Interactive Setup (Recommended)

The easiest way to start is the interactive setup wizard:

```bash
autobb setup
```

This walks you through:
- Target domain
- Scan mode (Quick/Standard/Full/Custom)
- API keys (Shodan, SecurityTrails)
- Performance settings (concurrency, timeout, rate limit)
- Output options
- Phase toggles (nuclei, dir brute-force, port scan)
- Saves config and optionally starts the scan

### 3. Run the pipeline

```bash
# Full pipeline (recon → scan → vuln → report)
autobb run example.com

# With a custom config
autobb run --config myconfig.yaml example.com

# Quiet mode (minimal output)
autobb run --quiet example.com

# Verbose mode (maximum detail)
autobb run --verbose example.com
```

### 4. Check your reports

Reports are generated in the output directory (default: `./output/`):

```
output/
├── report.html          # HTML report
├── report.md            # Markdown report
└── report.json          # JSON export
```

---

## ⚙️ Configuration

AutoBB uses a YAML configuration file. A default `config.yaml` is auto-generated if not found.

### Full Configuration Reference

```yaml
# config.yaml — Full reference
target:
  domains: []                # Target domains
  scope:
    allowed_domains: []      # Allowed scope (whitelist)
    excluded_domains: []     # Excluded domains (blacklist)
    root_domain_only: false  # Only scan root domain, not subdomains

recon:
  subdomain_sources:         # Sources: crtsh, securitytrails, shodan, bruteforce
    - crtsh
    - bruteforce
  resolve_dns: true          # Resolve DNS records
  http_probe: true           # Probe HTTP endpoints
  tech_detect: true          # Detect technologies
  url_discovery: true        # Discover URLs from archives
  wayback_enabled: true      # Use Wayback Machine CDX

scan:
  port_scan:
    enabled: true            # Enable port scanning
    ports: [80, 443, 8443, ...]  # Ports to scan
  directory_scan:
    enabled: true            # Enable directory brute-force
    extensions: [".php", ".asp", ".aspx", ".jsp", ".do", ".action"]
    interesting_codes: [200, 301, 302, 401, 403, 500]
    max_per_endpoint: 50     # Max results per endpoint
  screenshot:
    enabled: false           # Screenshots (requires Chrome)

vuln:
  xss:
    enabled: true
    test_reflected: true     # Test reflected XSS
    test_stored: false       # Test stored XSS
  sqli:
    enabled: true
    techniques: ["error", "time"]  # SQLi techniques
    time_delay: 3            # Seconds for time-based tests
  ssrf:
    enabled: true
  idor:
    enabled: true
  headers:
    enabled: true
    strict: false            # Strict header checking
  cors:
    enabled: true
  open_redirect:
    enabled: true
  api:
    enabled: true
  nuclei:
    enabled: true
    template_dir: ""         # Nuclei template directory
    severity_filter: []      # Filter by severity
    max_templates: 0         # Max templates to run (0 = all)

rate_limit:
  concurrency: 20            # Max concurrent tasks
  requests_per_second: 50   # Request rate limit
  timeout: 10                # HTTP request timeout (seconds)

report:
  output_dir: "./output/"    # Report output directory
  format:                    # Report formats
    - html
    - markdown
    - json
  severity_threshold: "info" # Minimum severity to include

api_keys:
  securitytrails: ""         # SecurityTrails API key
  shodan: ""                 # Shodan API key

db:
  path: "./data/"            # Database directory
```

---

## 🔧 CLI Usage

```bash
# Full pipeline
autobb run <domain>                    # Run complete pipeline
autobb run <domain> --verbose          # With detailed output
autobb run <domain> --concurrency 50   # Higher concurrency

# Individual phases
autobb recon <domain>                  # Reconnaissance phase only
autobb scan <domain>                   # Scanning phase only
autobb vuln <domain>                   # Vulnerability assessment only

# Reporting
autobb report <output-dir>            # Generate report from saved data

# Options
--config <path>     Config file (default: config.yaml)
--output <dir>      Output directory (default: ./output/)
--concurrency <n>   Concurrent tasks (default: 20)
--timeout <n>       HTTP timeout in seconds (default: 10)
--quiet             Minimal output
--verbose           Detailed output
```

### Examples

```bash
# Quick scan with basic settings
autobb run testphp.vulnweb.com

# Full recon with Shodan and SecurityTrails
autobb run --verbose example.com

# Custom concurrency for faster scanning
autobb run --concurrency 50 --timeout 5 example.com

# Generate report only (from previous scan data)
autobb report ./output/
```

---

## 🛡️ Vulnerability Checks

Each vulnerability module includes real-time logging and progress tracking during scans:

| Vulnerability | Detection Method | Example Finding Output |
|--------------|-----------------|----------------------|
| **Security Headers** | Checks 7 security headers | `Missing HSTS header example.com` |
| **CORS** | Tests origin reflection with 4 origins | `CORS Misconfiguration with Credentials` |
| **Open Redirect** | Tests 34 parameters × N URLs | `Open Redirect via redirect param` |
| **Reflected XSS** | 12 payload types, context-aware detection | `XSS in search parameter` |
| **SQL Injection** | Error-based (30+ patterns) + time-based | `SQLi via id parameter (error-based)` |
| **SSRF** | 15 test URLs (cloud metadata, localhost, file://) | `SSRF in url parameter` |
| **IDOR** | Numeric ID manipulation (+1/-1) | `IDOR in user_id parameter` |
| **API Fuzzing** | 40+ API paths, auth bypass detection | `Exposed API endpoint /api/users` |

---

## 📄 Reports

### HTML Report
A styled, easy-to-read report with:
- Severity distribution badges
- Full finding details (URL, parameter, evidence)
- Educational content and manual testing steps
- Color-coded severity indicators

### Markdown Report
Clean markdown suitable for:
- GitHub issues or wikis
- Documentation
- Sharing with team members

### JSON Report
Machine-readable format for:
- CI/CD pipeline integration
- Custom processing
- Import into other tools

---

## 🎓 Educational Content

Every vulnerability finding includes **two educational fields** designed to help beginners learn:

### Learning Description
Explains what the vulnerability is, how it works, and why it matters:
> *"SQL Injection is an attack where malicious SQL statements are inserted into application queries through user-supplied data..."*

### Manual Testing Tutorial
Step-by-step instructions on how to manually verify and exploit the vulnerability:
> *"Step 1: Find input points — Look for parameters like ?id=, ?page=..."*

These fields appear in both the terminal output and the generated reports.

### Example Output

```
🔴 [critical] SQL Injection (Error-Based)
   URL: https://example.com/page?id=1'
   ─────────────────────────────────────
   📖 Learning: SQL Injection is an attack...
   📝 Manual Test: 1. Find input points...
```

---

## 🔑 API Keys & Integrations

AutoBB integrates with several external services for enhanced reconnaissance:

| Service | Feature | Required? | How to Get |
|---------|---------|-----------|------------|
| **crt.sh** | Certificate transparency logs | ❌ (Free, no key) | Open source |
| **SecurityTrails** | Passive DNS data | ✅ Better results | [securitytrails.com/api](https://securitytrails.com/api) |
| **Shodan** | Network intelligence & subdomains | ✅ More results | [shodan.io](https://www.shodan.io/) |
| **Nuclei** | Template-based vulnerability scanning | Optional binary | [github.com/projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) |

Add your API keys to `config.yaml`:

```yaml
api_keys:
  securitytrails: "your-api-key-here"
  shodan: "your-shodan-api-key-here"
```

---

## ⚠️ Ethical Use

**IMPORTANT:** This tool is intended for **authorized security testing only.**

- ✅ **Always obtain written permission** before testing any target
- ✅ Only scan systems you own or have explicit permission to test
- ✅ Follow responsible disclosure practices
- ✅ Respect rate limits and robots.txt
- ❌ Do not use for unauthorized access or malicious purposes

**Legal Disclaimer:** The authors are not responsible for any misuse of this tool. Users are responsible for complying with all applicable laws and regulations.

### Responsible Testing Guidelines

1. **Start with recon only** — Use `autobb recon` to understand the target before scanning
2. **Use rate limiting** — Default settings are configured to be polite
3. **Monitor for impact** — Some tests (SQLi time-based, directory brute-force) can cause load
4. **Stop if issues arise** — Press `Ctrl+C` to gracefully stop any phase
5. **Report responsibly** — Notify the target organization before publishing findings

---

## ❓ FAQ

**Q: Does this tool cause server issues?**
A: In most cases, no. The tool uses rate limiting, timeouts, and polite defaults. However, aggressive settings (high concurrency, large directory wordlists, time-based SQLi) can cause load. Start with recon only and increase intensity gradually.

**Q: Why is the open redirect test slow?**
A: Open redirect tests evaluate many parameter combinations. The default now limits testing to prevent excessive runtime. You can adjust this in the pipeline configuration.

**Q: Do I need API keys?**
A: No, but you'll get better results with them. Without API keys, the tool uses only crt.sh and DNS brute-force for subdomain discovery.

**Q: Can I build this for Linux/Mac?**
A: Yes! Go is cross-platform. Just run `GOOS=linux GOARCH=amd64 go build -o autobb .` or the appropriate target.

**Q: How do I stop a running scan?**
A: Press `Ctrl+C`. The tool handles graceful shutdown via Go context cancellation.

---

## 🏗️ Project Structure

```
autobb/
├── main.go                     # Entry point
├── config.yaml                 # Default configuration
├── README.md                   # This file
├── go.mod / go.sum             # Go module files
│
├── cmd/
│   ├── root.go                 # Root command + CLI setup
│   ├── recon.go                # Recon subcommand
│   ├── scan.go                 # Scan subcommand
│   ├── vuln.go                 # Vulnerability subcommand
│   ├── report.go               # Report subcommand
│   └── pipeline.go             # Full pipeline orchestrator
│
├── pkg/
│   ├── config/
│   │   └── config.go           # Configuration loading
│   │
│   ├── target/
│   │   └── target.go           # Target parsing & scope
│   │
│   ├── scope/
│   │   └── scope.go            # Scope enforcement
│   │
│   ├── recon/
│   │   ├── subdomains.go       # Subdomain discovery
│   │   ├── dns.go              # DNS enumeration
│   │   ├── httpprobe.go        # HTTP probing
│   │   ├── techdetect.go       # Tech detection
│   │   └── urldiscovery.go     # URL discovery
│   │
│   ├── scan/
│   │   ├── portscan.go         # TCP port scanning
│   │   ├── directory.go        # Directory brute-force
│   │   ├── screenshot.go       # Screenshots
│   │   └── params.go           # Parameter discovery
│   │
│   ├── vuln/
│   │   ├── education.go        # Educational content
│   │   ├── headers.go          # Security headers
│   │   ├── cors.go             # CORS misconfiguration
│   │   ├── openredirect.go     # Open redirect
│   │   ├── xss.go              # XSS detection
│   │   ├── sqli.go             # SQL injection
│   │   ├── ssrf.go             # SSRF detection
│   │   ├── idor.go             # IDOR detection
│   │   ├── api.go              # API fuzzing
│   │   └── nuclei.go           # Nuclei integration
│   │
│   ├── ui/
│   │   └── progress.go         # Progress tracker & UI
│   │
│   ├── collector/
│   │   └── collector.go        # Evidence collection
│   │
│   ├── db/
│   │   └── db.go               # JSON storage
│   │
│   ├── model/
│   │   └── types.go            # Core types
│   │
│   └── report/
│       ├── html.go             # HTML report generator
│       ├── markdown.go         # Markdown report generator
│       └── json.go             # JSON export
│
└── output/                     # Generated reports
```

---

## 🔨 Building from Source

```bash
# Standard build
go build -o autobb.exe .

# Optimized build (smaller binary)
go build -ldflags="-s -w" -o autobb.exe .

# Cross-compile for Linux
GOOS=linux GOARCH=amd64 go build -o autobb .

# Cross-compile for macOS
GOOS=darwin GOARCH=amd64 go build -o autobb .
```

---

## 🌐 GitHub Pages

AutoBB has a [GitHub Pages site](https://farhaan-jpg.github.io/AutoBB/) with documentation and feature overview:

[![GitHub Pages](https://img.shields.io/badge/GitHub%20Pages-Live-brightgreen)](https://farhaan-jpg.github.io/AutoBB/)

To enable GitHub Pages for your fork:
1. Go to **Settings > Pages** in your repository
2. Under **Source**, select **Deploy from a branch**
3. Select branch `master`, folder `/docs`
4. Click **Save**

---

## 🤝 Contributing

Contributions are welcome! Please ensure:

1. Code compiles without errors (`go build ./...`)
2. Tests pass (`go test ./...`)
3. New features include appropriate documentation
4. Any API keys or credentials are not hardcoded

### Development Setup

```bash
git clone https://github.com/Farhaan-jpg/AutoBB.git
cd AutoBB
go mod tidy
go build -o autobb.exe .
```

---

## 📝 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

## ⭐ Support

If you find this tool useful, consider:
- Starring the repository
- Reporting bugs or suggesting features via issues
- Contributing code improvements
- Sharing with fellow security researchers

---

*Built with Go for the bug bounty community. Use responsibly.*
