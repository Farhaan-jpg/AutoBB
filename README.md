# AutoBB — Automated Bug Bounty Toolkit

[![Go Version](https://img.shields.io/badge/Go-1.21%2B-blue)](https://golang.org/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey)](https://golang.org/)
[![GitHub Pages](https://img.shields.io/badge/GitHub%20Pages-Live-brightgreen)](https://farhaan-jpg.github.io/AutoBB/)

> **A fully automated bug bounty hunting tool for Windows.** Covers the complete pipeline: reconnaissance → scanning → vulnerability assessment → reporting. Ships with both a **double-clickable Windows GUI** and a **headless CLI**. Designed for **authorized** bug bounty hunters testing targets they have written permission to assess.

---

## 📋 Table of Contents

- [Features](#-features)
- [Quick Start — GUI](#-quick-start--gui)
- [Quick Start — CLI](#-quick-start--cli)
- [Setup Wizard](#-setup-wizard)
- [Configuration](#-configuration)
- [CLI Reference](#-cli-reference)
- [Scope Enforcement](#-scope-enforcement)
- [Custom Headers](#-custom-headers)
- [Vulnerability Checks](#-vulnerability-checks)
- [Reports](#-reports)
- [Project Structure](#-project-structure)
- [Building from Source](#-building-from-source)
- [Ethical Use](#-ethical-use)
- [Learning Resources](#-learning-resources)
- [GitHub Pages](#-github-pages)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🚀 Features

- **Windows GUI (`autobb-gui.exe`)** — double-click, pick a target and mode, watch the live scan log in your browser, then open the report. No command line required.
- **End-to-end automation** — from subdomain discovery to vulnerability report in a single command
- **Scope enforcement** — built-in scope checker prevents accidental out-of-scope scanning (and warns loudly when it drops a host)
- **Custom request headers** — send program-required headers (e.g. `X-Correlation-Id`) on every request
- **Multi-source reconnaissance** — crt.sh, SecurityTrails, Shodan, DNS brute-force, Wayback Machine
- **Multi-layer scanning** — TCP port scan, directory brute-force, parameter discovery, screenshots
- **Comprehensive vulnerability assessment** — XSS, SQLi, SSRF, IDOR, CORS, open redirect, security headers, API analysis, optional nuclei
- **Multiple report formats** — HTML (styled), Markdown, JSON
- **Educational content** — every finding includes a learning description and manual-testing tutorial, perfect for beginners
- **Automated setup** — a fully non-interactive config flow for scripting (`autobb setup example.com --yes --run`)

---

## ⚡ Quick Start — GUI

1. **Build or download** `autobb.exe` and `autobb-gui.exe` — they must sit side-by-side (see [Building from Source](#-building-from-source)).
2. **Double-click `autobb-gui.exe`.** Your browser opens with the AutoBB panel.
3. Enter a **target domain**, pick a **mode**, and click **Start scan**.

| Mode | What runs |
|------|-----------|
| **Quick** | Passive recon + top checks (fast) |
| **Standard** *(recommended)* | Recon + vulnerability tests |
| **Full** | Everything, incl. port/dir brute-force and screenshots |

The page streams the scan's live output (server-sent events), shows a stop button, and lists the generated reports when the scan finishes. The GUI reuses `config.yaml` sitting next to the exe as a base (so your API keys and headers are preserved), then applies the form's overrides per scan. Each scan gets its own folder under `.gui/scan-*` with its reports and database.

The GUI is a thin launcher — it runs the real scan with `autobb.exe run <target> --config <scan-folder>/config.yaml` and displays the output. The CLI is unchanged and fully usable on its own.

---

## ⚡ Quick Start — CLI

### 1. Build (once)

```bash
go build -o autobb.exe .
```

### 2. Configure — automated (no prompts)

```bash
# One line: configures + runs the full pipeline
autobb.exe setup example.com --yes --mode standard --run
```

or interactive:

```bash
autobb.exe setup
```

### 3. Run the pipeline

```bash
# Full pipeline (recon → scan → vuln → report)
autobb.exe run example.com

# With a custom config
autobb.exe run --config myconfig.yaml example.com
```

### 4. Read the reports

Reports land in the output directory (default `./output/`):

```
output/
├── report.html          # styled HTML report
├── report.md            # Markdown report
└── findings.json        # machine-readable findings export
```

---

## 🛠️ Setup Wizard

`autobb setup [domain]` configures and optionally starts a scan. It runs **interactively** by default (question-by-question wizard), or **fully automated** (zero prompts) when a target is supplied or `--yes` is passed.

```bash
# Fully automated, then scan immediately
autobb.exe setup example.com --yes --mode full --run

# With API keys, scope rules and a program-required header
autobb.exe setup example.com --yes \
  --shodan-key YOUR_KEY --securitytrails-key YOUR_KEY \
  --scope-include example.com --scope-exclude login.example.com --in-scope-only \
  --header "X-Correlation-Id: your_handle" \
  --run
```

| Flag | Meaning |
|------|---------|
| `--mode quick\|standard\|full\|custom` | Scan depth (default `standard`) |
| `--shodan-key`, `--securitytrails-key` | API keys for subdomain discovery |
| `--scope-include a.com,b.com` | In-scope domains |
| `--scope-exclude c.com` | Out-of-scope domains |
| `--in-scope-only` | Enforce scope strictly (recommended for real programs) |
| `--header "Name: value"` | Custom header sent on every request (repeatable) |
| `--formats html,markdown,json` | Report formats |
| `--with-nuclei`, `--with-dirbrute`, `--with-portscan` | Extra phases (custom mode) |
| `--run` | Start scanning immediately after saving config |
| `--yes` / `-y` | Non-interactive: accept defaults for anything unspecified |
| `--config`, `-c` | Config path (default `config.yaml`) |

The wizard **merges into the existing config file** — API keys, headers and other settings you've already saved are preserved, only what you name is overridden.

---

## ⚙️ Configuration

AutoBB uses a YAML config file (default `config.yaml`). A commented starting point lives at [`examples/config-template.yaml`](examples/config-template.yaml).

### Key settings

```yaml
target:
  domains: [example.com]
  in_scope_only: true          # enforce scope.include/exclude

scope:
  include: [example.com]       # allowed hosts (defaults to target domains)
  exclude: [login.example.com] # never touch these

rate_limit:
  requests_per_second: 50
  burst_size: 100
  concurrency: 20
  timeout_seconds: 10
  retry_max: 2

recon:
  subdomain_sources: [crtsh, securitytrails, bruteforce]
  resolve_dns: true
  http_probe: true
  tech_detect: true
  url_discovery: true
  wayback_enabled: true

scan:
  port_scan:      { enabled: false }
  directory_scan: { enabled: false }
  screenshot:     { enabled: false }
  param_discovery:{ enabled: true }

vuln:
  xss:  { enabled: true }
  sqli: { enabled: true }
  ssrf: { enabled: true }
  idor: { enabled: true }
  headers: { enabled: true, strict: false }
  cors: { enabled: true }
  open_redirect: { enabled: true }
  api:  { enabled: true }
  nuclei: { enabled: false, severity_filter: [critical, high, medium] }

report:
  format: [html, markdown, json]
  output_dir: ./output/
  include_evidence: true
  severity_threshold: info

db:
  type: json
  path: ./autobb.db

api_keys:
  securitytrails: ""
  shodan: ""

custom_headers:
  X-Correlation-Id: your_handle
```

Run `autobb setup` (interactive) or copy `examples/config-template.yaml` to generate a config; the wizard is the easiest way to get a valid one.

---

## 🔧 CLI Reference

```bash
autobb run <domain>              # Full pipeline (recon → scan → vuln → report)
autobb setup [domain]            # Interactive or automated config wizard
autobb recon <domain>            # Reconnaissance phase only
autobb scan <domain>             # Scanning phase only
autobb vuln <domain>             # Vulnerability assessment only
autobb report <output-dir>       # Regenerate reports from saved scan data
```

Global flags:

```bash
--config, -c <path>   Config file (default: config.yaml)
--target, -t <domain> Target domain(s), comma-separated
--output, -o <dir>    Output directory
--concurrency <n>     Concurrent tasks
--timeout <n>         HTTP timeout in seconds
--rate-limit <n>      Requests per second
--quiet, -q           Minimal output
--verbose, -v         Detailed output
```

Example: `autobb.exe run example.com --concurrency 50 --timeout 5`

---

## 🛡️ Scope Enforcement

If `target.in_scope_only` is `true`, every host is checked against `scope.include` (defaulting to the target domains) minus `scope.exclude` before it is touched. Out-of-scope subdomains, endpoints and URLs are **dropped and logged** with a `skipping out-of-scope host: …` warning, so an automated run never silently scans something you didn't authorize.

Scope rules are enforced in every phase (recon, scan, vuln, pipeline). Supplying any scope flag in `autobb setup` turns enforcement on automatically.

---

## 🔑 Custom Headers

Some bug bounty programs require a tracking header on every request (e.g. Bugcrowd's `X-Correlation-Id`). Set them once in `config.yaml`:

```yaml
custom_headers:
  X-Correlation-Id: your_handle
```

or via the setup wizard: `autobb setup ... --header "X-Correlation-Id: your_handle"`. AutoBB sends these on **every** HTTP request it makes (recon, scanning and vulnerability testing), including redirects.

---

## 🛡️ Vulnerability Checks

Each vulnerability module includes real-time logging and progress tracking during scans:

| Vulnerability | Detection Method | Notes |
|--------------|-----------------|-------|
| **Security Headers** | Checks 7 security headers | `strict` mode flags weak values, not just missing |
| **CORS** | Tests origin reflection with credentials | Flags reflected origins |
| **Open Redirect** | Tests 34+ parameters × N URLs | Only flags off-host redirects that reflect the payload — same-host and `http→https` upgrades are ignored |
| **Reflected XSS** | 12 payload styles, context-aware | Requires a live 200 HTML page reflecting the full payload; error pages and API responses are ignored |
| **SQL Injection** | Error-based + time-based + boolean | 16 payloads, 30+ DB error patterns |
| **SSRF** | Cloud metadata, internal IPs, `file://` | |
| **IDOR** | Numeric ID manipulation + response diff | |
| **API Fuzzing** | 40+ common API paths, auth-bypass checks | |
| **Nuclei** | External template scanner (optional) | Needs the nuclei binary |

The checks are tuned to **minimize false positives**: a finding is only reported when it survives real reflection/live-page/off-host verification.

---

## 📄 Reports

Every finding in the reports includes the **URL, parameter, payload, evidence, remediation, learning description** and **manual testing steps**:

- **HTML** — styled report with severity badges and statistics
- **Markdown** — clean, shareable write-up
- **JSON** — machine-readable for pipelines

Reports also embed the manual-testing guide from `docs/MANUAL_TESTING.md` as an appendix.

---

## 🏗️ Project Structure

```
autobb/
├── main.go                     # CLI entry point
├── gui/
│   └── main.go                 # Windows GUI server (stdlib only)
├── cmd/
│   ├── root.go                 # Root command, persistent flags, logger
│   ├── setup.go                # Interactive + automated config wizard
│   ├── run/pipeline.go         # Full-pipeline orchestrator
│   ├── recon.go                # Recon subcommand
│   ├── scan.go                 # Scan subcommand
│   ├── vuln.go                 # Vulnerability subcommand
│   ├── report.go               # Report subcommand
│   ├── scope_helpers.go        # Scope-filter helpers (used by every phase)
│   └── *_test.go               # Scope/probe/header tests
├── pkg/
│   ├── config/                 # Config load/save/validate
│   ├── target/                 # Target parsing + scope checker
│   ├── recon/                  # Subdomains, DNS, HTTP probe, tech detect, URLs
│   ├── scan/                   # Port scan, directory brute-force, screenshots, params
│   ├── vuln/                   # XSS, SQLi, SSRF, IDOR, CORS, headers, redirect, API, nuclei
│   ├── httpx/                  # Shared HTTP client (rate limit, custom headers)
│   ├── collector/              # Evidence collection
│   ├── db/                     # JSON state storage
│   ├── model/                  # Core types
│   ├── report/                 # HTML / Markdown / JSON generators
│   └── ui/                     # Progress bar & UI
├── examples/
│   └── config-template.yaml    # Commented config template
├── docs/
│   ├── MANUAL_TESTING.md       # Beginner bug-hunting guide
│   └── index.html              # GitHub Pages site source
├── BUILD.md                    # Build notes
└── Makefile                    # Build/clean helpers
```

Scan artifacts (`output/`, `autobb.db`, `.gui/`, `autobb_data/`) and local `config.yaml` (API keys) are gitignored.

---

## 🔨 Building from Source

Prerequisites: **Go 1.21+**. Optional: [nuclei](https://github.com/projectdiscovery/nuclei).

```bash
git clone https://github.com/Farhaan-jpg/AutoBB.git
cd autobb

# CLI
go build -o autobb.exe .

# GUI (must sit next to autobb.exe)
go build -o autobb-gui.exe ./gui

# Smaller binaries
go build -ldflags="-s -w" -o autobb.exe .
go build -ldflags="-s -w" -o autobb-gui.exe ./gui
```

Cross-compile for Linux/macOS with e.g. `GOOS=linux GOARCH=amd64 go build -o autobb .`

See [`BUILD.md`](BUILD.md) and the `Makefile` for more.

---

## ⚠️ Ethical Use

**IMPORTANT:** This tool is intended for **authorized security testing only.**

- ✅ **Always obtain written permission** before testing any target
- ✅ Only scan systems you own or have explicit permission to test
- ✅ Follow responsible disclosure practices
- ✅ Respect rate limits, the program's scope, and its rules
- ❌ Do not use for unauthorized access or malicious purposes

**Legal Disclaimer:** The authors are not responsible for any misuse of this tool. Users are responsible for complying with all applicable laws and regulations.

---

## 📚 Learning Resources

New to bug bounty? Read [`docs/MANUAL_TESTING.md`](docs/MANUAL_TESTING.md) — a step-by-step guide covering program rules, running AutoBB for a real program, verifying findings by hand, writing a report, and the "day-one workflow".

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
4. Any API keys or credentials are never hardcoded

### Development Setup

```bash
git clone https://github.com/Farhaan-jpg/AutoBB.git
cd autobb
go mod tidy
go build -o autobb.exe .
```

---

## 📝 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

*Built with Go for the bug bounty community. Use responsibly.*
