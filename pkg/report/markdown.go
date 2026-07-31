package report

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// MarkdownReport generates a Markdown vulnerability report.
type MarkdownReport struct {
	OutputDir string
}

// NewMarkdownReport creates a new Markdown report generator.
func NewMarkdownReport(outputDir string) *MarkdownReport {
	return &MarkdownReport{OutputDir: outputDir}
}

// ReportData holds the data for report templates.
type ReportData struct {
	TargetDomain       string
	StartTime          string
	EndTime            string
	Duration           string
	TotalFindings      int
	CriticalFindings   int
	HighFindings       int
	MediumFindings     int
	LowFindings        int
	InfoFindings       int
	RiskScore          float64
	RiskRating         string
	Subdomains         int
	ResolvedSubdomains int
	Endpoints          int
	URLs               int
	Technologies       int
	PortsOpen          int
	Directories        int
	Findings           []model.Finding
	GeneratedAt        string
	Version            string
	SubdomainList      []model.Subdomain
	EndpointList       []model.Endpoint
	URLList            []string
	DirectoryList      []string
	TechnologyList     []model.Technology
	CustomHeaders      map[string]string
}

// Generate creates the Markdown report file.
func (m *MarkdownReport) Generate(result *model.ScanResult) (string, error) {
	if err := os.MkdirAll(m.OutputDir, 0755); err != nil {
		return "", fmt.Errorf("creating output dir: %w", err)
	}

	// Sort findings by severity (critical first)
	findings := result.Findings
	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Severity > findings[j].Severity
	})

	riskScore := float64(result.CriticalFindings)*10 + float64(result.HighFindings)*7 +
		float64(result.MediumFindings)*4 + float64(result.LowFindings)*1
	var riskRating string
	switch {
	case riskScore >= 50:
		riskRating = "CRITICAL"
	case riskScore >= 25:
		riskRating = "HIGH"
	case riskScore >= 10:
		riskRating = "MEDIUM"
	case riskScore >= 1:
		riskRating = "LOW"
	default:
		riskRating = "INFORMATIONAL"
	}

	duration := result.EndTime.Sub(result.StartTime).Round(time.Second).String()

	resolvedCount := 0
	for _, s := range result.SubdomainList {
		if s.Resolved {
			resolvedCount++
		}
	}

	data := ReportData{
		TargetDomain:       result.TargetDomain,
		StartTime:          result.StartTime.Format("2006-01-02 15:04:05 MST"),
		EndTime:            result.EndTime.Format("2006-01-02 15:04:05 MST"),
		Duration:           duration,
		TotalFindings:      result.TotalFindings,
		CriticalFindings:   result.CriticalFindings,
		HighFindings:       result.HighFindings,
		MediumFindings:     result.MediumFindings,
		LowFindings:        result.LowFindings,
		InfoFindings:       result.InfoFindings,
		RiskScore:          riskScore,
		RiskRating:         riskRating,
		Subdomains:         result.Subdomains,
		ResolvedSubdomains: resolvedCount,
		Endpoints:          result.Endpoints,
		URLs:               result.URLs,
		Technologies:       result.Technologies,
		PortsOpen:          result.PortsOpen,
		Directories:        result.Directories,
		Findings:           findings,
		GeneratedAt:        time.Now().Format("2006-01-02 15:04:05 MST"),
		Version:            "2.0.0",
		SubdomainList:      result.SubdomainList,
		EndpointList:       result.EndpointList,
		URLList:            result.URLList,
		DirectoryList:      result.DirectoryList,
		TechnologyList:     result.TechnologyList,
		CustomHeaders:      result.CustomHeaders,
	}

	tmpl := template.Must(template.New("markdown").Funcs(template.FuncMap{
		"severityLabel": func(s model.Severity) string {
			return strings.ToUpper(s.String())
		},
		"severityBadge": func(s model.Severity) string {
			switch s {
			case model.SeverityCritical:
				return ":red_circle: CRITICAL"
			case model.SeverityHigh:
				return ":orange_circle: HIGH"
			case model.SeverityMedium:
				return ":yellow_circle: MEDIUM"
			case model.SeverityLow:
				return ":blue_circle: LOW"
			default:
				return ":white_circle: INFO"
			}
		},
		"escapeMarkdown": func(s string) string {
			replacer := strings.NewReplacer(
				"_", "\\_", "*", "\\*", "[", "\\[", "]", "\\]",
			)
			return replacer.Replace(s)
		},
		"add":  func(a, b int) int { return a + b },
		"mul":  func(a, b int) int { return a * b },
		"now":  func() string { return time.Now().Format(time.RFC3339) },
		"code": func(s string) string { return "`" + s + "`" },
	}).Parse(markdownTemplate))

	outputPath := filepath.Join(m.OutputDir, "report.md")
	f, err := os.Create(outputPath)
	if err != nil {
		return "", fmt.Errorf("creating report file: %w", err)
	}
	defer f.Close()

	if err := tmpl.Execute(f, data); err != nil {
		return "", fmt.Errorf("executing template: %w", err)
	}

	return outputPath, nil
}

const markdownTemplate = `# Security Assessment Report - {{.TargetDomain}}

**Confidential - For Authorized Use Only**

| | |
|---|---|
| **Target** | {{.TargetDomain}} |
| **Scan Date** | {{.StartTime}} - {{.EndTime}} |
| **Duration** | {{.Duration}} |
| **Overall Risk** | **{{.RiskRating}}** (Score: {{printf "%.0f" .RiskScore}}) |
| **Total Findings** | {{.TotalFindings}} |
| **Report Generated** | {{.GeneratedAt}} |
| **Tool** | AutoBB v{{.Version}} |

---

## Executive Summary

AutoBB performed an automated security assessment of **{{.TargetDomain}}** on **{{.StartTime}}**.
The assessment encompassed reconnaissance, scanning, and vulnerability testing across
**{{.Subdomains}}** discovered subdomains and **{{.Endpoints}}** live endpoints.

A total of **{{.TotalFindings}}** findings were identified:

| Severity | Count |
|---|---|
| CRITICAL | **{{.CriticalFindings}}** |
| HIGH | **{{.HighFindings}}** |
| MEDIUM | {{.MediumFindings}} |
| LOW | {{.LowFindings}} |
| INFO | {{.InfoFindings}} |
| **Total** | **{{.TotalFindings}}** |

The overall risk rating is **{{.RiskRating}}** with a risk score of **{{printf "%.0f" .RiskScore}}**.

---

## Risk Overview

| Severity | Count | Weight | Score Contribution | Recommendation |
|---|---|---|---|---|
| CRITICAL | {{.CriticalFindings}} | x10 | {{mul .CriticalFindings 10}} | Immediate remediation |
| HIGH | {{.HighFindings}} | x7 | {{mul .HighFindings 7}} | Next patch cycle |
| MEDIUM | {{.MediumFindings}} | x4 | {{mul .MediumFindings 4}} | Planned remediation |
| LOW | {{.LowFindings}} | x1 | {{.LowFindings}} | Future updates |
| INFO | {{.InfoFindings}} | x0 | 0 | Monitor |

**Total Risk Score: {{printf "%.0f" .RiskScore}}** -> **{{.RiskRating}}**

---

## Scope & Methodology

### Assessment Scope

| Property | Value |
|---|---|
| Target Domain | {{code .TargetDomain}} |
| Assessment Type | Automated Bug Bounty (Reconnaissance + Scanning + Vulnerability Assessment + Reporting) |
| Scan Duration | {{.Duration}} |
| Subdomains in Scope | {{.Subdomains}} discovered ({{.ResolvedSubdomains}} resolved with DNS) |
| Endpoints Tested | {{.Endpoints}} live HTTP endpoints |
| URLs Analyzed | {{.URLs}} |

### Scan Configuration

The following custom HTTP headers were sent on **every request** made by the
tool during this assessment. Programs such as Bugcrowd require an
*X-Correlation-Id* header so your testing activity can be attributed to you.

| Header | Value |
|---|---|
{{if .CustomHeaders}}{{range $k, $v := .CustomHeaders}}| {{code $k}} | {{code $v}} |
{{end}}{{else}}| *(none configured)* | *(none)* |
{{end}}

### Testing Methodology

**Phase 1: Reconnaissance**
Subdomain enumeration via passive sources (crt.sh, SecurityTrails), DNS brute-force,
HTTP probing, technology fingerprinting, and URL discovery from public archives.

**Phase 2: Scanning**
TCP port scanning on common ports, directory and file brute-forcing with status-code filtering.

**Phase 3: Vulnerability Assessment**
Automated testing for: XSS (reflected), SQL Injection (error and time-based), SSRF, IDOR,
CORS misconfigurations, open redirects, missing security headers, API flaws, and
information disclosure. Template-based scanning via Nuclei (if available).

**Phase 4: Reporting**
Generation of professional reports with educational content and remediation guidance.

---

## Reconnaissance Results

| Metric | Count |
|---|---|
| Subdomains Discovered | {{.Subdomains}} |
| Resolved Subdomains | {{.ResolvedSubdomains}} |
| Live HTTP Endpoints | {{.Endpoints}} |
| URLs Discovered | {{.URLs}} |
| Technologies Detected | {{.Technologies}} |
| Open Ports | {{.PortsOpen}} |
| Directories / Files Found | {{.Directories}} |

### Discovered Subdomains

{{if .SubdomainList}}
| # | FQDN | Resolved | Source |
|---|---|---|---|
{{range $i, $s := .SubdomainList}}
| {{add $i 1}} | {{code $s.FQDN}} | {{if $s.Resolved}}Yes{{else}}No{{end}} | {{$s.Source}} |
{{end}}
{{else}}
No subdomains were discovered.
{{end}}

### Live Endpoints

{{if .EndpointList}}
| # | URL | Status | Title |
|---|---|---|---|
{{range $i, $ep := .EndpointList}}
| {{add $i 1}} | {{code $ep.URL}} | {{$ep.StatusCode}} | {{$ep.Title}} |
{{end}}
{{else}}
No live endpoints were discovered.
{{end}}

### Detected Technologies

{{if .TechnologyList}}
{{range $t := .TechnologyList}}- {{$t.Name}} {{$t.Version}}
{{end}}
{{else}}
No technologies were detected.
{{end}}

### Discovered URLs

{{if .URLList}}
{{range $u := .URLList}}- {{code $u}}
{{end}}
{{else}}
No URLs were discovered.
{{end}}

### Discovered Directories

{{if .DirectoryList}}
{{range $d := .DirectoryList}}- {{code $d}}
{{end}}
{{else}}
No directories were discovered.
{{end}}

---

## Vulnerability Findings

{{if .Findings}}

{{range $f := .Findings}}
### {{severityBadge $f.Severity}} {{$f.Title}}

**ID:** {{code $f.ID}}
**Type:** {{$f.Type}}
**URL:** {{code $f.URL}}
{{if $f.Parameter}}
**Parameter:** {{code $f.Parameter}}
{{end}}
{{if $f.Payload}}
**Payload:** {{code $f.Payload}}
{{end}}
{{if $f.CWE}}
**CWE:** CWE-{{$f.CWE}}
{{end}}
{{if $f.CVSS}}
**CVSS:** {{$f.CVSS}}
{{end}}

#### Description

{{$f.Description}}

#### Evidence

{{code " "}}
{{$f.Evidence}}
{{code " "}}

#### Understanding This Vulnerability

{{$f.LearningDescription}}

#### Remediation / How to Fix

{{$f.Remediation}}

#### Manual Testing Steps

*These steps are adapted for **{{$.TargetDomain}}**.*

{{$f.ManualTestingSteps}}

---

{{end}}
{{else}}
**No vulnerabilities found.** The target appears to be well-secured against the tested attack vectors.
{{end}}

---

## Manual Verification Guide

Automated findings are **leads, not bounties**. Verify every finding by hand
before reporting it. For each finding above:

1. **Reproduce it yourself.** Open the finding's URL in a browser or replay the
   exact request with Burp Suite / cURL. If it does not reproduce reliably,
   it is likely a false positive.
2. **Include your custom headers.** Your manual requests MUST carry the same
   headers the scan used, or the program cannot attribute your traffic:
   {{if .CustomHeaders}}{{range $k, $v := .CustomHeaders}}
   - {{code $k}}: {{code $v}}{{end}}{{else}}
   - *(no custom headers were configured for this scan)*{{end}}
   In Burp, add them via *Proxy > Options > Match and Replace*. In cURL:
   *curl -H "X-Correlation-Id: your_handle" "&lt;URL&gt;"*.
3. **Confirm real impact.** Can an attacker actually steal data, take over an
   account, or change a victim's state? A bug without user impact usually scores
   Informational.
4. **Collect proof.** Save the request + response, redact anything sensitive,
   and screenshot the proof — this is the evidence you submit.

---

## Educational Reference

### General Security Testing Tips

- Always test only targets you have **written authorization** to assess.
- Use a proxy (Burp Suite, OWASP ZAP) to intercept and modify requests.
- Take screenshots of every finding as proof-of-concept evidence.
- Rate-limit your requests to avoid overwhelming the target.
- Document everything: request/response pairs, timestamps, steps to reproduce.

### Vulnerability Quick Reference

| Type | Risk | Common Params | Initial Test |
|---|---|---|---|
| XSS | HIGH | {{code "q, search, id, name"}} | {{code "<script>alert(1)</script>"}} |
| SQL Injection | CRITICAL | {{code "id, page, product"}} | {{code "' OR '1'='1"}} |
| SSRF | HIGH | {{code "url, file, src, load"}} | {{code "http://127.0.0.1:80"}} |
| IDOR | HIGH | {{code "id, user_id, order_id"}} | Increment IDs |
| Open Redirect | MEDIUM | {{code "url, redirect, next"}} | {{code "https://evil.com"}} |
| CORS Misconfig | HIGH | {{code "Origin"}} header | Custom Origin header |
| Info Disclosure | MEDIUM | Various | Check {{code "/robots.txt"}} |

### Common Testing Tools

| Tool | Purpose |
|---|---|
| **Burp Suite** | Intercepting proxy for web traffic |
| **cURL** | Command-line HTTP client |
| **FFUF / Dirbust** | Directory and file brute-forcing |
| **Interactsh** | OOB interaction tracking (SSRF, blind XXE) |
| **Chrome DevTools** | Browser-based request/response inspection |

---

*Report generated by **AutoBB v{{.Version}}** on {{.GeneratedAt}}*
*Automated Bug Bounty Tool - For Authorized Testing Only*
`

