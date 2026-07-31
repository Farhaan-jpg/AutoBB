package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// HTMLReport generates an HTML vulnerability report.
type HTMLReport struct {
	OutputDir string
}

// NewHTMLReport creates a new HTML report generator.
func NewHTMLReport(outputDir string) *HTMLReport {
	return &HTMLReport{OutputDir: outputDir}
}

// Generate creates the HTML report file with embedded CSS and JavaScript.
func (h *HTMLReport) Generate(result *model.ScanResult) (string, error) {
	if err := os.MkdirAll(h.OutputDir, 0755); err != nil {
		return "", fmt.Errorf("creating output dir: %w", err)
	}

	// Sort findings by severity (critical first)
	findings := result.Findings
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity > findings[j].Severity
		}
		return findings[i].Title < findings[j].Title
	})

	// Calculate risk score
	riskScore := float64(result.CriticalFindings)*10 + float64(result.HighFindings)*7 +
		float64(result.MediumFindings)*4 + float64(result.LowFindings)*1
	var riskRating string
	switch {
	case riskScore >= 50:
		riskRating = "Critical"
	case riskScore >= 25:
		riskRating = "High"
	case riskScore >= 10:
		riskRating = "Medium"
	case riskScore >= 1:
		riskRating = "Low"
	default:
		riskRating = "Informational"
	}

	duration := result.EndTime.Sub(result.StartTime).Round(time.Second).String()

	// Build finding counts by type
	typeCounts := make(map[string]int)
	for _, f := range findings {
		typeCounts[string(f.Type)]++
	}
	typeCountsJSON, _ := json.Marshal(typeCounts)

	// Build severity timeline data
	sevCounts := map[string]int{
		"critical": result.CriticalFindings,
		"high":     result.HighFindings,
		"medium":   result.MediumFindings,
		"low":      result.LowFindings,
		"info":     result.InfoFindings,
	}
	sevCountsJSON, _ := json.Marshal(sevCounts)

	// Convert findings to template-friendly format with all educational fields
	type tmplFinding struct {
		ID                  string
		Title               string
		Severity            string
		SeverityNum         int
		Type                string
		URL                 string
		Parameter           string
		Payload             string
		Description         string
		Evidence            string
		Remediation         string
		CWE                 int
		CVSS                float64
		LearningDescription string
		ManualTestingSteps  string
	}

	var tmplFindings []tmplFinding
	for _, f := range findings {
		tmplFindings = append(tmplFindings, tmplFinding{
			ID:                  f.ID,
			Title:               f.Title,
			Severity:            strings.ToUpper(f.Severity.String()),
			SeverityNum:         int(f.Severity),
			Type:                string(f.Type),
			URL:                 f.URL,
			Parameter:           f.Parameter,
			Payload:             f.Payload,
			Description:         f.Description,
			Evidence:            f.Evidence,
			Remediation:         f.Remediation,
			CWE:                 f.CWE,
			CVSS:                f.CVSS,
			LearningDescription: f.LearningDescription,
			ManualTestingSteps:  f.ManualTestingSteps,
		})
	}

	// Count subdomains with DNS records
	resolvedCount := 0
	for _, s := range result.SubdomainList {
		if s.Resolved {
			resolvedCount++
		}
	}

	data := map[string]interface{}{
		"TargetDomain":       result.TargetDomain,
		"StartTime":          result.StartTime.Format("2006-01-02 15:04:05 MST"),
		"EndTime":            result.EndTime.Format("2006-01-02 15:04:05 MST"),
		"Duration":           duration,
		"TotalFindings":      result.TotalFindings,
		"CriticalFindings":   result.CriticalFindings,
		"HighFindings":       result.HighFindings,
		"MediumFindings":     result.MediumFindings,
		"LowFindings":        result.LowFindings,
		"InfoFindings":       result.InfoFindings,
		"RiskScore":          riskScore,
		"RiskRating":         riskRating,
		"Subdomains":         result.Subdomains,
		"ResolvedSubdomains": resolvedCount,
		"Endpoints":          result.Endpoints,
		"URLs":               result.URLs,
		"Technologies":       result.Technologies,
		"PortsOpen":          result.PortsOpen,
		"Directories":        result.Directories,
		"Findings":           tmplFindings,
		"FindingsJSON":       toJSON(tmplFindings),
		"SeverityCountsJSON": string(sevCountsJSON),
		"TypeCountsJSON":     string(typeCountsJSON),
		"GeneratedAt":        time.Now().Format("2006-01-02 15:04:05 MST"),
		"Version":            "2.0.0",
		"SubdomainList":      result.SubdomainList,
		"EndpointList":       result.EndpointList,
		"URLList":            result.URLList,
		"DirectoryList":      result.DirectoryList,
		"TechnologyList":     result.TechnologyList,
		"HasSensitiveData":   hasType(findings, model.VulnTypeInfoDisclosure),
		"HasBruteForce":      result.Directories > 0,
		"CustomHeaders":      result.CustomHeaders,
	}

	tmpl := template.Must(template.New("html").Funcs(template.FuncMap{
		"lower":  strings.ToLower,
		"upper":  strings.ToUpper,
		"toJSON": toJSON,
		"join":   strings.Join,
		"mul":    func(a, b int) int { return a * b },
		"add":    func(a, b int) int { return a + b },
		"truncateURL": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n] + "..."
		},
		"nl2br": func(s string) template.HTML {
			return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(s), "\n", "<br>"))
		},
	}).Parse(htmlTemplate))

	outputPath := filepath.Join(h.OutputDir, "report.html")
	f, err := os.Create(outputPath)
	if err != nil {
		return "", fmt.Errorf("creating HTML file: %w", err)
	}
	defer f.Close()

	if err := tmpl.Execute(f, data); err != nil {
		return "", fmt.Errorf("executing HTML template: %w", err)
	}

	return outputPath, nil
}

func toJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func hasType(findings []model.Finding, vt model.VulnType) bool {
	for _, f := range findings {
		if f.Type == vt {
			return true
		}
	}
	return false
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Assessment Report - {{.TargetDomain}}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
/* ── Reset & Base ── */
*, *::before, *::after { margin: 0; padding: 0; box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, Oxygen, Ubuntu, sans-serif;
  background: #0b0f19; color: #e1e7f0; line-height: 1.7; font-size: 14px;
}
a { color: #58a6ff; text-decoration: none; }
a:hover { text-decoration: underline; }
code {
  font-family: 'Cascadia Code', 'Fira Code', 'JetBrains Mono', Consolas, monospace;
  background: #1a2332; padding: 1px 6px; border-radius: 4px; font-size: 13px; color: #f0f6fc;
}
pre {
  font-family: 'Cascadia Code', 'Fira Code', 'JetBrains Mono', Consolas, monospace;
  background: #0d1520; padding: 16px; border-radius: 8px; overflow-x: auto;
  font-size: 13px; line-height: 1.5; border: 1px solid #1e2a3a; color: #e1e7f0;
  max-height: 400px; overflow-y: auto; white-space: pre-wrap; word-break: break-all;
}

/* ── Layout ── */
.container { max-width: 1200px; margin: 0 auto; padding: 0 24px; }

/* ── Sidebar Navigation ── */
.sidebar {
  position: fixed; top: 0; left: 0; width: 240px; height: 100vh;
  background: #0d1520; border-right: 1px solid #1e2a3a;
  overflow-y: auto; z-index: 100; padding: 20px 0;
}
.sidebar-logo { padding: 0 20px 16px; border-bottom: 1px solid #1e2a3a; margin-bottom: 12px; }
.sidebar-logo h2 { color: #58a6ff; font-size: 16px; }
.sidebar-logo p { color: #6e7f96; font-size: 11px; margin-top: 2px; }
.sidebar nav a {
  display: block; padding: 8px 20px; color: #8b9ab0; font-size: 13px;
  border-left: 3px solid transparent; transition: all 0.15s;
}
.sidebar nav a:hover, .sidebar nav a.active {
  color: #e1e7f0; background: #0f1926; border-left-color: #58a6ff; text-decoration: none;
}
.sidebar nav a.section-label { color: #6e7f96; font-size: 10px; text-transform: uppercase; letter-spacing: 1px; padding-top: 16px; padding-bottom: 4px; border-left-color: transparent; }
.sidebar nav a.section-label:hover { background: transparent; color: #6e7f96; }
.main-content { margin-left: 240px; }

/* ── Cover Page ── */
.cover {
  min-height: 100vh; display: flex; flex-direction: column; justify-content: center;
  padding: 80px 60px; position: relative;
  background: linear-gradient(135deg, #0b0f19 0%, #111c2f 50%, #0b0f19 100%);
  border-bottom: 3px solid #1e2a3a;
}
.cover .badge { display: inline-block; padding: 4px 16px; border-radius: 20px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; background: rgba(88,166,255,0.15); color: #58a6ff; margin-bottom: 24px; }
.cover h1 { font-size: 42px; font-weight: 800; color: #fff; margin-bottom: 8px; letter-spacing: -1px; }
.cover .subtitle { font-size: 18px; color: #8b9ab0; margin-bottom: 32px; }
.cover .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-top: 32px; padding: 24px; background: rgba(13,21,32,0.7); border: 1px solid #1e2a3a; border-radius: 12px; }
.cover .meta-item .label { font-size: 11px; color: #6e7f96; text-transform: uppercase; letter-spacing: 1px; }
.cover .meta-item .value { font-size: 16px; color: #e1e7f0; font-weight: 600; margin-top: 4px; }
.cover .risk-badge { display: inline-block; padding: 8px 24px; border-radius: 8px; font-size: 20px; font-weight: 700; margin-top: 16px; }
.risk-critical { background: rgba(248,81,73,0.2); color: #f85149; border: 1px solid rgba(248,81,73,0.4); }
.risk-high { background: rgba(210,153,34,0.2); color: #d29922; border: 1px solid rgba(210,153,34,0.4); }
.risk-medium { background: rgba(88,166,255,0.2); color: #58a6ff; border: 1px solid rgba(88,166,255,0.4); }
.risk-low { background: rgba(63,185,80,0.2); color: #3fb950; border: 1px solid rgba(63,185,80,0.4); }

/* ── Sections ── */
.section { padding: 48px 60px; border-bottom: 1px solid #1a2332; }
.section-header { margin-bottom: 32px; }
.section-header h2 { font-size: 24px; font-weight: 700; color: #fff; margin-bottom: 8px; }
.section-header h2 .num { color: #58a6ff; margin-right: 8px; }
.section-header p { color: #8b9ab0; font-size: 14px; }
.section-header .divider { width: 60px; height: 3px; background: #58a6ff; border-radius: 2px; margin-top: 12px; }

/* ── Cards ── */
.card { background: #0d1520; border: 1px solid #1e2a3a; border-radius: 12px; overflow: hidden; margin-bottom: 20px; }
.card-header { padding: 16px 20px; border-bottom: 1px solid #1e2a3a; display: flex; align-items: center; justify-content: space-between; }
.card-header h3 { font-size: 16px; color: #e1e7f0; }
.card-body { padding: 20px; }

/* ── Summary Grid ── */
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 32px; }
.summary-card { text-align: center; padding: 20px 12px; border-radius: 12px; border: 1px solid #1e2a3a; background: #0d1520; }
.summary-card .count { font-size: 36px; font-weight: 800; line-height: 1; }
.summary-card .label { font-size: 11px; color: #6e7f96; text-transform: uppercase; letter-spacing: 1px; margin-top: 8px; }
.summary-card .sub-label { font-size: 11px; color: #8b9ab0; margin-top: 2px; }
.summary-card.total { border-color: #58a6ff; background: rgba(88,166,255,0.05); }

/* ── Charts ── */
.charts-row { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 32px; }
.chart-box { background: #0d1520; border: 1px solid #1e2a3a; border-radius: 12px; padding: 20px; }
.chart-box h4 { font-size: 14px; color: #8b9ab0; margin-bottom: 12px; text-align: center; }
.chart-container { max-width: 340px; margin: 0 auto; }

/* ── Severity Colors ── */
.c-critical { color: #f85149; }
.c-high { color: #d29922; }
.c-medium { color: #58a6ff; }
.c-low { color: #3fb950; }
.c-info { color: #8b949e; }
.bg-critical { background: #f85149; color: #fff; }
.bg-high { background: #d29922; color: #000; }
.bg-medium { background: #58a6ff; color: #fff; }
.bg-low { background: #3fb950; color: #000; }
.bg-info { background: #8b949e; color: #fff; }
.bg-success { background: #3fb950; color: #000; }

/* ── Findings ── */
.finding { border: 1px solid #1e2a3a; border-radius: 12px; margin-bottom: 20px; overflow: hidden; }
.finding-header {
  padding: 16px 20px; display: flex; align-items: center; gap: 12px;
  cursor: pointer; user-select: none; transition: background 0.15s;
}
.finding-header:hover { background: rgba(255,255,255,0.02); }
.finding-header .severity-line { width: 4px; align-self: stretch; border-radius: 2px; flex-shrink: 0; }
.finding.critical .severity-line { background: #f85149; }
.finding.high .severity-line { background: #d29922; }
.finding.medium .severity-line { background: #58a6ff; }
.finding.low .severity-line { background: #3fb950; }
.finding.info .severity-line { background: #8b949e; }
.finding-header .info { flex: 1; }
.finding-header .info h3 { font-size: 15px; color: #e1e7f0; margin-bottom: 4px; }
.finding-header .info .meta { font-size: 12px; color: #6e7f96; }
.finding-header .toggle { color: #6e7f96; font-size: 12px; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 10px; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }
.badge-sm { font-size: 10px; padding: 1px 8px; border-radius: 8px; }
.finding-body { padding: 0 20px 20px; }
.finding-tabs { display: flex; gap: 4px; margin-bottom: 16px; border-bottom: 1px solid #1e2a3a; padding-bottom: 0; }
.finding-tab { padding: 8px 16px; font-size: 13px; color: #6e7f96; cursor: pointer; border-bottom: 2px solid transparent; transition: all 0.15s; background: none; border-top: none; border-left: none; border-right: none; font-family: inherit; }
.finding-tab:hover { color: #e1e7f0; }
.finding-tab.active { color: #58a6ff; border-bottom-color: #58a6ff; }
.tab-content { display: none; }
.tab-content.active { display: block; }
.tab-content h4 { font-size: 13px; color: #8b9ab0; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px; }
.tab-content p, .tab-content div { font-size: 14px; color: #e1e7f0; line-height: 1.7; }
.info-box { background: #0f1926; border: 1px solid #1e2a3a; border-radius: 8px; padding: 16px; margin-top: 12px; }
.info-box.warning { border-left: 3px solid #d29922; }
.info-box.success { border-left: 3px solid #3fb950; }

/* ── Tables ── */
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px 14px; text-align: left; border-bottom: 1px solid #1a2332; font-size: 13px; }
th { color: #6e7f96; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; background: #0d1520; }
tr:hover td { background: rgba(255,255,255,0.02); }

/* ── Recon Data ── */
.recon-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
.recon-stat { background: #0d1520; border: 1px solid #1e2a3a; border-radius: 8px; padding: 16px; text-align: center; }
.recon-stat .num { font-size: 28px; font-weight: 700; color: #58a6ff; }
.recon-stat .desc { font-size: 12px; color: #6e7f96; margin-top: 4px; }
.data-list { display: grid; gap: 4px; }
.data-item { padding: 6px 0; border-bottom: 1px solid #1a2332; font-size: 13px; display: flex; justify-content: space-between; }
.data-item:last-child { border-bottom: none; }
.data-item .url { color: #58a6ff; font-family: monospace; }
.data-item .status { font-size: 11px; padding: 1px 8px; border-radius: 4px; }
.tag { display: inline-block; padding: 2px 10px; border-radius: 10px; font-size: 11px; background: rgba(88,166,255,0.12); color: #58a6ff; margin: 2px; }

/* ── Footer ── */
footer { padding: 32px 60px; text-align: center; color: #6e7f96; font-size: 12px; border-top: 1px solid #1a2332; }
footer strong { color: #8b9ab0; }

/* ── Collapsible ── */
.collapsible { cursor: pointer; user-select: none; }
.collapsible::after { content: ' \25BC'; font-size: 10px; color: #6e7f96; }
.collapsible.active::after { content: ' \25B2'; }
.collapsible-content { display: none; }
.collapsible-content.show { display: block; }

/* ── Responsive ── */
@media (max-width: 768px) {
  .sidebar { display: none; }
  .main-content { margin-left: 0; }
  .cover, .section { padding: 32px 20px; }
  .charts-row { grid-template-columns: 1fr; }
  .cover h1 { font-size: 28px; }
  .summary-grid { grid-template-columns: repeat(3, 1fr); }
}

/* ── Print ── */
@media print {
  .sidebar { display: none; }
  .main-content { margin-left: 0; }
  .finding-tabs { display: none; }
  .tab-content { display: block !important; }
  .tab-content:not(:first-of-type) { display: block !important; }
  .section { page-break-inside: avoid; }
  .finding { page-break-inside: avoid; }
}

/* ── Scrollbar ── */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: #0b0f19; }
::-webkit-scrollbar-thumb { background: #1e2a3a; border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: #2a3a50; }

/* ── Methodology Timeline ── */
.timeline { position: relative; padding-left: 28px; }
.timeline::before { content: ''; position: absolute; left: 8px; top: 0; bottom: 0; width: 2px; background: #1e2a3a; }
.timeline-item { position: relative; margin-bottom: 24px; }
.timeline-item::before { content: ''; position: absolute; left: -24px; top: 6px; width: 12px; height: 12px; border-radius: 50%; background: #58a6ff; border: 2px solid #0b0f19; }
.timeline-item h4 { font-size: 15px; color: #e1e7f0; margin-bottom: 4px; }
.timeline-item p { font-size: 13px; color: #6e7f96; }

/* ── No findings ── */
.no-findings { text-align: center; padding: 60px 20px; }
.no-findings .icon { font-size: 48px; margin-bottom: 16px; }
.no-findings h3 { font-size: 20px; color: #3fb950; margin-bottom: 8px; }
.no-findings p { color: #8b9ab0; }
</style>
</head>
<body>

<!-- ── Sidebar ── -->
<aside class="sidebar">
  <div class="sidebar-logo">
    <h2>AutoBB</h2>
    <p>Security Assessment Report</p>
  </div>
  <nav>
    <a href="#cover" class="active">Cover</a>
    <a href="#executive-summary" class="section-label">Executive Summary</a>
    <a href="#risk-overview">Risk Overview</a>
    <a href="#scope-methodology" class="section-label">Scope &amp; Methodology</a>
    <a href="#methodology">Methodology</a>
    <a href="#reconnaissance" class="section-label">Reconnaissance</a>
    <a href="#subdomains">Subdomains</a>
    <a href="#endpoints">Endpoints &amp; URLs</a>
    <a href="#technologies">Technologies</a>
    <a href="#directories">Directory Discovery</a>
    <a href="#findings" class="section-label">Vulnerabilities</a>
    {{range .Findings}}
    <a href="#finding-{{.ID}}">{{.Title}}</a>
    {{end}}
    <a href="#appendix" class="section-label">Appendix</a>
    <a href="#educational-reference">Educational Reference</a>
  </nav>
</aside>

<!-- ── Main Content ── -->
<div class="main-content">

<!-- ════════════════════════════════════════ -->
<!-- COVER PAGE -->
<!-- ════════════════════════════════════════ -->
<section id="cover" class="cover">
  <div class="badge">Confidential — For Authorized Use Only</div>
  <h1>Security Assessment Report</h1>
  <p class="subtitle">Automated Bug Bounty Assessment for <strong>{{.TargetDomain}}</strong></p>

  <div class="risk-badge risk-{{.RiskRating | lower}}">
    Overall Risk: {{.RiskRating}} (Score: {{printf "%.0f" .RiskScore}})
  </div>

  <div class="meta-grid">
    <div class="meta-item">
      <div class="label">Target</div>
      <div class="value">{{.TargetDomain}}</div>
    </div>
    <div class="meta-item">
      <div class="label">Scan Date</div>
      <div class="value">{{.StartTime}} — {{.EndTime}}</div>
    </div>
    <div class="meta-item">
      <div class="label">Duration</div>
      <div class="value">{{.Duration}}</div>
    </div>
    <div class="meta-item">
      <div class="label">Total Findings</div>
      <div class="value">{{.TotalFindings}}</div>
    </div>
    <div class="meta-item">
      <div class="label">Report Generated</div>
      <div class="value">{{.GeneratedAt}}</div>
    </div>
    <div class="meta-item">
      <div class="label">Tool Version</div>
      <div class="value">AutoBB v{{.Version}}</div>
    </div>
  </div>
</section>

<!-- ════════════════════════════════════════ -->
<!-- EXECUTIVE SUMMARY -->
<!-- ════════════════════════════════════════ -->
<section id="executive-summary" class="section">
  <div class="section-header">
    <h2><span class="num">01</span>Executive Summary</h2>
    <div class="divider"></div>
    <p>High-level overview of the security assessment findings and risk posture.</p>
  </div>

  <div class="card">
    <div class="card-body">
      <p style="margin-bottom:16px;">
        AutoBB performed an automated security assessment of <strong>{{.TargetDomain}}</strong>
        on <strong>{{.StartTime}}</strong>. The assessment encompassed reconnaissance,
        scanning, and vulnerability testing across {{.Subdomains}} discovered subdomains
        and {{.Endpoints}} live endpoints.
      </p>
      <p style="margin-bottom:16px;">
        A total of <strong>{{.TotalFindings}}</strong> findings were identified:
        <strong class="c-critical">{{.CriticalFindings}} Critical</strong>,
        <strong class="c-high">{{.HighFindings}} High</strong>,
        <strong class="c-medium">{{.MediumFindings}} Medium</strong>,
        <strong class="c-low">{{.LowFindings}} Low</strong>, and
        <strong class="c-info">{{.InfoFindings}} Informational</strong>.
      </p>
      <p>
        The overall risk rating is <strong>{{.RiskRating}}</strong> with a risk score of
        <strong>{{printf "%.0f" .RiskScore}}</strong>. Immediate attention is recommended
        for Critical and High severity findings.
      </p>
    </div>
  </div>

  <h3 style="font-size:16px;color:#e1e7f0;margin-bottom:16px;">Severity Breakdown</h3>
  <div class="summary-grid">
    <div class="summary-card"><div class="count c-critical">{{.CriticalFindings}}</div><div class="label">Critical</div></div>
    <div class="summary-card"><div class="count c-high">{{.HighFindings}}</div><div class="label">High</div></div>
    <div class="summary-card"><div class="count c-medium">{{.MediumFindings}}</div><div class="label">Medium</div></div>
    <div class="summary-card"><div class="count c-low">{{.LowFindings}}</div><div class="label">Low</div></div>
    <div class="summary-card"><div class="count c-info">{{.InfoFindings}}</div><div class="label">Info</div></div>
    <div class="summary-card total"><div class="count" style="color:#fff">{{.TotalFindings}}</div><div class="label">Total Findings</div></div>
  </div>

  <div class="charts-row">
    <div class="chart-box">
      <h4>Severity Distribution</h4>
      <div class="chart-container"><canvas id="severityChart"></canvas></div>
    </div>
    <div class="chart-box">
      <h4>Findings by Vulnerability Type</h4>
      <div class="chart-container"><canvas id="typeChart"></canvas></div>
    </div>
  </div>
</section>

<!-- ════════════════════════════════════════ -->
<!-- RISK OVERVIEW -->
<!-- ════════════════════════════════════════ -->
<section id="risk-overview" class="section">
  <div class="section-header">
    <h2><span class="num">02</span>Risk Overview</h2>
    <div class="divider"></div>
    <p>Detailed breakdown of findings by severity and type.</p>
  </div>

  <div class="card">
    <div class="card-body">
      <table>
        <thead>
          <tr><th>Severity</th><th>Count</th><th>Risk Score Contribution</th><th>Recommendation</th></tr>
        </thead>
        <tbody>
          <tr>
            <td><span class="badge bg-critical">Critical</span></td>
            <td>{{.CriticalFindings}}</td>
            <td>{{mul .CriticalFindings 10 | printf "%.0f"}} (×10)</td>
            <td>Immediate remediation required</td>
          </tr>
          <tr>
            <td><span class="badge bg-high">High</span></td>
            <td>{{.HighFindings}}</td>
            <td>{{mul .HighFindings 7 | printf "%.0f"}} (×7)</td>
            <td>Prioritize for next patch cycle</td>
          </tr>
          <tr>
            <td><span class="badge bg-medium">Medium</span></td>
            <td>{{.MediumFindings}}</td>
            <td>{{mul .MediumFindings 4 | printf "%.0f"}} (×4)</td>
            <td>Address in planned remediation</td>
          </tr>
          <tr>
            <td><span class="badge bg-low">Low</span></td>
            <td>{{.LowFindings}}</td>
            <td>{{.LowFindings}} (×1)</td>
            <td>Address in future updates</td>
          </tr>
          <tr>
            <td><span class="badge bg-info">Info</span></td>
            <td>{{.InfoFindings}}</td>
            <td>0</td>
            <td>Review and monitor</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<!-- ════════════════════════════════════════ -->
<!-- SCOPE & METHODOLOGY -->
<!-- ════════════════════════════════════════ -->
<section id="methodology" class="section">
  <div class="section-header">
    <h2><span class="num">03</span>Scope &amp; Methodology</h2>
    <div class="divider"></div>
    <p>Assessment scope, methodology, and testing approach.</p>
  </div>

  <div class="card">
    <div class="card-header"><h3>Assessment Scope</h3></div>
    <div class="card-body">
      <table>
        <tr><th>Property</th><th>Value</th></tr>
        <tr><td>Target Domain</td><td><code>{{.TargetDomain}}</code></td></tr>
        <tr><td>Assessment Type</td><td>Automated Bug Bounty (Recon + Scan + Vulnerability Assessment + Report)</td></tr>
        <tr><td>Scan Duration</td><td>{{.Duration}}</td></tr>
        <tr><td>Subdomains in Scope</td><td>{{.Subdomains}} discovered ({{.ResolvedSubdomains}} resolved)</td></tr>
        <tr><td>Endpoints Tested</td><td>{{.Endpoints}} live endpoints</td></tr>
        <tr><td>URLs Analyzed</td><td>{{.URLs}}</td></tr>
      </table>
    </div>
  </div>

  <div class="card">
    <div class="card-header"><h3>Scan Configuration — Request Headers</h3></div>
    <div class="card-body">
      <p style="color:#8b9ab0;margin-bottom:12px;">
        These custom HTTP headers were sent on <strong>every request</strong> during the
        assessment. Programs such as Bugcrowd require an <code>X-Correlation-Id</code>
        header so your testing activity is attributed to your account.
      </p>
      <table>
        <thead><tr><th>Header</th><th>Value</th></tr></thead>
        <tbody>
        {{if .CustomHeaders}}
        {{range $k, $v := .CustomHeaders}}
        <tr><td><code>{{$k}}</code></td><td><code>{{$v}}</code></td></tr>
        {{end}}
        {{else}}
        <tr><td colspan="2" style="color:#6e7f96;">No custom headers were configured for this scan.</td></tr>
        {{end}}
        </tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <div class="card-header"><h3>Testing Methodology</h3></div>
    <div class="card-body">
      <div class="timeline">
        <div class="timeline-item">
          <h4>Phase 1: Reconnaissance</h4>
          <p>Subdomain enumeration via passive sources (crt.sh, SecurityTrails), DNS brute-force, HTTP probing, technology fingerprinting, and URL discovery from public archives.</p>
        </div>
        <div class="timeline-item">
          <h4>Phase 2: Scanning</h4>
          <p>TCP port scanning on common ports, directory and file brute-forcing with status-code filtering.</p>
        </div>
        <div class="timeline-item">
          <h4>Phase 3: Vulnerability Assessment</h4>
          <p>Automated testing for: XSS (reflected), SQL Injection (error &amp; time-based), SSRF, IDOR, CORS misconfigurations, open redirects, missing security headers, API flaws, and information disclosure. Template-based scanning via Nuclei (if available).</p>
        </div>
        <div class="timeline-item">
          <h4>Phase 4: Reporting</h4>
          <p>Generation of professional reports in HTML, Markdown, and JSON formats with educational content and remediation guidance.</p>
        </div>
      </div>
    </div>
  </div>
</section>

<!-- ════════════════════════════════════════ -->
<!-- RECONNAISSANCE -->
<!-- ════════════════════════════════════════ -->
<section id="reconnaissance" class="section">
  <div class="section-header">
    <h2><span class="num">04</span>Reconnaissance Results</h2>
    <div class="divider"></div>
    <p>Discoveries from the reconnaissance phase including subdomains, endpoints, technologies, and directory listings.</p>
  </div>

  <div class="recon-stats">
    <div class="recon-stat"><div class="num">{{.Subdomains}}</div><div class="desc">Subdomains</div></div>
    <div class="recon-stat"><div class="num">{{.ResolvedSubdomains}}</div><div class="desc">Resolved</div></div>
    <div class="recon-stat"><div class="num">{{.Endpoints}}</div><div class="desc">Live Endpoints</div></div>
    <div class="recon-stat"><div class="num">{{.URLs}}</div><div class="desc">URLs Found</div></div>
    <div class="recon-stat"><div class="num">{{.Technologies}}</div><div class="desc">Technologies</div></div>
    <div class="recon-stat"><div class="num">{{.PortsOpen}}</div><div class="desc">Open Ports</div></div>
  </div>

  <!-- Subdomains -->
  <div class="card" id="subdomains">
    <div class="card-header"><h3>Discovered Subdomains ({{.Subdomains}})</h3></div>
    <div class="card-body">
      {{if .SubdomainList}}
      <div style="max-height:400px;overflow-y:auto;">
        <table>
          <thead><tr><th>#</th><th>Subdomain</th><th>Resolved</th><th>Source</th></tr></thead>
          <tbody>
            {{range $i, $s := .SubdomainList}}
            <tr>
              <td>{{add $i 1}}</td>
              <td><code>{{$s.FQDN}}</code></td>
              <td>{{if $s.Resolved}}✅ Yes{{else}}❌ No{{end}}</td>
              <td>{{$s.Source}}</td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
      {{else}}
      <p style="color:#6e7f96;text-align:center;padding:20px;">No subdomains were discovered.</p>
      {{end}}
    </div>
  </div>

  <!-- Endpoints -->
  <div class="card" id="endpoints">
    <div class="card-header"><h3>Live Endpoints ({{.Endpoints}})</h3></div>
    <div class="card-body">
      {{if .EndpointList}}
      <div style="max-height:400px;overflow-y:auto;">
        <table>
          <thead><tr><th>#</th><th>URL</th><th>Status</th><th>Title</th><th>Type</th></tr></thead>
          <tbody>
            {{range $i, $ep := .EndpointList}}
            <tr>
              <td>{{add $i 1}}</td>
              <td><code>{{$ep.URL}}</code></td>
              <td><span class="status badge-sm {{if ge $ep.StatusCode 200}}{{if le $ep.StatusCode 299}}bg-success{{else if le $ep.StatusCode 399}}bg-high{{else}}bg-critical{{end}}{{end}}">{{$ep.StatusCode}}</span></td>
              <td>{{$ep.Title}}</td>
              <td>{{$ep.ContentType}}</td>
            </tr>
            {{end}}
          </tbody>
        </table>
      </div>
      {{else}}
      <p style="color:#6e7f96;text-align:center;padding:20px;">No endpoints were discovered.</p>
      {{end}}
    </div>
  </div>

  <!-- Discovered URLs -->
  {{if .URLList}}
  <div class="card">
    <div class="card-header"><h3>Discovered URLs ({{.URLs}})</h3></div>
    <div class="card-body">
      <div style="max-height:300px;overflow-y:auto;">
        <div class="data-list">
          {{range $i, $u := .URLList}}
          <div class="data-item"><span class="url">{{$u}}</span></div>
          {{end}}
        </div>
      </div>
    </div>
  </div>
  {{end}}

  <!-- Technologies -->
  <div class="card" id="technologies">
    <div class="card-header"><h3>Detected Technologies ({{.Technologies}})</h3></div>
    <div class="card-body">
      {{if .TechnologyList}}
        {{range $i, $t := .TechnologyList}}
        <span class="tag">{{$t.Name}}{{$t.Version}}</span>
        {{end}}
      {{else}}
      <p style="color:#6e7f96;text-align:center;padding:20px;">No technologies were detected.</p>
      {{end}}
    </div>
  </div>

  <!-- Directory Discovery -->
  <div class="card" id="directories">
    <div class="card-header"><h3>Discovered Directories &amp; Files ({{.Directories}})</h3></div>
    <div class="card-body">
      {{if .DirectoryList}}
      <div style="max-height:400px;overflow-y:auto;">
        <div class="data-list">
          {{range $i, $d := .DirectoryList}}
          <div class="data-item"><span class="url">{{$d}}</span></div>
          {{end}}
        </div>
      </div>
      {{else}}
      <p style="color:#6e7f96;text-align:center;padding:20px;">No directories or files were discovered.</p>
      {{end}}
    </div>
  </div>
</section>

<!-- ════════════════════════════════════════ -->
<!-- VULNERABILITY FINDINGS -->
<!-- ════════════════════════════════════════ -->
<section id="findings" class="section">
  <div class="section-header">
    <h2><span class="num">05</span>Vulnerability Findings</h2>
    <div class="divider"></div>
    <p>Detailed findings categorized by severity with descriptions, evidence, remediation guidance, and educational content.</p>
  </div>

  {{if .Findings}}
  <p style="margin-bottom:16px;color:#8b9ab0;">
    Total: <strong>{{.TotalFindings}}</strong> findings
    ({{.CriticalFindings}} Critical, {{.HighFindings}} High,
    {{.MediumFindings}} Medium, {{.LowFindings}} Low, {{.InfoFindings}} Info).
    Click on each finding header to expand and view details.
  </p>

  {{range .Findings}}
  <div class="finding {{.Severity | lower}}">
    <div class="finding-header" onclick="toggleFinding(this)">
      <div class="severity-line"></div>
      <div class="info">
        <h3><span class="badge {{.Severity | lower}}">{{.Severity}}</span> {{.Title}}</h3>
        <div class="meta">
          Type: <strong>{{.Type}}</strong>
          {{if .URL}} | URL: <code>{{truncateURL .URL 80}}</code>{{end}}
          {{if .CWE}} | CWE: <strong>CWE-{{.CWE}}</strong>{{end}}
          {{if .CVSS}} | CVSS: <strong>{{.CVSS}}</strong>{{end}}
        </div>
      </div>
      <span class="toggle">▼</span>
    </div>
    <div class="finding-body" style="display:none;">
      <!-- Tabs -->
      <div class="finding-tabs">
        <button class="finding-tab active" onclick="switchTab(this, 'desc-{{.ID}}')">Description &amp; Evidence</button>
        <button class="finding-tab" onclick="switchTab(this, 'edu-{{.ID}}')">Learning &amp; Remediation</button>
        <button class="finding-tab" onclick="switchTab(this, 'manual-{{.ID}}')">Manual Testing Guide</button>
      </div>

      <!-- Tab 1: Description & Evidence -->
      <div id="desc-{{.ID}}" class="tab-content active">
        <h4>Description</h4>
        <p>{{.Description}}</p>
        {{if .Parameter}}<p style="margin-top:8px;"><strong>Parameter:</strong> <code>{{.Parameter}}</code>{{end}}
        {{if .Payload}} <strong>Payload:</strong> <code>{{.Payload}}</code>{{end}}</p>
        {{if .Evidence}}
        <h4 style="margin-top:16px;">Evidence</h4>
        <pre>{{.Evidence}}</pre>
        {{end}}
      </div>

      <!-- Tab 2: Learning & Remediation -->
      <div id="edu-{{.ID}}" class="tab-content">
        {{if .LearningDescription}}
        <h4>Understanding This Vulnerability</h4>
        <div class="info-box">{{.LearningDescription | nl2br}}</div>
        {{end}}

        <h4 style="margin-top:16px;">How to Fix</h4>
        <div class="info-box success">{{.Remediation}}</div>

        <h4 style="margin-top:16px;">Severity Context</h4>
        <table>
          <tr><th>Attribute</th><th>Value</th></tr>
          <tr><td>CWE ID</td><td>{{if .CWE}}CWE-{{.CWE}}{{else}}N/A{{end}}</td></tr>
          <tr><td>CVSS Score</td><td>{{if .CVSS}}{{.CVSS}}{{else}}N/A{{end}}</td></tr>
          <tr><td>Severity</td><td><span class="badge {{.Severity | lower}}">{{.Severity}}</span></td></tr>
        </table>
      </div>

      <!-- Tab 3: Manual Testing Guide -->
      <div id="manual-{{.ID}}" class="tab-content">
        {{if .ManualTestingSteps}}
        <h4>Manual Testing Steps (for {{$.TargetDomain}})</h4>
        <div class="info-box warning">{{.ManualTestingSteps | nl2br}}</div>
        <p style="margin-top:12px;font-size:12px;color:#6e7f96;">
          💡 These steps are adapted for <strong>{{$.TargetDomain}}</strong>. Replace placeholder values with actual parameters specific to your target.
        </p>
        {{else}}
        <p>No specific manual testing steps available for this finding type.</p>
        {{end}}
        {{if $.CustomHeaders}}
        <h4 style="margin-top:16px;">Include Your Tracking Headers When Testing Manually</h4>
        <div class="info-box warning">
          Replay these requests with the same custom headers the scan used, or the
          program cannot attribute your traffic. Add them in Burp via
          <em>Proxy &gt; Options &gt; Match and Replace</em>, or with cURL:
          {{range $k, $v := $.CustomHeaders}}
          <pre>curl -H "{{$k}}: {{$v}}" "&lt;URL&gt;"</pre>
          {{end}}
        </div>
        {{end}}
      </div>
    </div>
  </div>
  {{end}}

  {{else}}
  <div class="card">
    <div class="card-body">
      <div class="no-findings">
        <div class="icon">✅</div>
        <h3>No Vulnerabilities Found</h3>
        <p>The target <strong>{{.TargetDomain}}</strong> appears to be well-secured against the tested attack vectors.</p>
      </div>
    </div>
  </div>
  {{end}}
</section>

<!-- ════════════════════════════════════════ -->
<!-- EDUCATIONAL REFERENCE -->
<!-- ════════════════════════════════════════ -->
<section id="educational-reference" class="section">
  <div class="section-header">
    <h2><span class="num">06</span>Educational Reference</h2>
    <div class="divider"></div>
    <p>Learning resources for understanding common web vulnerabilities and how to test for them.</p>
  </div>

  <div class="card">
    <div class="card-header"><h3>General Security Testing Tips</h3></div>
    <div class="card-body">
      <ul style="padding-left:20px;color:#e1e7f0;line-height:2;">
        <li>Always use a scope document — only test targets you have <strong>written authorization</strong> to assess.</li>
        <li>Use a proxy (Burp Suite, OWASP ZAP) to intercept and modify requests in real-time.</li>
        <li>Take screenshots of every finding as proof-of-concept evidence.</li>
        <li>Rate-limit your requests to avoid DoS-ing the target.</li>
        <li>Use different User-Agent strings and IP rotate when possible.</li>
        <li>Document everything: request/response pairs, timestamps, and steps to reproduce.</li>
        <li>Start with automated scanners, then manually verify every finding.</li>
      </ul>
    </div>
  </div>

  <div class="card">
    <div class="card-header"><h3>Vulnerability Types Reference</h3></div>
    <div class="card-body">
      <table>
        <thead><tr><th>Type</th><th>Risk</th><th>Common Parameters</th><th>Initial Test Payload</th></tr></thead>
        <tbody>
          <tr><td>XSS (Cross-Site Scripting)</td><td><span class="badge bg-high">High</span></td><td><code>q, search, id, name, msg</code></td><td><code>&lt;script&gt;alert(1)&lt;/script&gt;</code></td></tr>
          <tr><td>SQL Injection</td><td><span class="badge bg-critical">Critical</span></td><td><code>id, page, product, user</code></td><td><code>' OR '1'='1</code></td></tr>
          <tr><td>SSRF</td><td><span class="badge bg-high">High</span></td><td><code>url, file, src, load</code></td><td><code>http://127.0.0.1:80</code></td></tr>
          <tr><td>IDOR</td><td><span class="badge bg-high">High</span></td><td><code>id, user_id, order_id</code></td><td>Increment numeric IDs</td></tr>
          <tr><td>Open Redirect</td><td><span class="badge bg-medium">Medium</span></td><td><code>url, redirect, next</code></td><td><code>https://evil.com</code></td></tr>
          <tr><td>CORS Misconfig</td><td><span class="badge bg-high">High</span></td><td><em>Origin header</em></td><td>Custom <code>Origin:</code> header</td></tr>
          <tr><td>Missing Headers</td><td><span class="badge bg-low">Low</span></td><td><em>Response headers</em></td><td>Check response for missing headers</td></tr>
          <tr><td>Info Disclosure</td><td><span class="badge bg-medium">Medium</span></td><td><em>Various</em></td><td>Check /robots.txt, /.git, debug pages</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <div class="card-header"><h3>Common Tools for Manual Testing</h3></div>
    <div class="card-body">
      <div class="data-list">
        <div class="data-item"><strong>Burp Suite</strong> <span style="color:#6e7f96;">— Intercepting proxy for web traffic analysis</span></div>
        <div class="data-item"><strong>cURL</strong> <span style="color:#6e7f96;">— Command-line HTTP client for quick tests</span></div>
        <div class="data-item"><strong>FFUF / Dirbust</strong> <span style="color:#6e7f96;">— Directory and file brute-forcing</span></div>
        <div class="data-item"><strong>Netcat / Ncat</strong> <span style="color:#6e7f96;">— Port scanning and SSRF callback listeners</span></div>
        <div class="data-item"><strong>Interactsh</strong> <span style="color:#6e7f96;">— Out-of-band interaction tracker for SSRF/blind XXE</span></div>
        <div class="data-item"><strong>Chrome DevTools</strong> <span style="color:#6e7f96;">— Built-in browser tools for inspecting requests/responses</span></div>
      </div>
    </div>
  </div>
</section>

<!-- ════════════════════════════════════════ -->
<!-- FOOTER -->
<!-- ════════════════════════════════════════ -->
<footer>
  <p>Report generated by <strong>AutoBB v{{.Version}}</strong> on {{.GeneratedAt}}</p>
  <p>Automated Bug Bounty Tool — For Authorized Testing Only</p>
  <p style="margin-top:4px;">This report is confidential and intended solely for the target organization's security team.</p>
</footer>

</div><!-- /main-content -->

<script>
// ── Toggle finding visibility ──
function toggleFinding(header) {
  const body = header.nextElementSibling;
  const toggle = header.querySelector('.toggle');
  if (body.style.display === 'none' || body.style.display === '') {
    body.style.display = 'block';
    toggle.textContent = '▲';
  } else {
    body.style.display = 'none';
    toggle.textContent = '▼';
  }
}

// ── Switch finding tabs ──
function switchTab(btn, tabId) {
  const container = btn.closest('.finding-body') || btn.closest('.card-body');
  const tabs = container.querySelectorAll('.finding-tab');
  const contents = container.querySelectorAll('.tab-content');
  tabs.forEach(t => t.classList.remove('active'));
  contents.forEach(c => c.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById(tabId).classList.add('active');
}

// ── Charts ──
document.addEventListener('DOMContentLoaded', function() {
  const sevData = {{.SeverityCountsJSON}};
  new Chart(document.getElementById('severityChart'), {
    type: 'doughnut',
    data: {
      labels: Object.keys(sevData).map(s => s.charAt(0).toUpperCase() + s.slice(1)),
      datasets: [{
        data: Object.values(sevData),
        backgroundColor: ['#f85149', '#d29922', '#58a6ff', '#3fb950', '#8b949e'],
        borderColor: '#0b0f19',
        borderWidth: 2
      }]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { position: 'bottom', labels: { color: '#8b9ab0', padding: 12 } }
      }
    }
  });

  const typeDataRaw = {{.TypeCountsJSON}};
  const typeLabels = Object.keys(typeDataRaw).map(k => {
    return k.replace(/-/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
  });
  const typeValues = Object.values(typeDataRaw);
  const colors = ['#f85149','#d29922','#58a6ff','#3fb950','#8b949e','#bc8cff','#79c0ff','#ff7b72','#a5d6ff','#7ee787'];
  new Chart(document.getElementById('typeChart'), {
    type: 'bar',
    data: {
      labels: typeLabels,
      datasets: [{
        data: typeValues,
        backgroundColor: colors.slice(0, typeValues.length),
        borderRadius: 4
      }]
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      plugins: {
        legend: { display: false }
      },
      scales: {
        x: { ticks: { color: '#6e7f96', stepSize: 1 }, grid: { color: '#1a2332' } },
        y: { ticks: { color: '#8b9ab0' }, grid: { display: false } }
      }
    }
  });
});

// ── Active sidebar link tracking ──
document.addEventListener('scroll', function() {
  const sections = document.querySelectorAll('.section, .cover');
  const navLinks = document.querySelectorAll('.sidebar nav a');
  let current = '';
  sections.forEach(s => {
    const top = s.offsetTop - 100;
    if (window.scrollY >= top) {
      current = s.getAttribute('id');
    }
  });
  navLinks.forEach(a => {
    a.classList.remove('active');
    if (a.getAttribute('href') === '#' + current) {
      a.classList.add('active');
    }
  });
});
</script>
</body>
</html>`

