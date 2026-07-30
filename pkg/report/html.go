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

	"github.com/farha/autobb/pkg/model"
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
		return findings[i].Severity > findings[j].Severity
	})

	data := map[string]interface{}{
		"TargetDomain":     result.TargetDomain,
		"StartTime":        result.StartTime.Format("2006-01-02 15:04:05 MST"),
		"EndTime":          result.EndTime.Format("2006-01-02 15:04:05 MST"),
		"TotalFindings":    result.TotalFindings,
		"CriticalFindings": result.CriticalFindings,
		"HighFindings":     result.HighFindings,
		"MediumFindings":   result.MediumFindings,
		"LowFindings":      result.LowFindings,
		"InfoFindings":     result.InfoFindings,
		"Subdomains":       result.Subdomains,
		"Endpoints":        result.Endpoints,
		"URLs":             result.URLs,
		"Technologies":     result.Technologies,
		"PortsOpen":        result.PortsOpen,
		"GeneratedAt":      time.Now().Format("2006-01-02 15:04:05 MST"),
		"Version":          "1.0.0",
	}

	// Convert findings to a template-friendly format
	type tmplFinding struct {
		ID          string
		Title       string
		Severity    string
		SeverityNum int
		Type        string
		URL         string
		Parameter   string
		Payload     string
		Description string
		Evidence    string
		Remediation string
		CWE         int
		CVSS        float64
	}

	var tmplFindings []tmplFinding
	for _, f := range findings {
		tmplFindings = append(tmplFindings, tmplFinding{
			ID:          f.ID,
			Title:       f.Title,
			Severity:    strings.ToUpper(f.Severity.String()),
			SeverityNum: int(f.Severity),
			Type:        string(f.Type),
			URL:         f.URL,
			Parameter:   f.Parameter,
			Payload:     f.Payload,
			Description: f.Description,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			CWE:         f.CWE,
			CVSS:        f.CVSS,
		})
	}
	data["Findings"] = tmplFindings

	// Marshal findings JSON for chart data
	chartDataJSON, _ := json.Marshal(tmplFindings)
	data["FindingsJSON"] = string(chartDataJSON)

	tmpl := template.Must(template.New("html").Funcs(template.FuncMap{
		"lower": strings.ToLower,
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

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AutoBB Report - {{.TargetDomain}}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; padding: 0; margin: 0; }
.container { max-width: 1200px; margin: 0 auto; padding: 20px; }
header { background: #161b22; border-bottom: 1px solid #30363d; padding: 24px 0; margin-bottom: 24px; }
header .container h1 { color: #58a6ff; font-size: 28px; margin-bottom: 8px; }
header .container p { color: #8b949e; font-size: 14px; }
section { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 24px; margin-bottom: 24px; }
h2 { color: #58a6ff; font-size: 20px; margin-bottom: 16px; border-bottom: 1px solid #30363d; padding-bottom: 8px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 24px; }
.summary-card { text-align: center; padding: 16px; border-radius: 8px; border: 1px solid #30363d; }
.summary-card .count { font-size: 32px; font-weight: bold; }
.summary-card .label { font-size: 12px; color: #8b949e; margin-top: 4px; }
.critical-color { color: #f85149; }
.high-color { color: #d29922; }
.medium-color { color: #58a6ff; }
.low-color { color: #3fb950; }
.info-color { color: #8b949e; }
.chart-container { max-width: 400px; margin: 0 auto 24px; }
table { width: 100%; border-collapse: collapse; margin-top: 12px; }
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #30363d; font-size: 14px; }
th { color: #8b949e; font-weight: 600; text-transform: uppercase; font-size: 12px; }
.finding { border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 16px; }
.finding.critical { border-left: 4px solid #f85149; }
.finding.high { border-left: 4px solid #d29922; }
.finding.medium { border-left: 4px solid #58a6ff; }
.finding.low { border-left: 4px solid #3fb950; }
.finding.info { border-left: 4px solid #8b949e; }
.finding h3 { margin-bottom: 12px; font-size: 16px; color: #c9d1d9; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
.badge.critical { background: #f85149; color: #fff; }
.badge.high { background: #d29922; color: #000; }
.badge.medium { background: #58a6ff; color: #fff; }
.badge.low { background: #3fb950; color: #000; }
.badge.info { background: #8b949e; color: #fff; }
.finding-meta { font-size: 13px; color: #8b949e; margin-bottom: 12px; }
.finding-meta code { background: #21262d; padding: 1px 4px; border-radius: 3px; font-size: 12px; color: #f0f6fc; }
.finding-desc { margin-bottom: 12px; }
.details summary { cursor: pointer; color: #58a6ff; font-weight: 500; }
.details pre { background: #21262d; padding: 12px; border-radius: 6px; overflow-x: auto; margin-top: 12px; font-size: 12px; line-height: 1.4; max-height: 300px; overflow-y: auto; }
.remediation-box { background: #0d1117; border: 1px solid #30363d; border-radius: 6px; padding: 12px; margin-top: 12px; }
.remediation-box h4 { color: #3fb950; font-size: 13px; margin-bottom: 6px; }
.remediation-box p { font-size: 13px; color: #8b949e; }
footer { text-align: center; color: #8b949e; font-size: 12px; padding: 24px; }
</style>
</head>
<body>
<header>
<div class="container">
<h1>&#128220; AutoBB Security Assessment Report</h1>
<p><strong>Target:</strong> {{.TargetDomain}} &nbsp;|&nbsp; <strong>Scan Date:</strong> {{.StartTime}} &mdash; {{.EndTime}}</p>
</div>
</header>
<div class="container">

<!-- Executive Summary -->
<section>
<h2>Executive Summary</h2>
<div class="summary-grid">
<div class="summary-card"><div class="count critical-color">{{.CriticalFindings}}</div><div class="label">Critical</div></div>
<div class="summary-card"><div class="count high-color">{{.HighFindings}}</div><div class="label">High</div></div>
<div class="summary-card"><div class="count medium-color">{{.MediumFindings}}</div><div class="label">Medium</div></div>
<div class="summary-card"><div class="count low-color">{{.LowFindings}}</div><div class="label">Low</div></div>
<div class="summary-card"><div class="count info-color">{{.InfoFindings}}</div><div class="label">Info</div></div>
<div class="summary-card"><div class="count" style="color:#f0f6fc">{{.TotalFindings}}</div><div class="label">Total</div></div>
</div>
<div class="chart-container">
<canvas id="severityChart"></canvas>
</div>
</section>

<!-- Recon Summary -->
<section>
<h2>&#128269; Reconnaissance Summary</h2>
<table>
<tr><th>Metric</th><th>Count</th></tr>
<tr><td>Subdomains Discovered</td><td>{{.Subdomains}}</td></tr>
<tr><td>Live Endpoints</td><td>{{.Endpoints}}</td></tr>
<tr><td>URLs Discovered</td><td>{{.URLs}}</td></tr>
<tr><td>Technologies Detected</td><td>{{.Technologies}}</td></tr>
<tr><td>Open Ports</td><td>{{.PortsOpen}}</td></tr>
</table>
</section>

<!-- Findings -->
<section>
<h2>&#128293; Vulnerability Findings</h2>
{{if .Findings}}
{{range .Findings}}
<div class="finding {{.Severity | lower}}">
<h3>
<span class="badge {{.Severity | lower}}">{{.Severity}}</span>
{{.Title}}
</h3>
<div class="finding-meta">
<strong>Type:</strong> {{.Type}}
| <strong>URL:</strong> <code>{{.URL}}</code>
{{if .Parameter}}| <strong>Parameter:</strong> <code>{{.Parameter}}</code>{{end}}
{{if .CWE}}| <strong>CWE:</strong> CWE-{{.CWE}}{{end}}
{{if .CVSS}}| <strong>CVSS:</strong> {{.CVSS}}{{end}}
</div>
<div class="finding-desc">{{.Description}}</div>
<details class="details">
<summary>&#128196; View Evidence</summary>
<pre>{{.Evidence}}</pre>
</details>
<div class="remediation-box">
<h4>&#128161; Remediation</h4>
<p>{{.Remediation}}</p>
</div>
</div>
{{end}}
{{else}}
<p style="text-align:center;color:#3fb950;padding:40px;font-size:18px;">&#9989; No vulnerabilities found. The target appears to be well-secured.</p>
{{end}}
</section>

<footer>
<p>Report generated by <strong>AutoBB v{{.Version}}</strong> on {{.GeneratedAt}}</p>
<p>Automated Bug Bounty Tool — For Authorized Testing Only</p>
</footer>
</div>

<script>
document.addEventListener('DOMContentLoaded', function() {
new Chart(document.getElementById('severityChart'), {
type: 'doughnut',
data: {
labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
datasets: [{
data: [{{.CriticalFindings}}, {{.HighFindings}}, {{.MediumFindings}}, {{.LowFindings}}, {{.InfoFindings}}],
backgroundColor: ['#f85149', '#d29922', '#58a6ff', '#3fb950', '#8b949e'],
borderColor: '#0d1117',
borderWidth: 2
}]
},
options: {
responsive: true,
plugins: {
legend: { position: 'bottom', labels: { color: '#c9d1d9', padding: 12 } }
}
}
});
});
</script>
</body>
</html>`
