package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// JSONReport generates a JSON export of findings.
type JSONReport struct {
	OutputDir string
}

// NewJSONReport creates a new JSON report generator.
func NewJSONReport(outputDir string) *JSONReport {
	return &JSONReport{OutputDir: outputDir}
}

// Generate creates the JSON findings export file.
func (j *JSONReport) Generate(result *model.ScanResult) (string, error) {
	if err := os.MkdirAll(j.OutputDir, 0755); err != nil {
		return "", fmt.Errorf("creating output dir: %w", err)
	}

	outputPath := filepath.Join(j.OutputDir, "findings.json")

	duration := result.EndTime.Sub(result.StartTime).Round(time.Second).String()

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

	// Build type breakdown
	typeBreakdown := make(map[string]int)
	sevBreakdown := map[string]int{
		"critical": result.CriticalFindings,
		"high":     result.HighFindings,
		"medium":   result.MediumFindings,
		"low":      result.LowFindings,
		"info":     result.InfoFindings,
	}
	for _, f := range result.Findings {
		typeBreakdown[string(f.Type)]++
	}

	// Include full finding data with educational fields
	type enrichedFinding struct {
		ID                  string  `json:"id"`
		Title               string  `json:"title"`
		Description         string  `json:"description"`
		Severity            string  `json:"severity"`
		Type                string  `json:"type"`
		URL                 string  `json:"url"`
		Parameter           string  `json:"parameter,omitempty"`
		Payload             string  `json:"payload,omitempty"`
		Evidence            string  `json:"evidence,omitempty"`
		CWE                 int     `json:"cwe,omitempty"`
		CVSS                float64 `json:"cvss,omitempty"`
		Remediation         string  `json:"remediation"`
		LearningDescription string  `json:"learning_description"`
		ManualTestingSteps  string  `json:"manual_testing_steps"`
		Timestamp           string  `json:"timestamp"`
	}

	var enriched []enrichedFinding
	for _, f := range result.Findings {
		enriched = append(enriched, enrichedFinding{
			ID:                  f.ID,
			Title:               f.Title,
			Description:         f.Description,
			Severity:            f.Severity.String(),
			Type:                string(f.Type),
			URL:                 f.URL,
			Parameter:           f.Parameter,
			Payload:             f.Payload,
			Evidence:            f.Evidence,
			CWE:                 f.CWE,
			CVSS:                f.CVSS,
			Remediation:         f.Remediation,
			LearningDescription: f.LearningDescription,
			ManualTestingSteps:  f.ManualTestingSteps,
			Timestamp:           f.Timestamp.Format(time.RFC3339),
		})
	}

	// Build full subdomain list
	type subdomainEntry struct {
		FQDN     string            `json:"fqdn"`
		Source   string            `json:"source"`
		Resolved bool              `json:"resolved"`
		Records  []model.DNSRecord `json:"records,omitempty"`
	}

	var subdomains []subdomainEntry
	resolvedCount := 0
	for _, s := range result.SubdomainList {
		if s.Resolved {
			resolvedCount++
		}
		subdomains = append(subdomains, subdomainEntry{
			FQDN:     s.FQDN,
			Source:   s.Source,
			Resolved: s.Resolved,
			Records:  s.Records,
		})
	}

	data := map[string]interface{}{
		"metadata": map[string]interface{}{
			"tool":               "autobb",
			"version":            "2.0.0",
			"target":             result.TargetDomain,
			"scan_start":         result.StartTime.Format(time.RFC3339),
			"scan_end":           result.EndTime.Format(time.RFC3339),
			"duration":           duration,
			"risk_score":         riskScore,
			"risk_rating":        riskRating,
			"total_findings":     result.TotalFindings,
			"custom_headers":     result.CustomHeaders,
			"severity_breakdown": sevBreakdown,
			"type_breakdown":     typeBreakdown,
		},
		"reconnaissance": map[string]interface{}{
			"subdomains": map[string]interface{}{
				"count":          result.Subdomains,
				"resolved_count": resolvedCount,
				"list":           subdomains,
			},
			"endpoints": map[string]interface{}{
				"count": result.Endpoints,
				"list":  result.EndpointList,
			},
			"urls": map[string]interface{}{
				"count": result.URLs,
				"list":  result.URLList,
			},
			"technologies": map[string]interface{}{
				"count": result.Technologies,
				"list":  result.TechnologyList,
			},
			"ports_open": result.PortsOpen,
			"directories": map[string]interface{}{
				"count": result.Directories,
				"list":  result.DirectoryList,
			},
		},
		"findings": enriched,
		"education": map[string]interface{}{
			"note": "Each finding includes learning_description (what the bug is) and manual_testing_steps (how to test it manually on the target).",
			"reference": map[string]string{
				"xss":            "Cross-Site Scripting — injects scripts into web pages",
				"sql-injection":  "SQL Injection — manipulates database queries",
				"ssrf":           "Server-Side Request Forgery — forces server to make requests",
				"idor":           "Insecure Direct Object Reference — unauthorized access via ID manipulation",
				"open-redirect":  "Open Redirect — redirects users to malicious sites",
				"cors-misconfig": "CORS Misconfiguration — allows unauthorized cross-origin access",
			},
		},
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return "", fmt.Errorf("creating JSON file: %w", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(data); err != nil {
		return "", fmt.Errorf("encoding JSON: %w", err)
	}

	return outputPath, nil
}

