package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/farha/autobb/pkg/model"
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

	data := map[string]interface{}{
		"metadata": map[string]interface{}{
			"tool":          "autobb",
			"version":       "1.0.0",
			"target":        result.TargetDomain,
			"scan_start":    result.StartTime,
			"scan_end":      result.EndTime,
			"total_findings": result.TotalFindings,
			"severity_breakdown": map[string]int{
				"critical": result.CriticalFindings,
				"high":     result.HighFindings,
				"medium":   result.MediumFindings,
				"low":      result.LowFindings,
				"info":     result.InfoFindings,
			},
		},
		"recon_summary": map[string]int{
			"subdomains":   result.Subdomains,
			"endpoints":    result.Endpoints,
			"urls":         result.URLs,
			"technologies": result.Technologies,
			"ports_open":   result.PortsOpen,
		},
		"findings": result.Findings,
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
