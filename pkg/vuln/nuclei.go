package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// NucleiRunner runs nuclei templates against targets.
type NucleiRunner struct {
	BinaryPath     string
	TemplateDir    string
	Concurrency    int
	SeverityFilter []string
	MaxTemplates   int
	OutputDir      string
}

// NucleiFinding represents a finding from nuclei JSON output.
type NucleiFinding struct {
	TemplateID    string `json:"template-id"`
	Host          string `json:"host"`
	Matched       string `json:"matched-at"`
	Type          string `json:"type"`
	Severity      string `json:"info.severity"`
	Name          string `json:"info.name"`
	Description   string `json:"info.description"`
	Remediation   string `json:"info.remediation"`
	ExtractedResults []string `json:"extracted-results"`
	MatchedLine     string   `json:"matcher-name"`
}

// NewNucleiRunner creates a new nuclei runner.
func NewNucleiRunner(binaryPath, templateDir, outputDir string,
	concurrency int, severityFilter []string, maxTemplates int) *NucleiRunner {

	return &NucleiRunner{
		BinaryPath:     binaryPath,
		TemplateDir:    templateDir,
		Concurrency:    concurrency,
		SeverityFilter: severityFilter,
		MaxTemplates:   maxTemplates,
		OutputDir:      outputDir,
	}
}

// IsAvailable checks if nuclei is installed and accessible.
func (n *NucleiRunner) IsAvailable() bool {
	path := n.BinaryPath
	if path == "" {
		path = "nuclei"
	}
	_, err := exec.LookPath(path)
	return err == nil
}

// Run executes nuclei against a target URL and returns findings.
func (n *NucleiRunner) Run(ctx context.Context, targetURL string) ([]model.Finding, error) {
	if !n.IsAvailable() {
		return nil, fmt.Errorf("nuclei not found in PATH or specified binary path")
	}

	binaryPath := n.BinaryPath
	if binaryPath == "" {
		binaryPath = "nuclei"
	}

	// Create temp output file
	outputFile := filepath.Join(n.OutputDir, "nuclei_output_"+strconv.FormatInt(time.Now().UnixNano(), 10)+".json")
	defer os.Remove(outputFile)

	// Build args
	args := []string{
		"-u", targetURL,
		"-jsonl",
		"-o", outputFile,
		"-stats", "false",
		"-silent",
		"-no-color",
	}

	if n.TemplateDir != "" {
		args = append(args, "-t", n.TemplateDir)
	}
	if n.Concurrency > 0 {
		args = append(args, "-c", strconv.Itoa(n.Concurrency))
	}
	if len(n.SeverityFilter) > 0 {
		args = append(args, "-severity", strings.Join(n.SeverityFilter, ","))
	}

	// Run nuclei
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// nuclei returns exit code 1 when it finds vulnerabilities (weird but expected)
		if len(output) == 0 && !strings.Contains(string(output), "finding") {
			return nil, fmt.Errorf("nuclei execution error: %w", err)
		}
	}

	// Parse output file
	findings, err := n.parseOutput(outputFile, targetURL)
	if err != nil {
		return nil, fmt.Errorf("parsing nuclei output: %w", err)
	}

	return findings, nil
}

// RunBatch runs nuclei against multiple targets.
func (n *NucleiRunner) RunBatch(ctx context.Context, urls []string) ([]model.Finding, error) {
	var allFindings []model.Finding

	for _, url := range urls {
		select {
		case <-ctx.Done():
			return allFindings, ctx.Err()
		default:
		}

		findings, err := n.Run(ctx, url)
		if err != nil {
			continue
		}
		allFindings = append(allFindings, findings...)
	}

	return allFindings, nil
}

func (n *NucleiRunner) parseOutput(outputFile, targetURL string) ([]model.Finding, error) {
	data, err := os.ReadFile(outputFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var findings []model.Finding
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")

	for _, line := range lines {
		if line == "" {
			continue
		}

		var nf NucleiFinding
		if err := json.Unmarshal([]byte(line), &nf); err != nil {
			continue
		}

		severity := convertNucleiSeverity(nf.Severity)
		cwe := extractCWEDescription(nf.Description)

		finding := model.Finding{
			ID:          fmt.Sprintf("NUC-%d", time.Now().UnixNano()%100000),
			Title:       nf.Name,
			Description: nf.Description,
			Severity:    severity,
			Type:        model.VulnTypeCustom,
			URL:         nf.Matched,
			Evidence:    fmt.Sprintf("Nuclei Template: %s\nMatched: %s\nType: %s\nSeverity: %s", nf.TemplateID, nf.Matched, nf.Type, nf.Severity),
			Remediation: nf.Remediation,
			CWE:         cwe,
			CVSS:        severityToNucleiCVSS(severity),
			Timestamp:   time.Now(),
		}

		if len(nf.ExtractedResults) > 0 {
			finding.Evidence += "\nExtracted: " + strings.Join(nf.ExtractedResults, ", ")
		}

		AddEducation(&finding)
		finding.ComputeDedupHash()
		findings = append(findings, finding)
	}

	return findings, nil
}

// convertNucleiSeverity converts nuclei severity string to model.Severity.
func convertNucleiSeverity(severity string) model.Severity {
	switch strings.ToLower(severity) {
	case "critical":
		return model.SeverityCritical
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	case "info":
		return model.SeverityInfo
	default:
		return model.SeverityInfo
	}
}

func severityToNucleiCVSS(s model.Severity) float64 {
	switch s {
	case model.SeverityCritical:
		return 9.0
	case model.SeverityHigh:
		return 7.5
	case model.SeverityMedium:
		return 5.5
	case model.SeverityLow:
		return 3.5
	default:
		return 1.0
	}
}

func extractCWEDescription(desc string) int {
	if strings.Contains(desc, "CWE-") {
		parts := strings.Split(desc, "CWE-")
		if len(parts) > 1 {
			cweStr := strings.Split(parts[1], " ")[0]
			if cwe, err := strconv.Atoi(cweStr); err == nil {
				return cwe
			}
		}
	}
	return 0
}

