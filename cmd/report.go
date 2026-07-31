package cmd

import (
	"fmt"

	"github.com/Farhaan-jpg/autobb/pkg/db"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/Farhaan-jpg/autobb/pkg/report"
	"github.com/spf13/cobra"
)

// reportCmd represents the report generation command.
var reportCmd = &cobra.Command{
	Use:   "report [domain]",
	Short: "Generate reports from existing findings",
	Long: `Generates HTML, Markdown, and JSON reports from previously
collected findings. Requires vuln scan to have been run.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		cfg := GetConfig()
		log := GetLogger()

		log.Info("Generating reports for: %s", domain)
		outputDir := cfg.Report.OutputDir

		// Load findings from storage
		store, err := db.NewStorage(cfg.DB)
		if err != nil {
			return fmt.Errorf("initializing storage: %w", err)
		}
		if err := store.Init(); err != nil {
			return fmt.Errorf("initializing store: %w", err)
		}

		findings, err := store.LoadFindings(domain)
		if err != nil {
			return fmt.Errorf("loading findings: %w", err)
		}

		// Load target state for recon summary
		state, _ := store.LoadTargetState(domain)

		// Build scan result
		result := &model.ScanResult{
			TargetDomain:  domain,
			Status:        "completed",
			CustomHeaders: cfg.CustomHeaders,
		}
		if state != nil {
			result.Subdomains = len(state.Subdomains)
			result.Endpoints = len(state.Endpoints)
			result.URLs = len(state.URLs)
		}

		// Deduplicate if configured
		if cfg.Report.Deduplicate {
			originalCount := len(findings)
			findings = db.DeduplicateFindings(findings)
			if len(findings) < originalCount {
				log.Debug("Deduplicated %d findings to %d", originalCount, len(findings))
			}
		}

		// Filter by severity threshold
		threshold := model.ParseSeverity(cfg.Report.SeverityThreshold)
		var filtered []model.Finding
		for _, f := range findings {
			if f.Severity >= threshold {
				filtered = append(filtered, f)
			}
		}
		result.Findings = filtered
		for _, f := range filtered {
			result.AddFinding(f)
		}

		// Set timestamps
		if len(filtered) > 0 {
			result.StartTime = filtered[0].Timestamp
			result.EndTime = filtered[len(filtered)-1].Timestamp
		}

		// Generate reports
		generated := 0
		for _, format := range cfg.Report.Format {
			switch format {
			case "html":
				gen := report.NewHTMLReport(outputDir)
				path, err := gen.Generate(result)
				if err != nil {
					log.Error("HTML report generation failed: %v", err)
					continue
				}
				log.Info("HTML report: %s", path)
				generated++

			case "markdown":
				gen := report.NewMarkdownReport(outputDir)
				path, err := gen.Generate(result)
				if err != nil {
					log.Error("Markdown report generation failed: %v", err)
					continue
				}
				log.Info("Markdown report: %s", path)
				generated++

			case "json":
				gen := report.NewJSONReport(outputDir)
				path, err := gen.Generate(result)
				if err != nil {
					log.Error("JSON report generation failed: %v", err)
					continue
				}
				log.Info("JSON report: %s", path)
				generated++
			}
		}

		if generated == 0 {
			return fmt.Errorf("no reports generated (check report.format in config)")
		}

		log.Print("")
		log.Print("=== Report Generation Complete ===")
		log.Print("  Reports generated: %d", generated)
		log.Print("  Output directory: %s", outputDir)
		log.Print("  Total findings: %d", result.TotalFindings)

		return nil
	},
}

func init() {
	rootCmd.AddCommand(reportCmd)
}

