package cmd

import (
	"fmt"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/db"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/Farhaan-jpg/autobb/pkg/vuln"
	"github.com/spf13/cobra"
)

// vulnCmd represents the vulnerability assessment command.
var vulnCmd = &cobra.Command{
	Use:   "vuln [domain]",
	Short: "Run vulnerability assessment",
	Long: `Tests for common vulnerabilities including XSS, SQLi, SSRF, IDOR,
CORS misconfigurations, open redirects, security headers, and more.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		cfg := GetConfig()
		log := GetLogger()

		// Scope enforcement (nil when in_scope_only is disabled)
		scopeChecker := makeScopeChecker(cfg)

		log.Info("Starting vulnerability assessment on: %s", domain)

		store, err := db.NewStorage(cfg.DB)
		if err != nil {
			return fmt.Errorf("initializing storage: %w", err)
		}
		if err := store.Init(); err != nil {
			return fmt.Errorf("initializing store: %w", err)
		}

		// Load target state
		state, err := store.LoadTargetState(domain)
		if err != nil {
			return fmt.Errorf("loading target state (run recon first): %w", err)
		}
		if state == nil {
			return fmt.Errorf("no target state found for %s (run recon first)", domain)
		}

		// Re-apply scope enforcement to the persisted state as defense in depth.
		state.URLs = filterURLs(log, scopeChecker, state.URLs)
		state.Endpoints = filterEndpoints(log, scopeChecker, state.Endpoints)

		var allFindings []model.Finding

		// Security headers
		if cfg.Vuln.Headers.Enabled && len(state.Endpoints) > 0 {
			log.Info("Checking security headers on %d endpoints", len(state.Endpoints))
			analyzer := vuln.NewHeaderAnalyzer(cfg.Vuln.Headers.Strict)
			for _, ep := range state.Endpoints {
				findings := analyzer.Analyze(ep.URL, ep.ResponseHeaders)
				allFindings = append(allFindings, findings...)
				for _, f := range findings {
					log.Warn("  [%s] %s - %s", f.Severity, f.Title, ep.URL)
				}
			}
			log.Info("Found %d header issues", len(allFindings))
		}

		// CORS
		if cfg.Vuln.CORS.Enabled && len(state.Endpoints) > 0 {
			log.Info("Testing CORS misconfigurations")
			checker := vuln.NewCORSChecker()
			urls := make([]string, len(state.Endpoints))
			for i, ep := range state.Endpoints {
				urls[i] = ep.URL
			}
			findings := checker.TestBatch(cmd.Context(), urls)
			allFindings = append(allFindings, findings...)
			log.Info("Found %d CORS issues", len(findings))
		}

		// Open Redirect
		if cfg.Vuln.OpenRedirect.Enabled && len(state.URLs) > 0 {
			log.Info("Testing open redirects")
			checker := vuln.NewOpenRedirectChecker()
			for _, url := range state.URLs {
				findings := checker.TestEndpoint(cmd.Context(), url, cfg.Vuln.OpenRedirect.URLs)
				allFindings = append(allFindings, findings...)
				for _, f := range findings {
					log.Warn("  [%s] Open Redirect - %s", f.Severity, url)
				}
			}
		}

		// XSS
		if cfg.Vuln.XSS.Enabled && cfg.Vuln.XSS.TestReflected && len(state.URLs) > 0 {
			log.Info("Testing reflected XSS on %d URLs", len(state.URLs))
			checker := vuln.NewXSSChecker()
			for _, url := range state.URLs {
				findings := checker.TestReflected(cmd.Context(), url, nil)
				allFindings = append(allFindings, findings...)
				for _, f := range findings {
					log.Warn("  [%s] XSS - %s", f.Severity, url)
				}
			}
		}

		// SQLi
		if cfg.Vuln.SQLi.Enabled && len(state.URLs) > 0 {
			log.Info("Testing SQL injection on %d URLs", len(state.URLs))
			checker := vuln.NewSQLiChecker()

			for _, technique := range cfg.Vuln.SQLi.Techniques {
				switch technique {
				case "error":
					for _, url := range state.URLs {
						findings := checker.TestErrorBased(cmd.Context(), url, nil)
						allFindings = append(allFindings, findings...)
					}
				case "time":
					for _, url := range state.URLs {
						findings := checker.TestTimeBased(cmd.Context(), url, nil, cfg.Vuln.SQLi.TimeDelay)
						allFindings = append(allFindings, findings...)
					}
				}
			}
		}

		// SSRF
		if cfg.Vuln.SSRF.Enabled && len(state.URLs) > 0 {
			log.Info("Testing SSRF vulnerabilities")
			checker := vuln.NewSSRFChecker()
			for _, url := range state.URLs {
				findings := checker.TestEndpoint(cmd.Context(), url, vuln.SSRFTestURLs(), vuln.SSRFTestParams())
				allFindings = append(allFindings, findings...)
			}
		}

		// IDOR
		if cfg.Vuln.IDOR.Enabled && len(state.URLs) > 0 {
			log.Info("Testing IDOR vulnerabilities")
			checker := vuln.NewIDORChecker()
			for _, url := range state.URLs {
				findings := checker.Test(cmd.Context(), url, nil)
				allFindings = append(allFindings, findings...)
			}
		}

		// API testing
		if cfg.Vuln.API.Enabled && len(state.Endpoints) > 0 {
			log.Info("Testing API endpoints")
			fuzzer := vuln.NewAPIFuzzer()
			for _, ep := range state.Endpoints {
				findings := fuzzer.TestEndpoint(cmd.Context(), ep.URL)
				allFindings = append(allFindings, findings...)
			}
		}

		// Nuclei
		if cfg.Vuln.Nuclei.Enabled {
			log.Info("Running nuclei templates")
			runner := vuln.NewNucleiRunner(
				"", cfg.Vuln.Nuclei.TemplateDir, cfg.Report.OutputDir,
				cfg.RateLimit.Concurrency, cfg.Vuln.Nuclei.SeverityFilter,
				cfg.Vuln.Nuclei.MaxTemplates,
			)
			if runner.IsAvailable() {
				for _, ep := range state.Endpoints {
					findings, err := runner.Run(cmd.Context(), ep.URL)
					if err != nil {
						log.Debug("Nuclei error on %s: %v", ep.URL, err)
						continue
					}
					allFindings = append(allFindings, findings...)
				}
			} else {
				log.Warn("Nuclei not installed. Skipping nuclei scans.")
			}
		}

		// Deduplicate
		if len(allFindings) > 0 {
			allFindings = db.DeduplicateFindings(allFindings)
		}

		// Save findings
		if len(allFindings) > 0 {
			if err := store.SaveFindings(domain, allFindings); err != nil {
				log.Warn("Failed to save findings: %v", err)
			}
		}

		// Save scan result
		scanResult := &model.ScanResult{
			TargetDomain: domain,
			StartTime:    time.Now().Add(-time.Hour),
			EndTime:      time.Now(),
			Status:       "completed",
		}
		for _, f := range allFindings {
			scanResult.AddFinding(f)
		}
		store.SaveScanResult(scanResult)

		// Print summary
		log.Print("")
		log.Print("=== Vulnerability Assessment Complete ===")
		log.Print("  Critical: %d", scanResult.CriticalFindings)
		log.Print("  High:     %d", scanResult.HighFindings)
		log.Print("  Medium:   %d", scanResult.MediumFindings)
		log.Print("  Low:      %d", scanResult.LowFindings)
		log.Print("  Info:     %d", scanResult.InfoFindings)
		log.Print("  Total:    %d", scanResult.TotalFindings)

		if scanResult.TotalFindings > 0 {
			log.Print("")
			log.Print("Top Findings:")
			for _, f := range allFindings {
				if f.Severity >= model.SeverityHigh {
					log.Print("  [%s] %s - %s", f.Severity, f.Title, f.URL)
				}
			}
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(vulnCmd)
}

