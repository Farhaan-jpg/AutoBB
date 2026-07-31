package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/db"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/Farhaan-jpg/autobb/pkg/recon"
	"github.com/Farhaan-jpg/autobb/pkg/report"
	"github.com/Farhaan-jpg/autobb/pkg/scan"
	"github.com/Farhaan-jpg/autobb/pkg/target"
	"github.com/Farhaan-jpg/autobb/pkg/ui"
	vulnlib "github.com/Farhaan-jpg/autobb/pkg/vuln"

	"github.com/spf13/cobra"
)

// runCmd represents the full pipeline command.
var runCmd = &cobra.Command{
	Use:   "run [domain]",
	Short: "Run full pipeline (recon → scan → vuln → report)",
	Long: `Executes the complete bug bounty pipeline:
		  1. Reconnaissance - subdomain discovery, DNS, HTTP probing, tech detection
		  2. Scanning - port scanning, directory brute-force, screenshots
		  3. Vulnerability Assessment - XSS, SQLi, SSRF, IDOR, headers, CORS, etc.
		  4. Reporting - HTML, Markdown, and JSON report generation`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		cfg := GetConfig()
		log := GetLogger()

		// Override target from command args
		cfg.Target.Domains = []string{domain}

		// Scope enforcement (nil when in_scope_only is disabled)
		scopeChecker := makeScopeChecker(cfg)

		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("invalid configuration: %w", err)
		}

		startTime := time.Now()

		// Ensure context is non-nil (cobra v1.8.0 returns nil when not executed normally)
		pipelineCtx := cmd.Context()
		if pipelineCtx == nil {
			pipelineCtx = context.Background()
		}

		// Create progress tracker
		pt := ui.NewProgressTracker(verbose)
		pt.PrintLog("info", fmt.Sprintf("AutoBB - Automated Bug Bounty Tool"))
		pt.PrintLog("info", fmt.Sprintf("Target: %s", domain))
		pt.PrintLog("info", fmt.Sprintf("Started: %s", startTime.Format(time.RFC3339)))

		// Initialize storage
		store, err := db.NewStorage(cfg.DB)
		if err != nil {
			return fmt.Errorf("initializing storage: %w", err)
		}
		if err := store.Init(); err != nil {
			return fmt.Errorf("initializing store: %w", err)
		}

		scanResult := &model.ScanResult{
			TargetDomain:  domain,
			StartTime:     startTime,
			Status:        "running",
			CustomHeaders: cfg.CustomHeaders,
		}

		targetObj := target.New(domain)

		// ========================================
		// PHASE 1: RECONNAISSANCE
		// ========================================
		pt.StartPhase(ui.PhaseRecon, 5)
		pt.PrintLog("info", "Starting subdomain discovery...")

		collectorAPI := recon.NewSubdomainCollector(
			cfg.APIKeys,
			recon.DefaultSubdomainWordlist(),
			cfg.RateLimit.Concurrency,
		)
		subdomains, err := collectorAPI.DiscoverAll(pipelineCtx, domain, cfg.Recon.SubdomainSources)
		if err != nil {
			pt.PrintLog("warn", fmt.Sprintf("Subdomain discovery error: %v", err))
		}
		subdomains = filterSubdomains(log, scopeChecker, subdomains)
		pt.PrintLog("info", fmt.Sprintf("Subdomains discovered: %d", len(subdomains)))
		scanResult.Subdomains = len(subdomains)
		scanResult.SubdomainList = subdomains
		pt.CompleteTask("subdomain discovery")

		// DNS enumeration
		var resolvedSubs []model.Subdomain
		if cfg.Recon.ResolveDNS && len(subdomains) > 0 {
			pt.PrintLog("info", "Resolving DNS records...")
			enumerator := recon.NewDNSEnumerator(cfg.RateLimit.Concurrency)
			domains := make([]string, 0, len(subdomains))
			for _, s := range subdomains {
				domains = append(domains, s.FQDN)
			}
			resolvedSubs, err = enumerator.Enumerate(pipelineCtx, domains)
			if err != nil {
				pt.PrintLog("warn", fmt.Sprintf("DNS enumeration error: %v", err))
			}
			pt.PrintLog("info", fmt.Sprintf("DNS records resolved: %d", len(resolvedSubs)))
		} else {
			resolvedSubs = subdomains
		}
		pt.CompleteTask("dns enumeration")

		// HTTP probing
		var endpoints []model.Endpoint
		if cfg.Recon.HTTPProbe {
			pt.PrintLog("info", "Probing HTTP endpoints...")
			prober := recon.NewHTTPProber(cfg.RateLimit.Concurrency, cfg.GetDuration())
			domains := probeDomains(resolvedSubs, domain)
			ports := cfg.Scan.PortScan.Ports
			if !cfg.Scan.PortScan.Enabled {
				ports = []int{80, 443}
			}
			endpoints = prober.ProbeBatch(pipelineCtx, domains, ports)
			endpoints = filterEndpoints(log, scopeChecker, endpoints)
			pt.PrintLog("info", fmt.Sprintf("Live endpoints: %d", len(endpoints)))
			scanResult.Endpoints = len(endpoints)
			scanResult.EndpointList = endpoints
		}
		pt.CompleteTask("http probing")

		// Tech detection
		if cfg.Recon.TechDetect && len(endpoints) > 0 {
			pt.PrintLog("info", "Detecting technologies...")
			detector := recon.NewTechDetector()
			techCount := 0
			var allTechs []model.Technology
			seenTech := make(map[string]bool)
			for i := range endpoints {
				techs := detector.Detect(&endpoints[i])
				if len(techs) > 0 {
					endpoints[i].Technologies = techs
					techCount += len(techs)
					for _, t := range techs {
						if !seenTech[t.Name] {
							allTechs = append(allTechs, t)
							seenTech[t.Name] = true
						}
					}
				}
			}
			scanResult.Technologies = techCount
			scanResult.TechnologyList = allTechs
			pt.PrintLog("info", fmt.Sprintf("Technologies detected: %d", techCount))
		}
		pt.CompleteTask("tech detection")

		// URL discovery
		var urls []string
		if cfg.Recon.URLDiscovery {
			pt.PrintLog("info", "Discovering URLs from archives...")
			discoverer := recon.NewURLDiscoverer(cfg.RateLimit.Concurrency)
			urls, err = discoverer.DiscoverAll(pipelineCtx, domain, cfg.Recon.WaybackEnabled, false)
			if err != nil {
				pt.PrintLog("warn", fmt.Sprintf("URL discovery error: %v", err))
			}
			urls = filterURLs(log, scopeChecker, urls)
			scanResult.URLs = len(urls)
			scanResult.URLList = urls
			pt.PrintLog("info", fmt.Sprintf("URLs discovered: %d", len(urls)))
		}
		pt.CompleteTask("url discovery")

		// Save target state
		state := &model.TargetState{
			Target: model.Target{
				Domain:     domain,
				RootDomain: targetObj.RootDomain,
			},
			Subdomains: resolvedSubs,
			Endpoints:  endpoints,
			URLs:       urls,
		}
		store.SaveTargetState(state)

		// ========================================
		// PHASE 2: SCANNING
		// ========================================
		pt.StartPhase(ui.PhaseScan, 2)

		if cfg.Scan.PortScan.Enabled && len(resolvedSubs) > 0 {
			pt.PrintLog("info", "Scanning ports...")
			portScanner := scan.NewPortScanner(cfg.RateLimit.Concurrency, cfg.GetDuration())
			hosts := make([]string, len(resolvedSubs))
			for i, s := range resolvedSubs {
				hosts[i] = s.FQDN
			}
			results, err := portScanner.ScanMultiple(pipelineCtx, hosts, cfg.Scan.PortScan.Ports)
			if err != nil {
				pt.PrintLog("warn", fmt.Sprintf("Port scanning error: %v", err))
			}
			openCount := 0
			for _, r := range results {
				openCount += len(r.Ports)
				for _, port := range r.Ports {
					pt.PrintLog("debug", fmt.Sprintf("  %s:%d open", r.Host, port))
				}
			}
			scanResult.PortsOpen = openCount
			pt.PrintLog("info", fmt.Sprintf("Open ports: %d", openCount))
		}
		pt.CompleteTask("port scanning")

		if cfg.Scan.DirectoryScan.Enabled && len(endpoints) > 0 {
			pt.PrintLog("info", "Brute-forcing directories...")
			bruteforcer := scan.NewDirectoryBruteforcer(
				scan.DefaultDirWordlist(),
				cfg.Scan.DirectoryScan.Extensions,
				cfg.Scan.DirectoryScan.InterestingCodes,
				cfg.Scan.DirectoryScan.ExcludeStatus,
				cfg.RateLimit.Concurrency,
				cfg.Scan.DirectoryScan.MaxPerEndpoint,
				cfg.GetDuration(),
			)
			dirCount := 0
			var dirList []string
			for _, ep := range endpoints {
				results, derr := bruteforcer.Scan(pipelineCtx, ep.URL)
				if derr != nil {
					continue
				}
				dirCount += len(results)
				for _, r := range results {
					dirList = append(dirList, r.URL)
					pt.PrintLog("debug", fmt.Sprintf("  [%d] %s", r.StatusCode, r.URL))
				}
			}
			scanResult.Directories = dirCount
			scanResult.DirectoryList = dirList
			pt.PrintLog("info", fmt.Sprintf("Directories discovered: %d", dirCount))
		}
		pt.CompleteTask("directory brute-force")

		// ========================================
		// PHASE 3: VULNERABILITY ASSESSMENT
		// ========================================
		pt.StartPhase(ui.PhaseVuln, 9)

		var allFindings []model.Finding
		targetURLs := urls
		if len(targetURLs) == 0 {
			for _, ep := range endpoints {
				targetURLs = append(targetURLs, ep.URL)
			}
		}

		// Security headers
		if cfg.Vuln.Headers.Enabled && len(endpoints) > 0 {
			pt.PrintLog("info", "Checking security headers...")
			analyzer := vulnlib.NewHeaderAnalyzer(cfg.Vuln.Headers.Strict)
			for _, ep := range endpoints {
				findings := analyzer.Analyze(ep.URL, ep.ResponseHeaders)
				for i := range findings {
					pt.FindingFound()
					vulnlib.AddEducation(&findings[i])
					pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, ep.URL)
				}
				allFindings = append(allFindings, findings...)
			}
		}
		pt.CompleteTask("security headers")

		// CORS (limit to 20 endpoints to avoid hanging)
		if cfg.Vuln.CORS.Enabled && len(endpoints) > 0 {
			pt.PrintLog("info", "Testing CORS misconfigurations...")
			checker := vulnlib.NewCORSChecker()
			maxEndpoints := min(len(endpoints), 20)
			endpointURLs := make([]string, maxEndpoints)
			for i := 0; i < maxEndpoints; i++ {
				endpointURLs[i] = endpoints[i].URL
			}
			findings := checker.TestBatch(pipelineCtx, endpointURLs)
			for i := range findings {
				pt.FindingFound()
				pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
			}
			allFindings = append(allFindings, findings...)
		}
		pt.CompleteTask("cors check")

		// Open redirect
		if cfg.Vuln.OpenRedirect.Enabled && len(targetURLs) > 0 {
			pt.PrintLog("info", "Testing open redirects...")
			checker := vulnlib.NewOpenRedirectChecker()
			count := min(len(targetURLs), 10) // Reduced from 50 to avoid performance issues
			for _, url := range targetURLs[:count] {
				findings := checker.TestEndpoint(pipelineCtx, url, cfg.Vuln.OpenRedirect.URLs)
				for i := range findings {
					pt.FindingFound()
					pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
				}
				allFindings = append(allFindings, findings...)
			}
		}
		pt.CompleteTask("open redirect")

		// XSS
		if cfg.Vuln.XSS.Enabled && cfg.Vuln.XSS.TestReflected && len(targetURLs) > 0 {
			pt.PrintLog("info", "Testing reflected XSS...")
			checker := vulnlib.NewXSSChecker()
			for _, url := range targetURLs[:min(len(targetURLs), 20)] {
				findings := checker.TestReflected(pipelineCtx, url, nil)
				for i := range findings {
					pt.FindingFound()
					pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
				}
				allFindings = append(allFindings, findings...)
			}
		}
		pt.CompleteTask("xss")

		// SQLi
		if cfg.Vuln.SQLi.Enabled && len(targetURLs) > 0 {
			pt.PrintLog("info", "Testing SQL injection...")
			checker := vulnlib.NewSQLiChecker()
			for _, technique := range cfg.Vuln.SQLi.Techniques {
				switch technique {
				case "error":
					for _, url := range targetURLs[:min(len(targetURLs), 20)] {
						findings := checker.TestErrorBased(pipelineCtx, url, nil)
						for i := range findings {
							pt.FindingFound()
							pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
						}
						allFindings = append(allFindings, findings...)
					}
				case "time":
					timedURLs := min(len(targetURLs), 5)
					for _, url := range targetURLs[:timedURLs] {
						findings := checker.TestTimeBased(pipelineCtx, url, nil, cfg.Vuln.SQLi.TimeDelay)
						for i := range findings {
							pt.FindingFound()
							pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
						}
						allFindings = append(allFindings, findings...)
					}
				}
			}
		}
		pt.CompleteTask("sqli")

		// SSRF
		if cfg.Vuln.SSRF.Enabled && len(targetURLs) > 0 {
			pt.PrintLog("info", "Testing SSRF...")
			checker := vulnlib.NewSSRFChecker()
			for _, url := range targetURLs[:min(len(targetURLs), 10)] {
				findings := checker.TestEndpoint(pipelineCtx, url, vulnlib.SSRFTestURLs(), vulnlib.SSRFTestParams())
				for i := range findings {
					pt.FindingFound()
					pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
				}
				allFindings = append(allFindings, findings...)
			}
		}
		pt.CompleteTask("ssrf")

		// IDOR
		if cfg.Vuln.IDOR.Enabled && len(targetURLs) > 0 {
			pt.PrintLog("info", "Testing IDOR...")
			checker := vulnlib.NewIDORChecker()
			for _, url := range targetURLs[:min(len(targetURLs), 10)] {
				findings := checker.Test(pipelineCtx, url, nil)
				for i := range findings {
					pt.FindingFound()
					pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
				}
				allFindings = append(allFindings, findings...)
			}
		}
		pt.CompleteTask("idor")

		// API testing
		if cfg.Vuln.API.Enabled && len(endpoints) > 0 {
			pt.PrintLog("info", "Testing API endpoints...")
			fuzzer := vulnlib.NewAPIFuzzer()
			for _, ep := range endpoints {
				findings := fuzzer.TestEndpoint(pipelineCtx, ep.URL)
				for i := range findings {
					pt.FindingFound()
					pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
				}
				allFindings = append(allFindings, findings...)
			}
		}
		pt.CompleteTask("api")

		// Nuclei
		if cfg.Vuln.Nuclei.Enabled {
			pt.PrintLog("info", "Running nuclei templates...")
			runner := vulnlib.NewNucleiRunner(
				"", cfg.Vuln.Nuclei.TemplateDir, cfg.Report.OutputDir,
				cfg.RateLimit.Concurrency, cfg.Vuln.Nuclei.SeverityFilter,
				cfg.Vuln.Nuclei.MaxTemplates,
			)
			if runner.IsAvailable() {
				for _, ep := range endpoints[:min(len(endpoints), 5)] {
					findings, ner := runner.Run(pipelineCtx, ep.URL)
					if ner != nil {
						continue
					}
					for i := range findings {
						pt.FindingFound()
						pt.PrintFinding(findings[i].Severity.String(), findings[i].Title, findings[i].URL)
					}
					allFindings = append(allFindings, findings...)
				}
			} else {
				pt.PrintLog("debug", "Nuclei not installed, skipping")
			}
		}
		pt.CompleteTask("nuclei")

		// Deduplicate
		if len(allFindings) > 0 {
			allFindings = db.DeduplicateFindings(allFindings)
		}

		// Save findings
		if len(allFindings) > 0 {
			store.SaveFindings(domain, allFindings)
		}

		for _, f := range allFindings {
			scanResult.AddFinding(f)
		}

		// ========================================
		// PHASE 4: REPORTING
		// ========================================
		pt.StartPhase(ui.PhaseReport, len(cfg.Report.Format))

		scanResult.EndTime = time.Now()
		scanResult.Status = "completed"

		// Replace placeholders in educational content with actual target domain
		for i := range scanResult.Findings {
			scanResult.Findings[i].ManualTestingSteps = replaceTargetPlaceholder(
				scanResult.Findings[i].ManualTestingSteps,
				domain,
			)
		}

		store.SaveScanResult(scanResult)

		outputDir := cfg.Report.OutputDir
		generated := 0

		for _, format := range cfg.Report.Format {
			switch format {
			case "html":
				pt.PrintLog("info", "Generating HTML report...")
				gen := report.NewHTMLReport(outputDir)
				if path, err := gen.Generate(scanResult); err == nil {
					pt.PrintLog("info", fmt.Sprintf("HTML report: %s", path))
					generated++
				}
			case "markdown":
				pt.PrintLog("info", "Generating Markdown report...")
				gen := report.NewMarkdownReport(outputDir)
				if path, err := gen.Generate(scanResult); err == nil {
					pt.PrintLog("info", fmt.Sprintf("Markdown report: %s", path))
					generated++
				}
			case "json":
				pt.PrintLog("info", "Generating JSON report...")
				gen := report.NewJSONReport(outputDir)
				if path, err := gen.Generate(scanResult); err == nil {
					pt.PrintLog("info", fmt.Sprintf("JSON report: %s", path))
					generated++
				}
			}
			pt.CompleteTask(format)
		}

		pt.Finish()

		// Summary
		log.Print("")
		log.Print("========================================")
		log.Print("  Pipeline Complete!")
		log.Print("  Target: %s", domain)
		log.Print("  Duration: %s", time.Since(startTime).Round(time.Second))
		log.Print("  Reports: %d", generated)
		log.Print("  Output: %s", outputDir)
		log.Print("")
		log.Print("  Findings Summary:")
		log.Print("    Critical: %d", scanResult.CriticalFindings)
		log.Print("    High:     %d", scanResult.HighFindings)
		log.Print("    Medium:   %d", scanResult.MediumFindings)
		log.Print("    Low:      %d", scanResult.LowFindings)
		log.Print("    Info:     %d", scanResult.InfoFindings)
		log.Print("    Total:    %d", scanResult.TotalFindings)
		log.Print("========================================")
		log.Print("")

		if scanResult.TotalFindings > 0 {
			log.Print("Top Severity Findings:")
			for _, f := range allFindings {
				if f.Severity >= model.SeverityHigh && len(f.URL) > 0 {
					log.Print("  [%s] %s", f.Severity, f.URL)
					log.Print("         %s", f.Title)
				}
			}
		}

		return nil
	},
}

// replaceTargetPlaceholder replaces "target.com" / "example.com" / "YOUR-SERVER"
// in manual testing steps with the actual domain being tested.
func replaceTargetPlaceholder(steps string, domain string) string {
	if steps == "" {
		return steps
	}
	result := ""
	in := []byte(steps)
	out := make([]byte, 0, len(in)*2)
	i := 0
	for i < len(in) {
		// Try to match known placeholders at this position
		rest := string(in[i:])
		matched := false

		replacements := []struct {
			old string
			new string
		}{
			{"https://target.com", "https://" + domain},
			{"http://target.com", "http://" + domain},
			{"target.com", domain},
			{"https://example.com", "https://" + domain},
			{"http://example.com", "http://" + domain},
			{"example.com", domain},
			{"YOUR-SERVER", domain},
			{"your-server.com", domain},
		}

		for _, r := range replacements {
			if len(rest) >= len(r.old) && rest[:len(r.old)] == r.old {
				out = append(out, []byte(r.new)...)
				i += len(r.old)
				matched = true
				break
			}
		}

		if !matched {
			out = append(out, in[i])
			i++
		}
	}
	result = string(out)
	return result
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func init() {
	rootCmd.AddCommand(runCmd)
}

