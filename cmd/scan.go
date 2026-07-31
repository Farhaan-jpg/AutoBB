package cmd

import (
	"fmt"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/db"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/Farhaan-jpg/autobb/pkg/scan"
	"github.com/spf13/cobra"
)

// scanCmd represents the scan command.
var scanCmd = &cobra.Command{
	Use:   "scan [domain]",
	Short: "Run scanning phase (ports, directories, screenshots)",
	Long: `Performs port scanning, directory brute-forcing, and screenshotting
on previously discovered endpoints. Requires recon to be run first.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		cfg := GetConfig()
		log := GetLogger()

		// Scope enforcement (nil when in_scope_only is disabled)
		scopeChecker := makeScopeChecker(cfg)

		log.Info("Starting scanning phase on: %s", domain)

		store, err := db.NewStorage(cfg.DB)
		if err != nil {
			return fmt.Errorf("initializing storage: %w", err)
		}
		if err := store.Init(); err != nil {
			return fmt.Errorf("initializing store: %w", err)
		}

		// Load target state from recon
		state, err := store.LoadTargetState(domain)
		if err != nil {
			return fmt.Errorf("loading target state (run recon first): %w", err)
		}
		if state == nil {
			return fmt.Errorf("no target state found for %s (run recon first)", domain)
		}

		// Re-apply scope enforcement to the persisted state as defense in depth.
		state.Subdomains = filterSubdomains(log, scopeChecker, state.Subdomains)
		state.Endpoints = filterEndpoints(log, scopeChecker, state.Endpoints)

		scanResult := &model.ScanResult{
			TargetDomain: domain,
			StartTime:    time.Now(),
			Status:       "running",
		}

		// Port scanning
		if cfg.Scan.PortScan.Enabled && len(state.Subdomains) > 0 {
			log.Info("Scanning ports on %d subdomains", len(state.Subdomains))
			portScanner := scan.NewPortScanner(cfg.RateLimit.Concurrency, cfg.GetDuration())

			hosts := make([]string, len(state.Subdomains))
			for i, s := range state.Subdomains {
				hosts[i] = s.FQDN
			}
			ports := cfg.Scan.PortScan.Ports

			results, err := portScanner.ScanMultiple(cmd.Context(), hosts, ports)
			if err != nil {
				log.Warn("Port scanning error: %v", err)
			}

			openCount := 0
			for _, r := range results {
				log.Debug("  %s: open ports %v", r.Host, r.Ports)
				openCount += len(r.Ports)
			}
			scanResult.PortsOpen = openCount
			log.Info("Found %d open ports across %d hosts", openCount, len(results))
		}

		// Directory brute-forcing
		if cfg.Scan.DirectoryScan.Enabled && len(state.Endpoints) > 0 {
			log.Info("Directory brute-forcing on %d endpoints", len(state.Endpoints))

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
			for _, ep := range state.Endpoints {
				results, err := bruteforcer.Scan(cmd.Context(), ep.URL)
				if err != nil {
					continue
				}
				dirCount += len(results)
				for _, r := range results {
					log.Debug("  [%d] %s", r.StatusCode, r.URL)
				}
			}
			scanResult.Directories = dirCount
			log.Info("Discovered %d directories/files", dirCount)
		}

		// Screenshots
		if cfg.Scan.Screenshot.Enabled && len(state.Endpoints) > 0 {
			log.Info("Capturing screenshots")

			screenshotter := scan.NewScreenshotter(
				cfg.Report.OutputDir,
				cfg.Scan.Screenshot.MaxScreenshots,
				cfg.GetDuration(),
			)

			urls := make([]string, len(state.Endpoints))
			for i, ep := range state.Endpoints {
				urls[i] = ep.URL
			}

			results := screenshotter.CaptureBatch(cmd.Context(), urls)
			screenshotCount := 0
			for _, r := range results {
				if r.Error == "" && r.Path != "" {
					screenshotCount++
				}
			}
			log.Info("Captured %d screenshots", screenshotCount)
		}

		scanResult.EndTime = time.Now()
		scanResult.Status = "completed"

		store.SaveScanResult(scanResult)

		log.Print("")
		log.Print("=== Scanning Complete ===")
		log.Print("  Open Ports:     %d", scanResult.PortsOpen)
		log.Print("  Directories:    %d", scanResult.Directories)

		return nil
	},
}

func init() {
	rootCmd.AddCommand(scanCmd)
}

