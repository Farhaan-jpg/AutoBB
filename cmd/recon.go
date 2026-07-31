package cmd

import (
	"fmt"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/db"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/Farhaan-jpg/autobb/pkg/recon"
	"github.com/Farhaan-jpg/autobb/pkg/target"
	"github.com/spf13/cobra"
)

// reconCmd represents the recon command.
var reconCmd = &cobra.Command{
	Use:   "recon [domain]",
	Short: "Run reconnaissance phase (subdomain discovery, DNS, probing)",
	Long: `Discovers subdomains, resolves DNS records, probes HTTP services,
and detects technologies for the target domain.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		cfg := GetConfig()
		log := GetLogger()

		// Scope enforcement (nil when in_scope_only is disabled)
		scopeChecker := makeScopeChecker(cfg)

		log.Info("Starting reconnaissance on: %s", domain)
		log.Info("Using %d concurrent workers", cfg.RateLimit.Concurrency)

		// Create storage
		store, err := db.NewStorage(cfg.DB)
		if err != nil {
			return fmt.Errorf("initializing storage: %w", err)
		}
		if err := store.Init(); err != nil {
			return fmt.Errorf("initializing store: %w", err)
		}

		targetObj := target.New(domain)
		log.Debug("Root domain: %s", targetObj.RootDomain)

		// Subdomain discovery
		log.Info("Discovering subdomains from: %v", cfg.Recon.SubdomainSources)
		collector := recon.NewSubdomainCollector(
			cfg.APIKeys,
			recon.DefaultSubdomainWordlist(),
			cfg.RateLimit.Concurrency,
		)

		subdomains, err := collector.DiscoverAll(cmd.Context(), domain, cfg.Recon.SubdomainSources)
		if err != nil {
			log.Warn("Subdomain discovery error: %v", err)
		}
		subdomains = filterSubdomains(log, scopeChecker, subdomains)
		log.Info("Found %d subdomains", len(subdomains))

		// DNS enumeration
		var resolvedSubs []model.Subdomain
		if cfg.Recon.ResolveDNS && len(subdomains) > 0 {
			log.Info("Resolving DNS records for %d subdomains", len(subdomains))
			enumerator := recon.NewDNSEnumerator(cfg.RateLimit.Concurrency)
			domains := make([]string, 0, len(subdomains))
			for _, s := range subdomains {
				domains = append(domains, s.FQDN)
			}
			resolvedSubs, err = enumerator.Enumerate(cmd.Context(), domains)
			if err != nil {
				log.Warn("DNS enumeration error: %v", err)
			}
			log.Debug("DNS resolution completed")
		} else {
			resolvedSubs = subdomains
		}

		// HTTP probing
		var endpoints []model.Endpoint
		if cfg.Recon.HTTPProbe {
			log.Info("Probing HTTP services")
			prober := recon.NewHTTPProber(cfg.RateLimit.Concurrency, cfg.GetDuration())
			domains := probeDomains(resolvedSubs, domain)
			ports := cfg.Scan.PortScan.Ports
			if !cfg.Scan.PortScan.Enabled {
				ports = []int{80, 443}
			}
			endpoints = prober.ProbeBatch(cmd.Context(), domains, ports)
			endpoints = filterEndpoints(log, scopeChecker, endpoints)
			log.Info("Found %d live endpoints", len(endpoints))
		}

		// Technology detection
		if cfg.Recon.TechDetect && len(endpoints) > 0 {
			log.Info("Detecting technologies")
			detector := recon.NewTechDetector()
			techCount := 0
			for i := range endpoints {
				techs := detector.Detect(&endpoints[i])
				if len(techs) > 0 {
					endpoints[i].Technologies = techs
					techCount += len(techs)
				}
			}
			log.Debug("Detected %d technologies across endpoints", techCount)
		}

		// URL discovery
		var urls []string
		if cfg.Recon.URLDiscovery {
			log.Info("Discovering URLs")
			discoverer := recon.NewURLDiscoverer(cfg.RateLimit.Concurrency)
			urls, err = discoverer.DiscoverAll(cmd.Context(), domain,
				cfg.Recon.WaybackEnabled, false)
			if err != nil {
				log.Warn("URL discovery error: %v", err)
			}
			urls = filterURLs(log, scopeChecker, urls)
			log.Info("Discovered %d URLs", len(urls))
		}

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

		if err := store.SaveTargetState(state); err != nil {
			log.Warn("Failed to save target state: %v", err)
		}

		// Print summary
		log.Print("")
		log.Print("=== Reconnaissance Complete ===")
		log.Print("  Target:       %s", domain)
		log.Print("  Subdomains:   %d", len(resolvedSubs))
		log.Print("  Endpoints:    %d", len(endpoints))
		log.Print("  URLs:         %d", len(urls))

		// Print endpoints
		if len(endpoints) > 0 {
			log.Print("")
			log.Print("Live Endpoints:")
			for _, ep := range endpoints {
				title := ep.Title
				if len(title) > 50 {
					title = title[:50]
				}
				log.Print("  %d %s [%s]", ep.StatusCode, ep.URL, title)
			}
		}

		// Save results timestamp
		scanResult := &model.ScanResult{
			TargetDomain: domain,
			StartTime:    time.Now().Add(-time.Minute * 5),
			EndTime:      time.Now(),
			Status:       "completed",
			Subdomains:   len(resolvedSubs),
			Endpoints:    len(endpoints),
			URLs:         len(urls),
		}
		store.SaveScanResult(scanResult)

		return nil
	},
}

func init() {
	rootCmd.AddCommand(reconCmd)
}

