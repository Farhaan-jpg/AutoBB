package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/farha/autobb/pkg/config"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// ScanMode represents the level of scan depth.
type ScanMode int

const (
	ScanModeQuick    ScanMode = 1
	ScanModeStandard ScanMode = 2
	ScanModeFull     ScanMode = 3
	ScanModeCustom   ScanMode = 4
)

func (s ScanMode) String() string {
	switch s {
	case ScanModeQuick:
		return "Quick — Recon only (subdomains, DNS, HTTP probe)"
	case ScanModeStandard:
		return "Standard — Recon + Vulnerability assessment"
	case ScanModeFull:
		return "Full — Recon + Scan + Vuln + Report"
	case ScanModeCustom:
		return "Custom — Choose exactly what to run"
	default:
		return "Unknown"
	}
}

// setupCmd represents the interactive setup command.
var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Interactive configuration wizard",
	Long:  `Walks you through setting up a scan with prompts for target, API keys, scan depth, and more.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runInteractiveSetup()
	},
}

func runInteractiveSetup() error {
	reader := bufio.NewReader(os.Stdin)

	printBanner()

	// ── Step 1: Target ──
	target := prompt(reader, "Enter target domain (e.g., example.com)", "", true)
	domains := []string{strings.TrimSpace(target)}

	// ── Step 2: Scan Mode ──
	fmt.Println()
	printSection("SCAN MODE")
	fmt.Println("  [1] Quick     — Recon only (subdomains, DNS, HTTP probe, tech detect)")
	fmt.Println("  [2] Standard  — Recon + Vulnerability assessment (headers, XSS, SQLi, etc.)")
	fmt.Println("  [3] Full      — Full pipeline: Recon + Scan + Vuln + Report")
	fmt.Println("  [4] Custom    — Pick exactly what to run")
	modeStr := prompt(reader, "Select scan mode", "2", false)
	mode, _ := strconv.Atoi(modeStr)
	if mode < 1 || mode > 4 {
		mode = 2
	}
	scanMode := ScanMode(mode)

	// ── Step 3: API Keys ──
	fmt.Println()
	printSection("API KEYS (optional — press Enter to skip)")
	shodanKey := prompt(reader, "Shodan API key (for subdomain discovery)", "", false)
	secTrailsKey := prompt(reader, "SecurityTrails API key (for subdomain discovery)", "", false)

	apiKeys := make(map[string]string)
	if strings.TrimSpace(shodanKey) != "" {
		apiKeys["shodan"] = strings.TrimSpace(shodanKey)
	}
	if strings.TrimSpace(secTrailsKey) != "" {
		apiKeys["securitytrails"] = strings.TrimSpace(secTrailsKey)
	}

	// ── Step 4: Concurrency ──
	fmt.Println()
	printSection("PERFORMANCE")
	concStr := prompt(reader, "Concurrency (max parallel tasks, default 20)", "20", false)
	concurrency, _ := strconv.Atoi(concStr)
	if concurrency < 1 {
		concurrency = 20
	}

	timeoutStr := prompt(reader, "HTTP timeout in seconds (default 10)", "10", false)
	httpTimeout, _ := strconv.Atoi(timeoutStr)
	if httpTimeout < 1 {
		httpTimeout = 10
	}

	rateLimitStr := prompt(reader, "Requests per second (default 50)", "50", false)
	rateLimit, _ := strconv.Atoi(rateLimitStr)
	if rateLimit < 1 {
		rateLimit = 50
	}

	// ── Step 5: Scope ──
	fmt.Println()
	printSection("SCOPE")
	extraDomains := prompt(reader, "Additional in-scope domains (comma-separated, or leave blank)", "", false)

	// ── Step 6: Output ──
	fmt.Println()
	printSection("OUTPUT")
	outputDir := prompt(reader, "Output directory (default ./output/)", "./output/", false)
	reportFormats := prompt(reader, "Report formats — comma separated (html,markdown,json)", "html,markdown,json", false)

	// ── Step 7: Additional options ──
	fmt.Println()
	printSection("ADDITIONAL OPTIONS")
	nucleiStr := prompt(reader, "Run nuclei templates? (y/N, requires nuclei binary)", "n", false)
	runNuclei := strings.ToLower(strings.TrimSpace(nucleiStr)) == "y"

	dirBruteStr := prompt(reader, "Directory brute-force? (y/N)", "n", false)
	runDirBrute := strings.ToLower(strings.TrimSpace(dirBruteStr)) == "y"

	portScanStr := prompt(reader, "Port scanning? (y/N)", "n", false)
	runPortScan := strings.ToLower(strings.TrimSpace(portScanStr)) == "y"

	// ── Build Config ──
	cfg := config.DefaultConfig()
	cfg.Target.Domains = domains
	cfg.APIKeys = apiKeys
	cfg.RateLimit.Concurrency = concurrency
	cfg.RateLimit.RequestsPerSecond = float64(rateLimit)
	cfg.RateLimit.Timeout = httpTimeout
	cfg.Report.OutputDir = outputDir
	cfg.Report.Format = parseFormats(reportFormats)

	if strings.TrimSpace(extraDomains) != "" {
		for _, d := range strings.Split(extraDomains, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				cfg.Target.Domains = append(cfg.Target.Domains, d)
			}
		}
	}

	// Apply scan mode
	switch scanMode {
	case ScanModeQuick:
		disableScanAndVuln(cfg)
	case ScanModeStandard:
		cfg.Scan.PortScan.Enabled = false
		cfg.Scan.DirectoryScan.Enabled = false
		cfg.Scan.Screenshot.Enabled = false
	case ScanModeFull:
		// Everything enabled (default)
	case ScanModeCustom:
		if !runNuclei {
			cfg.Vuln.Nuclei.Enabled = false
		}
		if !runDirBrute {
			cfg.Scan.DirectoryScan.Enabled = false
		}
		if !runPortScan {
			cfg.Scan.PortScan.Enabled = false
		}
	}

	// ── Preview & Confirm ──
	fmt.Println()
	printSection("CONFIGURATION PREVIEW")
	fmt.Printf("  Target:         %s\n", domains[0])
	if len(cfg.Target.Domains) > 1 {
		fmt.Printf("  Extra domains:  %v\n", cfg.Target.Domains[1:])
	}
	if len(apiKeys) > 0 {
		keys := []string{}
		for k := range apiKeys {
			keys = append(keys, k)
		}
		fmt.Printf("  API Keys:       %s\n", strings.Join(keys, ", "))
	}
	fmt.Printf("  Concurrency:    %d\n", concurrency)
	fmt.Printf("  Timeout:        %ds\n", httpTimeout)
	fmt.Printf("  Rate limit:     %d/s\n", rateLimit)
	fmt.Printf("  Output:         %s\n", outputDir)
	fmt.Printf("  Reports:        %s\n", reportFormats)
	fmt.Printf("  Nuclei:         %v\n", cfg.Vuln.Nuclei.Enabled)
	fmt.Printf("  Port scan:      %v\n", cfg.Scan.PortScan.Enabled)
	fmt.Printf("  Dir brute:      %v\n", cfg.Scan.DirectoryScan.Enabled)

	confirm := prompt(reader, "\nSave configuration and start scan? (Y/n)", "y", false)
	if strings.ToLower(strings.TrimSpace(confirm)) == "n" {
		fmt.Println()
		fmt.Println("  Configuration cancelled. Use 'autobb run <domain>' to scan with existing config.")
		return nil
	}

	// ── Save Config ──
	configPath := "config.yaml"
	if err := cfg.Save(configPath); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	fmt.Printf("\n  ✅ Configuration saved to %s\n", configPath)

	// ── Run scan? ──
	runNow := prompt(reader, "Start scanning now? (Y/n)", "y", false)
	if strings.ToLower(strings.TrimSpace(runNow)) != "n" {
		fmt.Println()
		fmt.Println("  🚀 Starting scan...")
		fmt.Println()

		// Update global config so the run command picks it up
		globalConfig = cfg

		// Execute the run command logic directly
		if err := runCmd.RunE(runCmd, []string{domains[0]}); err != nil {
			return fmt.Errorf("scan error: %w", err)
		}
	} else {
		fmt.Println()
		fmt.Println("  Configuration saved. Run it later with:")
		fmt.Printf("    autobb run %s\n", domains[0])
	}

	return nil
}

// printBanner shows the AutoBB banner.
func printBanner() {
	fmt.Println()
	fmt.Println(color.CyanString("  ╔══════════════════════════════════════╗"))
	fmt.Println(color.CyanString("  ║       AutoBB — Setup Wizard         ║"))
	fmt.Println(color.CyanString("  ║  Automated Bug Bounty Configuration ║"))
	fmt.Println(color.CyanString("  ╚══════════════════════════════════════╝"))
	fmt.Println()
	fmt.Println("  This wizard will help you configure and start a scan.")
	fmt.Println("  Press Enter to accept default values shown in [brackets].")
	fmt.Println()
}

// printSection prints a section header.
func printSection(name string) {
	fmt.Println(color.YellowString("  ── %s ──", name))
}

// prompt asks the user a question and returns the answer.
func prompt(reader *bufio.Reader, question, defaultVal string, required bool) string {
	for {
		if defaultVal != "" {
			fmt.Printf("  ❓ %s [%s]: ", question, defaultVal)
		} else {
			fmt.Printf("  ❓ %s: ", question)
		}

		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)

		if input == "" {
			if required {
				fmt.Println("  ⚠️  This field is required.")
				continue
			}
			return defaultVal
		}
		return input
	}
}

// parseFormats parses comma-separated report formats.
func parseFormats(s string) []string {
	parts := strings.Split(s, ",")
	var formats []string
	for _, p := range parts {
		f := strings.TrimSpace(p)
		if f != "" {
			formats = append(formats, f)
		}
	}
	return formats
}

// disableScanAndVuln turns off scanning and vulnerability phases.
func disableScanAndVuln(cfg *config.Config) {
	cfg.Scan.PortScan.Enabled = false
	cfg.Scan.DirectoryScan.Enabled = false
	cfg.Scan.Screenshot.Enabled = false
	cfg.Vuln.Headers.Enabled = false
	cfg.Vuln.CORS.Enabled = false
	cfg.Vuln.OpenRedirect.Enabled = false
	cfg.Vuln.XSS.Enabled = false
	cfg.Vuln.SQLi.Enabled = false
	cfg.Vuln.SSRF.Enabled = false
	cfg.Vuln.IDOR.Enabled = false
	cfg.Vuln.API.Enabled = false
	cfg.Vuln.Nuclei.Enabled = false
}

func init() {
	rootCmd.AddCommand(setupCmd)
}
