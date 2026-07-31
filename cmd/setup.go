package cmd

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Farhaan-jpg/autobb/pkg/config"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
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

// setupOptions holds every answer the wizard collects, either from an
// interactive prompt or from a CLI flag. Empty/zero values mean "use the base
// config's existing value" so an automated run can override only what it names.
type setupOptions struct {
	mode          string
	shodanKey     string
	secTrailsKey  string
	scopeInclude  []string
	scopeExclude  []string
	inScopeOnly   bool
	outputDir     string
	formats       string
	concurrency   int
	timeout       int
	rateLimit     float64
	runNuclei     bool
	runDirBrute   bool
	runPortScan   bool
	runNow        bool
	customHeaders map[string]string
}

// Local flag values for the automated setup flags (new to this command).
var (
	setupMode        string
	setupShodanKey   string
	setupSecTrails   string
	setupScopeInc    []string
	setupScopeExc    []string
	setupInScope     bool
	setupFormats     string
	setupRunNuclei   bool
	setupRunDirBrute bool
	setupRunPortScan bool
	setupRunNow      bool
	setupYes         bool
	setupHeaders     []string
)

// setupCmd represents the setup command.
var setupCmd = &cobra.Command{
	Use:   "setup [domain]",
	Short: "Configuration wizard (interactive or fully automated)",
	Long: `Configures and optionally runs a scan. Runs interactively by default,
or fully automated (zero prompts) when a target is supplied or --yes is passed:

  autobb setup example.com --yes
  autobb setup --target example.com --mode full --yes --run
  autobb setup example.com --mode quick --run

Run 'autobb setup --help' for all available flags.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts := collectSetupOptions()
		explicitTarget := len(args) > 0 || targetDomain != ""

		// Interactive wizard when no flags/args request automation.
		if !setupYes && !explicitTarget {
			return runInteractiveSetup()
		}

		targets, ok := resolveTargets(args)
		if !ok {
			return fmt.Errorf("no target specified (pass a domain, use --target, or set domains in the config file)")
		}
		return runAutomatedSetup(opts, targets)
	},
}

// collectSetupOptions gathers flag values (new locals + inherited root flags)
// into a setupOptions struct.
func collectSetupOptions() setupOptions {
	return setupOptions{
		mode:          setupMode,
		shodanKey:     setupShodanKey,
		secTrailsKey:  setupSecTrails,
		scopeInclude:  setupScopeInc,
		scopeExclude:  setupScopeExc,
		inScopeOnly:   setupInScope,
		outputDir:     outputDir,
		formats:       setupFormats,
		concurrency:   concurrency,
		timeout:       timeout,
		rateLimit:     rateLimit,
		runNuclei:     setupRunNuclei,
		runDirBrute:   setupRunDirBrute,
		runPortScan:   setupRunPortScan,
		runNow:        setupRunNow,
		customHeaders: parseHeaders(setupHeaders),
	}
}

// parseHeaders converts "Name: value" entries (from --header flags) into a
// header map. Invalid entries are skipped.
func parseHeaders(entries []string) map[string]string {
	headers := make(map[string]string)
	for _, e := range entries {
		name, value, ok := splitHeader(e)
		if ok {
			headers[name] = value
		}
	}
	return headers
}

// splitHeader splits a single "Name: value" string on the first colon.
func splitHeader(e string) (string, string, bool) {
	idx := strings.Index(e, ":")
	if idx <= 0 {
		return "", "", false
	}
	name := strings.TrimSpace(e[:idx])
	value := strings.TrimSpace(e[idx+1:])
	if name == "" {
		return "", "", false
	}
	return name, value, true
}

// resolveTargets determines the domains to scan. Precedence: positional
// argument > --target flag > domains already present in the config file.
func resolveTargets(args []string) ([]string, bool) {
	var targets []string
	if len(args) > 0 {
		for _, a := range strings.Split(args[0], ",") {
			if t := strings.TrimSpace(a); t != "" {
				targets = append(targets, t)
			}
		}
	} else if targetDomain != "" {
		for _, t := range strings.Split(targetDomain, ",") {
			if t = strings.TrimSpace(t); t != "" {
				targets = append(targets, t)
			}
		}
	}
	if len(targets) > 0 {
		return targets, true
	}
	if base, err := config.Load(cfgFile); err == nil && len(base.Target.Domains) > 0 {
		return base.Target.Domains, true
	}
	return nil, false
}

// runAutomatedSetup builds a config from flags + defaults with no prompts,
// saves it, and optionally starts the full pipeline.
func runAutomatedSetup(opts setupOptions, targets []string) error {
	cfg, err := buildConfig(targets, opts, loadBaseConfig())
	if err != nil {
		return err
	}

	fmt.Println()
	printSection("CONFIGURATION")
	printConfigSummary(cfg, opts)

	if err := cfg.Save(cfgFile); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	fmt.Printf("\n  ✅ Configuration saved to %s\n", cfgFile)

	if opts.runNow {
		return runPipelineForTargets(cfg, targets)
	}
	fmt.Println()
	fmt.Println("  Configuration saved. Run it later with:")
	for _, d := range targets {
		fmt.Printf("    autobb run %s\n", d)
	}
	return nil
}

// runInteractiveSetup is the original question-by-question wizard. It reuses
// buildConfig so both paths produce identical configuration semantics.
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
	opts := setupOptions{}
	switch ScanMode(mode) {
	case ScanModeQuick:
		opts.mode = "quick"
	case ScanModeFull:
		opts.mode = "full"
	case ScanModeCustom:
		opts.mode = "custom"
	default:
		opts.mode = "standard"
	}

	// ── Step 3: API Keys ──
	fmt.Println()
	printSection("API KEYS (optional — press Enter to skip)")
	opts.shodanKey = strings.TrimSpace(prompt(reader, "Shodan API key (for subdomain discovery)", "", false))
	opts.secTrailsKey = strings.TrimSpace(prompt(reader, "SecurityTrails API key (for subdomain discovery)", "", false))

	// ── Step 4: Performance ──
	fmt.Println()
	printSection("PERFORMANCE")
	concStr := prompt(reader, "Concurrency (max parallel tasks, default 20)", "20", false)
	conc, _ := strconv.Atoi(concStr)
	if conc < 1 {
		conc = 20
	}
	opts.concurrency = conc

	timeoutStr := prompt(reader, "HTTP timeout in seconds (default 10)", "10", false)
	httpTimeout, _ := strconv.Atoi(timeoutStr)
	if httpTimeout < 1 {
		httpTimeout = 10
	}
	opts.timeout = httpTimeout

	rateLimitStr := prompt(reader, "Requests per second (default 50)", "50", false)
	rate, _ := strconv.Atoi(rateLimitStr)
	if rate < 1 {
		rate = 50
	}
	opts.rateLimit = float64(rate)

	// ── Step 5: Scope ──
	fmt.Println()
	printSection("SCOPE")
	extraDomains := prompt(reader, "Additional in-scope domains (comma-separated, or leave blank)", "", false)
	if strings.TrimSpace(extraDomains) != "" {
		for _, d := range strings.Split(extraDomains, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				domains = append(domains, d)
			}
		}
	}

	// ── Step 6: Output ──
	fmt.Println()
	printSection("OUTPUT")
	opts.outputDir = prompt(reader, "Output directory (default ./output/)", "./output/", false)
	opts.formats = prompt(reader, "Report formats — comma separated (html,markdown,json)", "html,markdown,json", false)

	// ── Step 7: Additional options ──
	fmt.Println()
	printSection("ADDITIONAL OPTIONS")
	nucleiStr := prompt(reader, "Run nuclei templates? (y/N, requires nuclei binary)", "n", false)
	opts.runNuclei = strings.ToLower(strings.TrimSpace(nucleiStr)) == "y"

	dirBruteStr := prompt(reader, "Directory brute-force? (y/N)", "n", false)
	opts.runDirBrute = strings.ToLower(strings.TrimSpace(dirBruteStr)) == "y"

	portScanStr := prompt(reader, "Port scanning? (y/N)", "n", false)
	opts.runPortScan = strings.ToLower(strings.TrimSpace(portScanStr)) == "y"

	headersStr := prompt(reader, "Custom HTTP headers (Name: value, comma-separated — e.g. for a program's required header)", "", false)
	if strings.TrimSpace(headersStr) != "" {
		opts.customHeaders = parseHeaders(strings.Split(headersStr, ","))
	}

	// ── Build Config ──
	cfg, err := buildConfig(domains, opts, loadBaseConfig())
	if err != nil {
		return err
	}

	// ── Preview & Confirm ──
	fmt.Println()
	printSection("CONFIGURATION PREVIEW")
	printConfigSummary(cfg, opts)

	confirm := prompt(reader, "\nSave configuration and start scan? (Y/n)", "y", false)
	if strings.ToLower(strings.TrimSpace(confirm)) == "n" {
		fmt.Println()
		fmt.Println("  Configuration cancelled. Use 'autobb run <domain>' to scan with existing config.")
		return nil
	}

	// ── Save Config ──
	if err := cfg.Save(cfgFile); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	fmt.Printf("\n  ✅ Configuration saved to %s\n", cfgFile)

	// ── Run scan? ──
	runNow := prompt(reader, "Start scanning now? (Y/n)", "y", false)
	if strings.ToLower(strings.TrimSpace(runNow)) != "n" {
		return runPipelineForTargets(cfg, domains)
	}
	fmt.Println()
	fmt.Println("  Configuration saved. Run it later with:")
	for _, d := range domains {
		fmt.Printf("    autobb run %s\n", d)
	}
	return nil
}

// buildConfig produces a config from the resolved targets, wizard options, and
// an optional base config (existing config file or defaults). Only named
// options override the base, so existing API keys/settings are preserved.
func buildConfig(targets []string, opts setupOptions, base *config.Config) (*config.Config, error) {
	cfg := base
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	cfg.Target.Domains = targets

	if opts.shodanKey != "" {
		cfg.APIKeys["shodan"] = opts.shodanKey
	}
	if opts.secTrailsKey != "" {
		cfg.APIKeys["securitytrails"] = opts.secTrailsKey
	}
	// Supplying any scope option turns enforcement on, so an automated run can
	// never silently scan out-of-scope hosts.
	if opts.inScopeOnly || len(opts.scopeInclude) > 0 || len(opts.scopeExclude) > 0 {
		cfg.Target.InScopeOnly = true
	}
	if len(opts.scopeInclude) > 0 {
		cfg.Scope.Include = opts.scopeInclude
	}
	if len(opts.scopeExclude) > 0 {
		cfg.Scope.Exclude = opts.scopeExclude
	}
	if opts.outputDir != "" {
		cfg.Report.OutputDir = opts.outputDir
	}
	if opts.formats != "" {
		cfg.Report.Format = parseFormats(opts.formats)
	}
	if opts.concurrency > 0 {
		cfg.RateLimit.Concurrency = opts.concurrency
	}
	if opts.timeout > 0 {
		cfg.RateLimit.Timeout = opts.timeout
	}
	if opts.rateLimit > 0 {
		cfg.RateLimit.RequestsPerSecond = opts.rateLimit
	}
	// Merge named custom headers onto the base config's, so existing headers
	// from the config file are preserved when only some are re-specified.
	for k, v := range opts.customHeaders {
		cfg.CustomHeaders[k] = v
	}
	if opts.mode != "" {
		applyScanMode(cfg, opts.mode, opts)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	return cfg, nil
}

// applyScanMode lays out which phases run based on the selected scan mode.
func applyScanMode(cfg *config.Config, modeStr string, opts setupOptions) {
	mode := ScanModeStandard
	switch strings.ToLower(strings.TrimSpace(modeStr)) {
	case "quick":
		mode = ScanModeQuick
	case "full":
		mode = ScanModeFull
	case "custom":
		mode = ScanModeCustom
	case "standard":
		mode = ScanModeStandard
	}

	switch mode {
	case ScanModeQuick:
		disableScanAndVuln(cfg)
	case ScanModeStandard:
		cfg.Scan.PortScan.Enabled = false
		cfg.Scan.DirectoryScan.Enabled = false
		cfg.Scan.Screenshot.Enabled = false
	case ScanModeFull:
		// Everything enabled (default)
	case ScanModeCustom:
		if !opts.runNuclei {
			cfg.Vuln.Nuclei.Enabled = false
		}
		if !opts.runDirBrute {
			cfg.Scan.DirectoryScan.Enabled = false
		}
		if !opts.runPortScan {
			cfg.Scan.PortScan.Enabled = false
		}
	}
}

// runPipelineForTargets executes the full pipeline once per target domain.
func runPipelineForTargets(cfg *config.Config, targets []string) error {
	globalConfig = cfg
	httpx.SetHeaders(cfg.CustomHeaders)
	for _, d := range targets {
		fmt.Printf("\n  🚀 Running pipeline for: %s\n", d)
		fmt.Println()
		if err := runCmd.RunE(runCmd, []string{d}); err != nil {
			return fmt.Errorf("scan error on %s: %w", d, err)
		}
	}
	return nil
}

// loadBaseConfig loads the current config file as a base, falling back to
// defaults when the file doesn't exist yet.
func loadBaseConfig() *config.Config {
	base, err := config.Load(cfgFile)
	if err != nil {
		return config.DefaultConfig()
	}
	return base
}

// printConfigSummary shows the effective settings without requiring input.
func printConfigSummary(cfg *config.Config, opts setupOptions) {
	fmt.Printf("  Target:         %s\n", strings.Join(cfg.Target.Domains, ", "))
	if len(cfg.APIKeys) > 0 {
		keys := make([]string, 0, len(cfg.APIKeys))
		for k := range cfg.APIKeys {
			keys = append(keys, k)
		}
		fmt.Printf("  API Keys:       %s\n", strings.Join(keys, ", "))
	}
	fmt.Printf("  Mode:           %s\n", modeLabel(opts.mode))
	fmt.Printf("  Concurrency:    %d\n", cfg.RateLimit.Concurrency)
	fmt.Printf("  Timeout:        %ds\n", cfg.RateLimit.Timeout)
	fmt.Printf("  Rate limit:     %.0f/s\n", cfg.RateLimit.RequestsPerSecond)
	if cfg.Target.InScopeOnly {
		fmt.Printf("  Scope:          in-scope only (include: %v, exclude: %v)\n", cfg.Scope.Include, cfg.Scope.Exclude)
	}
	if len(cfg.CustomHeaders) > 0 {
		names := make([]string, 0, len(cfg.CustomHeaders))
		for k := range cfg.CustomHeaders {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Printf("  Custom headers: %s\n", strings.Join(names, ", "))
	}
	fmt.Printf("  Output:         %s\n", cfg.Report.OutputDir)
	fmt.Printf("  Reports:        %s\n", strings.Join(cfg.Report.Format, ","))
	fmt.Printf("  Port scan:      %v\n", cfg.Scan.PortScan.Enabled)
	fmt.Printf("  Dir brute:      %v\n", cfg.Scan.DirectoryScan.Enabled)
	fmt.Printf("  Nuclei:         %v\n", cfg.Vuln.Nuclei.Enabled)
}

// modeLabel normalizes the scan-mode label for display.
func modeLabel(m string) string {
	if strings.TrimSpace(m) == "" {
		return "standard"
	}
	return strings.ToLower(strings.TrimSpace(m))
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
	setupCmd.Flags().StringVar(&setupMode, "mode", "standard", "Scan mode: quick, standard, full, custom")
	setupCmd.Flags().StringVar(&setupShodanKey, "shodan-key", "", "Shodan API key for subdomain discovery")
	setupCmd.Flags().StringVar(&setupSecTrails, "securitytrails-key", "", "SecurityTrails API key for subdomain discovery")
	setupCmd.Flags().StringSliceVar(&setupScopeInc, "scope-include", nil, "In-scope domains (comma-separated)")
	setupCmd.Flags().StringSliceVar(&setupScopeExc, "scope-exclude", nil, "Out-of-scope domains (comma-separated)")
	setupCmd.Flags().BoolVar(&setupInScope, "in-scope-only", false, "Restrict scanning to the configured scope")
	setupCmd.Flags().StringVar(&setupFormats, "formats", "", "Report formats (comma-separated): html,markdown,json")
	setupCmd.Flags().BoolVar(&setupRunNuclei, "with-nuclei", false, "Enable nuclei templates (custom mode)")
	setupCmd.Flags().BoolVar(&setupRunDirBrute, "with-dirbrute", false, "Enable directory brute-force (custom mode)")
	setupCmd.Flags().BoolVar(&setupRunPortScan, "with-portscan", false, "Enable port scanning (custom mode)")
	setupCmd.Flags().BoolVar(&setupRunNow, "run", false, "Start the scan immediately after saving config")
	setupCmd.Flags().BoolVarP(&setupYes, "yes", "y", false, "Non-interactive: accept defaults for anything unspecified")
	setupCmd.Flags().StringArrayVar(&setupHeaders, "header", nil, "Custom HTTP header to send on every request (repeatable, \"Name: value\")")
	rootCmd.AddCommand(setupCmd)
}

