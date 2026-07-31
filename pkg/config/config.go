package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration structure.
type Config struct {
	Version       string            `yaml:"version"`
	Target        TargetConfig      `yaml:"target"`
	Scope         ScopeConfig       `yaml:"scope"`
	RateLimit     RateLimitCfg      `yaml:"rate_limit"`
	Recon         ReconConfig       `yaml:"recon"`
	Scan          ScanConfig        `yaml:"scan"`
	Vuln          VulnConfig        `yaml:"vuln"`
	Report        ReportCfg         `yaml:"report"`
	DB            DBConfig          `yaml:"db"`
	APIKeys       map[string]string `yaml:"api_keys"`
	CustomHeaders map[string]string `yaml:"custom_headers"`
	UI            UIConfig          `yaml:"ui"`
}

type TargetConfig struct {
	Domains     []string `yaml:"domains"`
	InScopeOnly bool     `yaml:"in_scope_only"`
}

type ScopeConfig struct {
	Include []string `yaml:"include"`
	Exclude []string `yaml:"exclude"`
}

type RateLimitCfg struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	BurstSize         int     `yaml:"burst_size"`
	Concurrency       int     `yaml:"concurrency"`
	Timeout           int     `yaml:"timeout_seconds"`
	RetryMax          int     `yaml:"retry_max"`
}

type ReconConfig struct {
	SubdomainSources   []string `yaml:"subdomain_sources"`
	BruteforceWordlist string   `yaml:"bruteforce_wordlist"`
	ResolveDNS         bool     `yaml:"resolve_dns"`
	HTTPProbe          bool     `yaml:"http_probe"`
	TechDetect         bool     `yaml:"tech_detect"`
	URLDiscovery       bool     `yaml:"url_discovery"`
	CrawlDepth         int      `yaml:"crawl_depth"`
	WaybackEnabled     bool     `yaml:"wayback_enabled"`
}

type ScanConfig struct {
	PortScan       PortScanCfg   `yaml:"port_scan"`
	DirectoryScan  DirectoryCfg  `yaml:"directory_scan"`
	Screenshot     ScreenshotCfg `yaml:"screenshot"`
	ParamDiscovery ParamCfg      `yaml:"param_discovery"`
}

type PortScanCfg struct {
	Enabled  bool   `yaml:"enabled"`
	Ports    []int  `yaml:"ports"`
	ScanType string `yaml:"scan_type"` // "syn" or "connect"
}

type DirectoryCfg struct {
	Enabled          bool     `yaml:"enabled"`
	Wordlist         string   `yaml:"wordlist"`
	Extensions       []string `yaml:"extensions"`
	InterestingCodes []int    `yaml:"status_codes_interesting"`
	ExcludeStatus    []int    `yaml:"exclude_status"`
	MaxPerEndpoint   int      `yaml:"max_dirs_per_endpoint"`
}

type ScreenshotCfg struct {
	Enabled        bool   `yaml:"enabled"`
	ChromeBinary   string `yaml:"chrome_binary"`
	MaxScreenshots int    `yaml:"max_screenshots"`
	Timeout        int    `yaml:"timeout_seconds"`
}

type ParamCfg struct {
	Enabled   bool   `yaml:"enabled"`
	ParamList string `yaml:"param_lists"`
}

type VulnConfig struct {
	XSS          XSSCfg      `yaml:"xss"`
	SQLi         SQLiCfg     `yaml:"sqli"`
	SSRF         SSRFCfg     `yaml:"ssrf"`
	IDOR         IDORCfg     `yaml:"idor"`
	Headers      HeadersCfg  `yaml:"headers"`
	CORS         CORSCfg     `yaml:"cors"`
	OpenRedirect RedirectCfg `yaml:"open_redirect"`
	Nuclei       NucleiCfg   `yaml:"nuclei"`
	API          APICfg      `yaml:"api"`
}

type XSSCfg struct {
	Enabled       bool `yaml:"enabled"`
	TestReflected bool `yaml:"reflections"`
	TestStored    bool `yaml:"stored"`
	TestDOM       bool `yaml:"dom"`
}

type SQLiCfg struct {
	Enabled    bool     `yaml:"enabled"`
	Techniques []string `yaml:"techniques"`
	TimeDelay  int      `yaml:"time_delay"`
}

type SSRFCfg struct {
	Enabled         bool   `yaml:"enabled"`
	CollaboratorURL string `yaml:"collaborator_url"`
}

type IDORCfg struct {
	Enabled  bool     `yaml:"enabled"`
	Patterns []string `yaml:"patterns"`
}

type HeadersCfg struct {
	Enabled bool `yaml:"enabled"`
	Strict  bool `yaml:"strict"`
}

type CORSCfg struct {
	Enabled bool     `yaml:"enabled"`
	Origins []string `yaml:"origins"`
}

type RedirectCfg struct {
	Enabled bool     `yaml:"enabled"`
	URLs    []string `yaml:"payloads_urls"`
}

type NucleiCfg struct {
	Enabled        bool     `yaml:"enabled"`
	TemplateDir    string   `yaml:"template_dir"`
	SeverityFilter []string `yaml:"severity_filter"`
	MaxTemplates   int      `yaml:"max_templates_per_endpoint"`
}

type APICfg struct {
	Enabled         bool `yaml:"enabled"`
	FuzzParameters  bool `yaml:"fuzz_parameters"`
	CheckAuthBypass bool `yaml:"check_auth_bypass"`
}

type ReportCfg struct {
	Format            []string `yaml:"format"`
	OutputDir         string   `yaml:"output_dir"`
	IncludeEvidence   bool     `yaml:"include_evidence"`
	Deduplicate       bool     `yaml:"deduplicate"`
	SeverityThreshold string   `yaml:"severity_threshold"`
}

type DBConfig struct {
	Type string `yaml:"type"` // "json" or "sqlite"
	Path string `yaml:"path"`
}

type UIConfig struct {
	Mode     string `yaml:"mode"` // "rich", "simple", "silent"
	LogLevel string `yaml:"log_level"`
}

// DefaultConfig returns a configuration with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Version: "1.0",
		RateLimit: RateLimitCfg{
			RequestsPerSecond: 50,
			BurstSize:         100,
			Concurrency:       20,
			Timeout:           10,
			RetryMax:          2,
		},
		Recon: ReconConfig{
			SubdomainSources: []string{"crtsh", "securitytrails", "bruteforce"},
			ResolveDNS:       true,
			HTTPProbe:        true,
			TechDetect:       true,
			URLDiscovery:     true,
			CrawlDepth:       1,
			WaybackEnabled:   true,
		},
		Scan: ScanConfig{
			PortScan: PortScanCfg{
				Enabled:  true,
				Ports:    []int{80, 443, 8080, 8443, 3000, 8000, 5000, 9090, 9443, 9000, 6000, 8888},
				ScanType: "connect",
			},
			DirectoryScan: DirectoryCfg{
				Enabled:          true,
				Extensions:       []string{".php", ".asp", ".aspx", ".jsp", ".json", ".xml", ".txt", ".bak", ".old", ".swp", ".config", ".env"},
				InterestingCodes: []int{200, 204, 301, 302, 307, 401, 403, 405, 500},
				ExcludeStatus:    []int{404},
				MaxPerEndpoint:   1000,
			},
			Screenshot: ScreenshotCfg{
				Enabled:        true,
				MaxScreenshots: 50,
				Timeout:        30,
			},
			ParamDiscovery: ParamCfg{
				Enabled: true,
			},
		},
		Vuln: VulnConfig{
			XSS: XSSCfg{
				Enabled:       true,
				TestReflected: true,
				TestStored:    false,
				TestDOM:       false,
			},
			SQLi: SQLiCfg{
				Enabled:    true,
				Techniques: []string{"error", "time", "boolean"},
				TimeDelay:  3,
			},
			SSRF: SSRFCfg{
				Enabled: true,
			},
			IDOR: IDORCfg{
				Enabled:  true,
				Patterns: []string{"number", "uuid"},
			},
			Headers: HeadersCfg{
				Enabled: true,
				Strict:  false,
			},
			CORS: CORSCfg{
				Enabled: true,
				Origins: []string{"null", "https://evil.com", "https://attacker.com"},
			},
			OpenRedirect: RedirectCfg{
				Enabled: true,
				URLs:    []string{"https://evil.com", "//evil.com", "@evil.com", "https://evil.com/redirect"},
			},
			Nuclei: NucleiCfg{
				Enabled:        false,
				SeverityFilter: []string{"critical", "high", "medium"},
				MaxTemplates:   50,
			},
			API: APICfg{
				Enabled:         true,
				FuzzParameters:  true,
				CheckAuthBypass: false,
			},
		},
		Report: ReportCfg{
			Format:            []string{"html", "markdown", "json"},
			OutputDir:         "./output",
			IncludeEvidence:   true,
			Deduplicate:       true,
			SeverityThreshold: "info",
		},
		DB: DBConfig{
			Type: "json",
			Path: "./autobb.db",
		},
		UI: UIConfig{
			Mode:     "simple",
			LogLevel: "info",
		},
		APIKeys:       make(map[string]string),
		CustomHeaders: make(map[string]string),
	}
}

// Load reads and parses a config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	return cfg, nil
}

// Validate checks configuration and returns any errors.
func (c *Config) Validate() error {
	if len(c.Target.Domains) == 0 {
		return fmt.Errorf("no target domains specified")
	}
	if c.RateLimit.Concurrency <= 0 {
		return fmt.Errorf("concurrency must be > 0")
	}
	if c.RateLimit.RequestsPerSecond <= 0 {
		return fmt.Errorf("requests_per_second must be > 0")
	}
	if c.RateLimit.Timeout <= 0 {
		return fmt.Errorf("timeout must be > 0")
	}
	return nil
}

// GetDuration returns the timeout as a time.Duration.
func (c *Config) GetDuration() time.Duration {
	return time.Duration(c.RateLimit.Timeout) * time.Second
}

// Save writes the configuration to a YAML file.
func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	return nil
}
