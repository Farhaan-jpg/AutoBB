package model

import (
	"crypto/sha256"
	"fmt"
	"time"
)

// Severity represents the severity level of a finding.
type Severity int

const (
	SeverityInfo     Severity = 0
	SeverityLow      Severity = 1
	SeverityMedium   Severity = 2
	SeverityHigh     Severity = 3
	SeverityCritical Severity = 4
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

func ParseSeverity(s string) Severity {
	switch s {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "info":
		return SeverityInfo
	default:
		return SeverityInfo
	}
}

// VulnType represents the type of vulnerability.
type VulnType string

const (
	VulnTypeXSS            VulnType = "xss"
	VulnTypeSQLi           VulnType = "sql-injection"
	VulnTypeSSRF           VulnType = "ssrf"
	VulnTypeIDOR           VulnType = "idor"
	VulnTypeOpenRedirect   VulnType = "open-redirect"
	VulnTypeCORSMisconfig  VulnType = "cors-misconfig"
	VulnTypeBadCSP         VulnType = "bad-csp"
	VulnTypeMissingHeader  VulnType = "missing-security-header"
	VulnTypeDirExposed     VulnType = "directory-listing"
	VulnTypeAPIFlaw        VulnType = "api-vulnerability"
	VulnTypeInfoDisclosure VulnType = "info-disclosure"
	VulnTypeCustom         VulnType = "custom"
)

// Target represents a validated in-scope target.
type Target struct {
	Domain     string   `json:"domain" yaml:"domain"`
	RootDomain string   `json:"root_domain" yaml:"root_domain"`
	Wildcard   bool     `json:"wildcard" yaml:"wildcard"`
	Tags       []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// Subdomain holds discovered subdomains with resolution data.
type Subdomain struct {
	FQDN         string      `json:"fqdn" yaml:"fqdn"`
	Source       string      `json:"source" yaml:"source"`
	Resolved     bool        `json:"resolved" yaml:"resolved"`
	Records      []DNSRecord `json:"records,omitempty" yaml:"records,omitempty"`
	DiscoveredAt time.Time   `json:"discovered_at" yaml:"discovered_at"`
}

// DNSRecord holds a single DNS resolution result.
type DNSRecord struct {
	Type  string `json:"type" yaml:"type"` // A, AAAA, CNAME, MX, NS
	Value string `json:"value" yaml:"value"`
}

// Endpoint is a live HTTP endpoint.
type Endpoint struct {
	URL             string            `json:"url" yaml:"url"`
	StatusCode      int               `json:"status_code" yaml:"status_code"`
	ContentType     string            `json:"content_type" yaml:"content_type"`
	ContentLength   int64             `json:"content_length" yaml:"content_length"`
	Title           string            `json:"title" yaml:"title"`
	Technologies    []Technology      `json:"technologies,omitempty" yaml:"technologies,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty" yaml:"response_headers,omitempty"`
	DiscoveredAt    time.Time         `json:"discovered_at" yaml:"discovered_at"`
}

// Technology identifies a detected technology.
type Technology struct {
	Name      string `json:"name" yaml:"name"`
	Version   string `json:"version" yaml:"version"`
	Certainty int    `json:"certainty" yaml:"certainty"` // 0-100
}

// Finding is the core vulnerability finding struct.
type Finding struct {
	ID             string            `json:"id" yaml:"id"`
	Title          string            `json:"title" yaml:"title"`
	Description    string            `json:"description" yaml:"description"`
	Severity       Severity          `json:"severity" yaml:"severity"`
	Type           VulnType          `json:"type" yaml:"type"`
	URL            string            `json:"url" yaml:"url"`
	Parameter      string            `json:"parameter,omitempty" yaml:"parameter,omitempty"`
	Payload        string            `json:"payload,omitempty" yaml:"payload,omitempty"`
	Evidence       string            `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	RequestDump    string            `json:"-" yaml:"-"`
	ResponseDump   string            `json:"-" yaml:"-"`
	CWE            int               `json:"cwe,omitempty" yaml:"cwe,omitempty"`
	CVSS           float64           `json:"cvss,omitempty" yaml:"cvss,omitempty"`
	Remediation    string            `json:"remediation,omitempty" yaml:"remediation,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	DedupHash      string            `json:"dedup_hash,omitempty" yaml:"dedup_hash,omitempty"`
	IsDuplicate    bool              `json:"is_duplicate,omitempty" yaml:"is_duplicate,omitempty"`
	ScreenshotPath string            `json:"screenshot_path,omitempty" yaml:"screenshot_path,omitempty"`
	Timestamp      time.Time         `json:"timestamp" yaml:"timestamp"`
	// Educational fields
	LearningDescription string `json:"learning_description,omitempty" yaml:"learning_description,omitempty"`
	ManualTestingSteps  string `json:"manual_testing_steps,omitempty" yaml:"manual_testing_steps,omitempty"`
}

// DedupKey produces a deterministic key for deduplication.
func (f *Finding) DedupKey() string {
	param := f.Parameter
	if param == "" {
		param = "noparam"
	}
	payload := f.Payload
	if len(payload) > 50 {
		payload = payload[:50]
	}
	key := fmt.Sprintf("%s|%s|%s|%s", f.Type, f.URL, param, payload)
	return key
}

// ComputeDedupHash computes SHA256 of the dedup key.
func (f *Finding) ComputeDedupHash() {
	h := sha256.Sum256([]byte(f.DedupKey()))
	f.DedupHash = fmt.Sprintf("%x", h)
}

// ScanResult aggregates all findings for a single run.
type ScanResult struct {
	TargetDomain  string            `json:"target_domain" yaml:"target_domain"`
	StartTime     time.Time         `json:"start_time" yaml:"start_time"`
	EndTime       time.Time         `json:"end_time" yaml:"end_time"`
	Status        string            `json:"status" yaml:"status"` // running, completed, failed
	CustomHeaders map[string]string `json:"custom_headers,omitempty" yaml:"custom_headers,omitempty"`

	// Recon counts
	Subdomains   int `json:"subdomains" yaml:"subdomains"`
	Endpoints    int `json:"endpoints" yaml:"endpoints"`
	URLs         int `json:"urls" yaml:"urls"`
	Technologies int `json:"technologies" yaml:"technologies"`
	PortsOpen    int `json:"ports_open" yaml:"ports_open"`
	Directories  int `json:"directories" yaml:"directories"`

	// Full recon data for detailed reporting
	SubdomainList  []Subdomain  `json:"subdomain_list,omitempty" yaml:"subdomain_list,omitempty"`
	EndpointList   []Endpoint   `json:"endpoint_list,omitempty" yaml:"endpoint_list,omitempty"`
	URLList        []string     `json:"url_list,omitempty" yaml:"url_list,omitempty"`
	DirectoryList  []string     `json:"directory_list,omitempty" yaml:"directory_list,omitempty"`
	TechnologyList []Technology `json:"technology_list,omitempty" yaml:"technology_list,omitempty"`

	// Findings
	TotalFindings    int `json:"total_findings" yaml:"total_findings"`
	CriticalFindings int `json:"critical_findings" yaml:"critical_findings"`
	HighFindings     int `json:"high_findings" yaml:"high_findings"`
	MediumFindings   int `json:"medium_findings" yaml:"medium_findings"`
	LowFindings      int `json:"low_findings" yaml:"low_findings"`
	InfoFindings     int `json:"info_findings" yaml:"info_findings"`

	Findings []Finding `json:"findings,omitempty" yaml:"findings,omitempty"`
	Errors   []string  `json:"errors,omitempty" yaml:"errors,omitempty"`
}

// AddFinding adds a finding and updates severity counts.
func (r *ScanResult) AddFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	r.TotalFindings++
	switch f.Severity {
	case SeverityCritical:
		r.CriticalFindings++
	case SeverityHigh:
		r.HighFindings++
	case SeverityMedium:
		r.MediumFindings++
	case SeverityLow:
		r.LowFindings++
	case SeverityInfo:
		r.InfoFindings++
	}
}

// TargetState holds full enumeration state for a target.
type TargetState struct {
	Target     Target      `json:"target" yaml:"target"`
	Subdomains []Subdomain `json:"subdomains,omitempty" yaml:"subdomains,omitempty"`
	Endpoints  []Endpoint  `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	URLs       []string    `json:"urls,omitempty" yaml:"urls,omitempty"`
	OpenPorts  []int       `json:"open_ports,omitempty" yaml:"open_ports,omitempty"`
}
