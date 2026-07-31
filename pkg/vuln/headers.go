package vuln

import (
	"fmt"
	"strings"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// HeaderCheck represents a security header check.
type HeaderCheck struct {
	Name        string
	Description string
	Severity    model.Severity
	Remediation string
}

// HeaderAnalyzer analyzes HTTP response headers for security issues.
type HeaderAnalyzer struct {
	Strict bool
}

// NewHeaderAnalyzer creates a new header analyzer.
func NewHeaderAnalyzer(strict bool) *HeaderAnalyzer {
	return &HeaderAnalyzer{Strict: strict}
}

// Analyze checks response headers for security best practices.
func (ha *HeaderAnalyzer) Analyze(url string, headers map[string]string) []model.Finding {
	var findings []model.Finding

	checks := []struct {
		Header      string
		Name        string
		Severity    model.Severity
		Description string
		Remediation string
		Check       func(string) (bool, string)
	}{
		{
			Header: "strict-transport-security",
			Name:   "Missing HTTP Strict Transport Security (HSTS) Header",
			Severity: model.SeverityMedium,
			Description: "HTTP Strict Transport Security (HSTS) header is missing. " +
				"This header instructs browsers to always use HTTPS.",
			Remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header.",
			Check: func(val string) (bool, string) {
				return val != "", ""
			},
		},
		{
			Header: "x-frame-options",
			Name:   "Missing X-Frame-Options Header",
			Severity: model.SeverityMedium,
			Description: "X-Frame-Options header is missing. This allows the page " +
				"to be displayed in an iframe, making it vulnerable to clickjacking.",
			Remediation: "Add 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' header.",
			Check: func(val string) (bool, string) {
				return val != "", ""
			},
		},
		{
			Header: "x-content-type-options",
			Name:   "Missing X-Content-Type-Options Header",
			Severity: model.SeverityLow,
			Description: "X-Content-Type-Options header is missing. Browsers may " +
				"MIME-sniff responses away from the declared content type.",
			Remediation: "Add 'X-Content-Type-Options: nosniff' header.",
			Check: func(val string) (bool, string) {
				return val != "", ""
			},
		},
		{
			Header: "content-security-policy",
			Name:   "Missing Content Security Policy (CSP) Header",
			Severity: model.SeverityMedium,
			Description: "Content Security Policy header is missing. CSP helps " +
				"mitigate XSS and data injection attacks.",
			Remediation: "Implement a Content Security Policy appropriate for your application.",
			Check: func(val string) (bool, string) {
				return val != "", ""
			},
		},
		{
			Header: "referrer-policy",
			Name:   "Missing Referrer-Policy Header",
			Severity: model.SeverityLow,
			Description: "Referrer-Policy header is missing. This controls how " +
				"much referrer information is sent with requests.",
			Remediation: "Add 'Referrer-Policy: strict-origin-when-cross-origin' header.",
			Check: func(val string) (bool, string) {
				return val != "", ""
			},
		},
		{
			Header: "permissions-policy",
			Name:   "Missing Permissions-Policy Header",
			Severity: model.SeverityInfo,
			Description: "Permissions-Policy header is missing. This controls " +
				"which browser features the page can use.",
			Remediation: "Add a Permissions-Policy header restricting unnecessary features.",
			Check: func(val string) (bool, string) {
				return val != "", ""
			},
		},
		{
			Header: "x-xss-protection",
			Name:   "Uses Deprecated X-XSS-Protection Header",
			Severity: model.SeverityInfo,
			Description: "X-XSS-Protection header is deprecated in modern browsers " +
				"and may introduce security issues in some browsers.",
			Remediation: "Remove X-XSS-Protection header and use Content-Security-Policy instead.",
			Check: func(val string) (bool, string) {
				return val == "", "Deprecated header found"
			},
		},
	}

	for _, check := range checks {
		val, exists := headers[strings.ToLower(check.Header)]

		if check.Header == "x-xss-protection" {
			// Special case: existence is the problem
			if exists {
				pass, detail := check.Check(val)
				if !pass {
					findings = append(findings, makeHeaderFinding(url, check, val, detail))
				}
			}
			continue
		}

		pass, detail := check.Check(val)
		if !pass {
			findings = append(findings, makeHeaderFinding(url, check, val, detail))
		}
	}

	return findings
}

func makeHeaderFinding(url string, check struct {
	Header      string
	Name        string
	Severity    model.Severity
	Description string
	Remediation string
	Check       func(string) (bool, string)
}, currentVal string, detail string) model.Finding {
	evidence := fmt.Sprintf("Header '%s' is missing or misconfigured.", check.Header)
	if currentVal != "" {
		evidence = fmt.Sprintf("Header '%s' current value: %s", check.Header, currentVal)
	}

	severity := check.Severity
	if detail != "" {
		evidence = evidence + "\n" + detail
	}

	f := model.Finding{
		ID:          fmt.Sprintf("HDR-%d", time.Now().UnixNano()%100000),
		Title:       check.Name,
		Description: check.Description,
		Severity:    severity,
		Type:        model.VulnTypeMissingHeader,
		URL:         url,
		Evidence:    evidence,
		Remediation: check.Remediation,
		CWE:         693, // CWE-693: Protection Mechanism Failure
		CVSS:        severityToCVSS(severity),
		Timestamp:   time.Now(),
	}
	AddEducation(&f)
	f.ComputeDedupHash()
	return f
}

func severityToCVSS(s model.Severity) float64 {
	switch s {
	case model.SeverityCritical:
		return 9.0
	case model.SeverityHigh:
		return 7.0
	case model.SeverityMedium:
		return 5.0
	case model.SeverityLow:
		return 3.0
	default:
		return 1.0
	}
}

