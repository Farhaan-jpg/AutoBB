package vuln

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/collector"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// CORSChecker tests for CORS misconfigurations.
type CORSChecker struct {
	client *http.Client
}

// NewCORSChecker creates a new CORS checker.
func NewCORSChecker() *CORSChecker {
	return &CORSChecker{
		client: httpx.NewClient(10 * time.Second),
	}
}

// CORSResult holds the result of a CORS test.
type CORSResult struct {
	URL              string `json:"url"`
	Vulnerable       bool   `json:"vulnerable"`
	Origin           string `json:"origin"`
	AllowOrigin      string `json:"allow_origin"`
	AllowCredentials string `json:"allow_credentials"`
}

// Test tests a URL for CORS misconfigurations with various origins.
func (c *CORSChecker) Test(ctx context.Context, urlStr string, testOrigins []string) []model.Finding {
	var findings []model.Finding

	for _, origin := range testOrigins {
		// Check for cancellation before each origin test
		select {
		case <-ctx.Done():
			return findings
		default:
		}

		result := c.testOrigin(ctx, urlStr, origin)
		if result.Vulnerable {
			finding := model.Finding{
				ID:    fmt.Sprintf("CORS-%d", time.Now().UnixNano()%100000),
				Title: "CORS Misconfiguration - Origin Reflection",
				Description: fmt.Sprintf("The server reflects the Origin header value in " +
					"Access-Control-Allow-Origin without proper validation. This allows " +
					"any website to make cross-origin requests and read the response."),
				Severity:    model.SeverityHigh,
				Type:        model.VulnTypeCORSMisconfig,
				URL:         urlStr,
				Evidence:    fmt.Sprintf("Tested with origin: %s\nReflected origin: %s\nCredentials allowed: %s", result.Origin, result.AllowOrigin, result.AllowCredentials),
				Remediation: "Configure the server to return a specific allowed origin instead of reflecting the request Origin header. Do not use the wildcard '*' with credentials.",
				CWE:         942,
				CVSS:        6.1,
				Timestamp:   time.Now(),
			}
			if strings.Contains(strings.ToLower(result.AllowCredentials), "true") {
				finding.Severity = model.SeverityCritical
				finding.CVSS = 9.0
				finding.Title = "CORS Misconfiguration - Origin Reflection with Credentials"
				finding.Description += " Credentials (cookies, authorization headers) are also allowed, " +
					"making this vulnerability exploitable for authenticated requests."
			}
			AddEducation(&finding)
			finding.ComputeDedupHash()
			findings = append(findings, finding)
		}
	}

	return findings
}

func (c *CORSChecker) testOrigin(ctx context.Context, urlStr, origin string) *CORSResult {
	result := &CORSResult{
		URL:    urlStr,
		Origin: origin,
	}

	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		return result
	}
	req.Header.Set("User-Agent", collector.GetRandomUserAgent())
	req.Header.Set("Origin", origin)

	resp, err := c.client.Do(req)
	if err != nil {
		return result
	}
	defer resp.Body.Close()

	result.AllowOrigin = resp.Header.Get("Access-Control-Allow-Origin")
	result.AllowCredentials = resp.Header.Get("Access-Control-Allow-Credentials")

	// Check if origin is reflected
	if result.AllowOrigin == origin || result.AllowOrigin == "*" {
		// If credentials allowed with wildcard, that's a definite vuln
		if result.AllowOrigin == "*" && strings.Contains(strings.ToLower(result.AllowCredentials), "true") {
			result.Vulnerable = true
			return result
		}
		// Origin reflection
		if result.AllowOrigin == origin {
			result.Vulnerable = true
		}
	}

	return result
}

// TestBatch tests multiple URLs for CORS misconfigurations.
func (c *CORSChecker) TestBatch(ctx context.Context, urls []string) []model.Finding {
	testOrigins := []string{
		"https://evil.com",
		"null",
		"https://attacker.com",
		"https://evil.com.evildomain.com",
	}

	var allFindings []model.Finding
	for _, url := range urls {
		// Check for cancellation before each URL
		select {
		case <-ctx.Done():
			return allFindings
		default:
		}

		findings := c.Test(ctx, url, testOrigins)
		allFindings = append(allFindings, findings...)
	}

	return allFindings
}

