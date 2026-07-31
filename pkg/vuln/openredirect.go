package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/collector"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// OpenRedirectChecker tests for open redirect vulnerabilities.
type OpenRedirectChecker struct {
	client *http.Client
}

// NewOpenRedirectChecker creates a new open redirect checker.
func NewOpenRedirectChecker() *OpenRedirectChecker {
	return &OpenRedirectChecker{
		client: httpx.NewClientWithRedirect(10*time.Second, func(req *http.Request, via []*http.Request) error {
			// Don't follow redirects
			return http.ErrUseLastResponse
		}),
	}
}

// Test tests a URL for open redirect vulnerabilities.
func (o *OpenRedirectChecker) Test(ctx context.Context, baseURL string, payloadURLs []string, params []string) []model.Finding {
	var findings []model.Finding

	baseURL = strings.TrimRight(baseURL, "?&")

	for _, param := range params {
		for _, payload := range payloadURLs {
			// Check for cancellation before each request
			select {
			case <-ctx.Done():
				return findings
			default:
			}

			// Build test URL
			sep := "?"
			if strings.Contains(baseURL, "?") {
				sep = "&"
			}

			testURL := fmt.Sprintf("%s%s%s=%s", baseURL, sep, param, payload)

			req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", collector.GetRandomUserAgent())

			resp, err := o.client.Do(req)
			if err != nil {
				continue
			}
			resp.Body.Close()

			// Check for open redirect indicators
			location := resp.Header.Get("Location")
			if location == "" {
				location = resp.Header.Get("location")
			}

			reqHost := ""
			if parsed, perr := url.Parse(testURL); perr == nil {
				reqHost = parsed.Hostname()
			}

			if isRedirectingToExternal(location, reqHost, payload) {
				finding := model.Finding{
					ID:    fmt.Sprintf("REDIR-%d", time.Now().UnixNano()%100000),
					Title: "Open Redirect Vulnerability",
					Description: fmt.Sprintf("The application redirects to an external URL ("+
						"'%s') via the '%s' parameter without proper validation. "+
						"This can be used for phishing attacks.", payload, param),
					Severity:  model.SeverityMedium,
					Type:      model.VulnTypeOpenRedirect,
					URL:       testURL,
					Parameter: param,
					Payload:   payload,
					Evidence:  fmt.Sprintf("Redirect location: %s\nTest URL: %s\nParam: %s", location, testURL, param),
					Remediation: "Do not redirect to any URL supplied in request parameters. " +
						"Use a whitelist of allowed redirect destinations or use an " +
						"intermediate redirect page that warns users.",
					CWE:       601,
					CVSS:      6.1,
					Timestamp: time.Now(),
				}
				AddEducation(&finding)
				finding.ComputeDedupHash()
				findings = append(findings, finding)
			}
		}
	}

	return findings
}

// TestEndpoint tests common redirect parameters on a single endpoint.
func (o *OpenRedirectChecker) TestEndpoint(ctx context.Context, endpointURL string, payloadURLs []string) []model.Finding {
	redirectParams := []string{
		"url", "redirect", "redirect_uri", "redirect_url", "return",
		"return_to", "return_url", "next", "goto", "target",
		"destination", "dest", "continue", "link", "r", "u",
		"out", "view", "dir", "load", "ref", "page", "site",
		"html", "file", "document", "path", "domain",
		"callback", "cancel_url", "success_url", "failure_url",
		"forward", "forward_url", "to", "logout", "toredirect",
	}

	return o.Test(ctx, endpointURL, payloadURLs, redirectParams)
}

// isRedirectingToExternal checks whether a redirect Location header points to a
// different host than the one the request was made to.
//
// A real open redirect lets the payload dictate where the browser ends up, so
// the Location's host must differ from the request host AND contain the
// payload. Same-host redirects are not open redirects — including the
// ubiquitous http -> https scheme upgrade, where the app echoes the payload
// back into its own query string (e.g. https://app.example.com/?next=//evil.com).
func isRedirectingToExternal(location, reqHost, payload string) bool {
	location = strings.TrimSpace(location)
	if location == "" {
		return false
	}

	// Expand protocol-relative URLs ("//evil.com/path") so url.Parse gives us a host.
	candidate := location
	if strings.HasPrefix(location, "//") {
		candidate = "https:" + location
	}

	u, err := url.Parse(candidate)
	if err != nil {
		return false
	}

	targetHost := u.Hostname()
	if targetHost == "" {
		// Path-relative redirect (e.g. "/login"): stays on the same host.
		return false
	}
	if strings.EqualFold(targetHost, reqHost) {
		// Same-host redirect, including http -> https upgrades.
		return false
	}

	// The redirect goes off-host; only flag it when our payload is the thing
	// that drove it there, i.e. it is reflected in the Location value.
	cleanPayload := strings.TrimPrefix(payload, "//")
	cleanPayload = strings.TrimPrefix(cleanPayload, "@")
	if strings.Contains(location, cleanPayload) {
		return true
	}
	// Check for URL-encoded variants
	encoded := strings.ReplaceAll(payload, ":", "%3A")
	encoded = strings.ReplaceAll(encoded, "/", "%2F")
	return strings.Contains(location, encoded)
}

