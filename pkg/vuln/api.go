package vuln

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/farha/autobb/pkg/collector"
	"github.com/farha/autobb/pkg/model"
)

// APIFuzzer tests API endpoints for security issues.
type APIFuzzer struct {
	client *http.Client
}

// NewAPIFuzzer creates a new API fuzzer.
func NewAPIFuzzer() *APIFuzzer {
	return &APIFuzzer{
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// CommonAPIPaths returns common API endpoint paths.
func CommonAPIPaths() []string {
	return []string{
		"/api", "/api/v1", "/api/v2", "/api/v3",
		"/graphql", "/rest", "/swagger.json", "/openapi.json",
		"/api-docs", "/docs", "/swagger", "/api/swagger",
		"/api/documentation", "/api/graphql", "/graphiql",
		"/playground", "/api/playground", "/v1", "/v2",
		"/api/health", "/health", "/api/status", "/status",
		"/api/users", "/api/user", "/api/admin", "/api/config",
		"/api/data", "/api/info", "/api/metrics", "/metrics",
		"/api/debug", "/debug", "/api/test", "/api/private",
		"/api/internal", "/internal", "/api/v1/users",
		"/api/v1/admin", "/api/v1/config", "/api/me",
	}
}

// TestEndpoint tests a base domain for common API endpoints.
func (a *APIFuzzer) TestEndpoint(ctx context.Context, baseURL string) []model.Finding {
	var findings []model.Finding

	for _, path := range CommonAPIPaths() {
		url := strings.TrimRight(baseURL, "/") + path

		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", collector.GetRandomUserAgent())

		resp, err := a.client.Do(req)
		if err != nil {
			continue
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 5*1024))
		resp.Body.Close()
		bodyStr := string(body)

		if resp.StatusCode == 200 && len(body) > 0 {
			// Check if it looks like an API endpoint
			if isJSONResponse(resp) || resp.StatusCode == 200 {
				// Check for authentication bypass
				if isAccessibleWithoutAuth(resp, bodyStr) {
					finding := model.Finding{
						ID:          fmt.Sprintf("API-%d", time.Now().UnixNano()%100000),
						Title:       "Exposed API Endpoint",
						Description: fmt.Sprintf("API endpoint '%s' is publicly accessible "+
							"without authentication. This may expose sensitive data or functionality.",
							path),
						Severity:    model.SeverityHigh,
						Type:        model.VulnTypeAPIFlaw,
						URL:         url,
						Parameter:   "",
						Evidence:    fmt.Sprintf("Path: %s\nStatus: %d\nResponse preview: %s", path, resp.StatusCode, truncateStr(bodyStr, 200)),
						Remediation: "Ensure API endpoints require proper authentication. " +
							"Implement rate limiting and input validation.",
						CWE:       306,
						CVSS:      7.5,
						Timestamp: time.Now(),
					}
					AddEducation(&finding)
					finding.ComputeDedupHash()
					findings = append(findings, finding)
				}
			}
		}

		// Check for sensitive info in error responses
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			if containsSensitiveInfo(bodyStr) {
				finding := model.Finding{
					ID:          fmt.Sprintf("API-INF-%d", time.Now().UnixNano()%100000),
					Title:       "API Information Disclosure",
					Description: fmt.Sprintf("The API endpoint '%s' returns sensitive "+
						"information in error responses when accessed without proper authentication.",
						path),
					Severity:    model.SeverityMedium,
					Type:        model.VulnTypeInfoDisclosure,
					URL:         url,
					Evidence:    fmt.Sprintf("Path: %s\nStatus: %d\nResponse: %s", path, resp.StatusCode, truncateStr(bodyStr, 300)),
					Remediation: "Return generic error messages without stack traces or " +
						"internal information. Use proper error handling middleware.",
					CWE:       200,
					CVSS:      5.3,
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

// isJSONResponse checks if the response is JSON.
func isJSONResponse(resp *http.Response) bool {
	contentType := resp.Header.Get("Content-Type")
	return strings.Contains(contentType, "json") || strings.Contains(contentType, "application/json")
}

// isAccessibleWithoutAuth checks if the response suggests no auth is needed.
func isAccessibleWithoutAuth(resp *http.Response, body string) bool {
	bodyLower := strings.ToLower(body)

	// If it contains auth errors, it's protected
	authIndicators := []string{"unauthorized", "unauthenticated", "invalid token",
		"access denied", "forbidden", "login required", "auth required",
		"authentication required", "invalid api key", "missing token"}

	for _, ind := range authIndicators {
		if strings.Contains(bodyLower, ind) {
			return false
		}
	}

	return true
}

// containsSensitiveInfo checks if body contains sensitive info.
func containsSensitiveInfo(body string) bool {
	lower := strings.ToLower(body)
	sensitive := []string{
		"stack trace", "at ", "traceback", "exception",
		"debug", "internal error", "sql", "database error",
		"file", "line ", "sensitive", "secret", "password",
		"apikey", "api_key", "token", "jwt", "bearer",
		"connection string", "connectionstring",
		"runtime error", "system.exception",
	}

	for _, s := range sensitive {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}
