package vuln

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/collector"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// IDORChecker tests for Insecure Direct Object Reference vulnerabilities.
type IDORChecker struct {
	client *http.Client
}

// NewIDORChecker creates a new IDOR checker.
func NewIDORChecker() *IDORChecker {
	return &IDORChecker{
		client: httpx.NewClient(10 * time.Second),
	}
}

// Test tests a URL for IDOR vulnerabilities by manipulating numeric IDs.
func (i *IDORChecker) Test(ctx context.Context, baseURL string, params []string) []model.Finding {
	var findings []model.Finding

	if len(params) == 0 {
		// Extract params from URL
		parsed, err := url.Parse(baseURL)
		if err == nil {
			for k := range parsed.Query() {
				params = append(params, k)
			}
		}
		// Fallback to common IDOR params
		if len(params) == 0 {
			params = []string{"id", "uid", "user_id", "account_id", "profile_id",
				"order_id", "payment_id", "doc_id", "file_id", "pid",
				"gid", "group_id", "role_id", "product_id", "customer_id"}
		}
	}

	// Get baseline response
	baselineBody, err := i.fetchBody(ctx, baseURL)
	if err != nil {
		return findings
	}

	for _, param := range params {
		finding := i.testNumericIDOR(ctx, baseURL, param, baselineBody)
		if finding != nil {
			findings = append(findings, *finding)
		}
	}

	return findings
}

func (i *IDORChecker) testNumericIDOR(ctx context.Context, baseURL, param string, baselineBody string) *model.Finding {
	currentVal := extractParamValue(baseURL, param)
	if currentVal == "" {
		return nil
	}

	// Try to convert to number for IDOR testing
	id, err := strconv.Atoi(currentVal)
	if err != nil {
		return nil
	}

	// Test with ID+1 and ID-1
	testIDs := []int{id + 1, id - 1}
	if id == 1 {
		testIDs = []int{id + 1, id + 2}
	}

	for _, testID := range testIDs {
		if testID <= 0 {
			continue
		}

		testURL := buildTestURL(baseURL, param, strconv.Itoa(testID))
		body, err := i.fetchBody(ctx, testURL)
		if err != nil {
			continue
		}

		// If the response is different but still 200/OK, might be IDOR
		if body != baselineBody && len(body) > 10 {
			// Check that both responses are similar enough to be the same type of resource
			diffRatio := calculateDiffRatio(baselineBody, body)
			if diffRatio > 0.3 && diffRatio < 0.95 {
				finding := &model.Finding{
					ID:    fmt.Sprintf("IDOR-%d", time.Now().UnixNano()%100000),
					Title: "Insecure Direct Object Reference (IDOR)",
					Description: fmt.Sprintf("A potential IDOR vulnerability was detected "+
						"in the '%s' parameter. Manipulating the ID from '%d' to '%d' "+
						"returned a different resource without proper authorization checks.",
						param, id, testID),
					Severity:  model.SeverityHigh,
					Type:      model.VulnTypeIDOR,
					URL:       testURL,
					Parameter: param,
					Payload:   strconv.Itoa(testID),
					Evidence:  fmt.Sprintf("Original ID: %d, Tested ID: %d\nResponse diff ratio: %.2f\nOriginal URL: %s\nTest URL: %s", id, testID, diffRatio, baseURL, testURL),
					Remediation: "Implement proper access control checks for every " +
						"resource request. Use authorization to verify that the " +
						"authenticated user has permission to access the requested resource. " +
						"Consider using non-predictable identifiers (UUIDs).",
					CWE:       639,
					CVSS:      7.5,
					Timestamp: time.Now(),
				}
				AddEducation(finding)
				finding.ComputeDedupHash()
				return finding
			}
		}
	}

	return nil
}

func (i *IDORChecker) fetchBody(ctx context.Context, testURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", testURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", collector.GetRandomUserAgent())

	resp, err := i.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 50*1024))
	if err != nil {
		return "", err
	}

	return string(body), nil
}

// calculateDiffRatio computes the difference ratio between two strings.
func calculateDiffRatio(a, b string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 || len(b) == 0 {
		return 1
	}

	// Simple diff: count different characters
	total := len(a)
	if len(b) > total {
		total = len(b)
	}
	if total == 0 {
		return 0
	}

	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}

	diffs := 0
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}

	for i := 0; i < minLen; i++ {
		if a[i] != b[i] {
			diffs++
		}
	}
	diffs += maxLen - minLen

	return float64(diffs) / float64(maxLen)
}

