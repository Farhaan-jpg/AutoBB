package recon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/httpx"
)

// URLDiscoverer discovers URLs from various sources.
type URLDiscoverer struct {
	client      *http.Client
	concurrency int
}

// NewURLDiscoverer creates a new URL discoverer.
func NewURLDiscoverer(concurrency int) *URLDiscoverer {
	return &URLDiscoverer{
		client:      httpx.NewClient(30 * time.Second),
		concurrency: concurrency,
	}
}

// CDXResponse represents a single entry from Wayback CDX API.
type CDXResponse struct {
	URL       string `json:"url"`
	Timestamp string `json:"timestamp"`
	Status    string `json:"statuscode"`
}

// DiscoverFromWayback discovers URLs from Wayback Machine.
func (d *URLDiscoverer) DiscoverFromWayback(ctx context.Context, domain string) ([]string, error) {
	apiURL := fmt.Sprintf("http://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=10000", domain)

	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating wayback request: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching wayback: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading wayback response: %w", err)
	}

	var rawData [][]string
	if err := json.Unmarshal(body, &rawData); err != nil {
		return nil, nil
	}

	seen := make(map[string]bool)
	var urls []string

	for i, row := range rawData {
		if i == 0 {
			continue // Skip header row
		}
		if len(row) < 1 {
			continue
		}

		rawURL := row[0]
		if rawURL == "" || seen[rawURL] {
			continue
		}

		// Filter to only URLs containing our domain
		parsed, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		if !strings.HasSuffix(parsed.Host, domain) {
			continue
		}

		// Remove fragments
		parsed.Fragment = ""
		cleanURL := parsed.String()

		if !seen[cleanURL] {
			seen[cleanURL] = true
			urls = append(urls, cleanURL)
		}
	}

	return urls, nil
}

// DiscoverFromCommonCrawl discovers URLs from CommonCrawl index.
func (d *URLDiscoverer) DiscoverFromCommonCrawl(ctx context.Context, domain string) ([]string, error) {
	apiURL := fmt.Sprintf("https://index.commoncrawl.org/CC-MAIN-2024-18-index?url=*.%s&output=json&limit=10000", domain)

	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating commoncrawl request: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching commoncrawl: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, nil
	}

	seen := make(map[string]bool)
	var urls []string
	scanner := bufio.NewScanner(resp.Body)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		var entry struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}

		parsed, err := url.Parse(entry.URL)
		if err != nil {
			continue
		}

		parsed.Fragment = ""
		cleanURL := parsed.String()

		if !seen[cleanURL] {
			seen[cleanURL] = true
			urls = append(urls, cleanURL)
		}
	}

	return urls, nil
}

// ExtractURLsFromJS discovers API endpoints and URLs from JavaScript files.
// This is a simplified JS URL extractor.
func ExtractURLsFromJS(jsContent string) []string {
	seen := make(map[string]bool)
	var urls []string

	lines := strings.Split(jsContent, "\n")
	for _, line := range lines {
		// Look for API paths in JS lines
		if strings.Contains(line, "/api/") || strings.Contains(line, "/v1/") || strings.Contains(line, "/v2/") {
			parts := strings.Fields(line)
			for _, part := range parts {
				part = strings.Trim(part, "\"' ,;")
				if strings.HasPrefix(part, "/") && len(part) > 3 && !seen[part] {
					seen[part] = true
					urls = append(urls, part)
				}
			}
		}

		// Look for endpoint patterns (baseURL, endpoint, etc.)
		if strings.Contains(line, "endpoint") || strings.Contains(line, "baseURL") || strings.Contains(line, "baseUrl") {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				val := strings.Trim(parts[len(parts)-1], "\"' ,;")
				if strings.HasPrefix(val, "http") || strings.HasPrefix(val, "/") {
					if !seen[val] {
						seen[val] = true
						urls = append(urls, val)
					}
				}
			}
		}
	}

	return urls
}

// DiscoverAll runs all URL discovery methods concurrently.
func (d *URLDiscoverer) DiscoverAll(ctx context.Context, domain string, waybackEnabled, commoncrawlEnabled bool) ([]string, error) {
	var allURLs []string
	seen := make(map[string]bool)
	mu := sync.Mutex{}

	type result struct {
		urls []string
		err  error
	}

	var wg sync.WaitGroup
	results := make(chan result, 2)

	if waybackEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			urls, err := d.DiscoverFromWayback(ctx, domain)
			results <- result{urls: urls, err: err}
		}()
	}

	if commoncrawlEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			urls, err := d.DiscoverFromCommonCrawl(ctx, domain)
			results <- result{urls: urls, err: err}
		}()
	}

	wg.Wait()
	close(results)

	for r := range results {
		if r.err != nil {
			continue
		}
		for _, u := range r.urls {
			mu.Lock()
			if !seen[u] {
				seen[u] = true
				allURLs = append(allURLs, u)
			}
			mu.Unlock()
		}
	}

	return allURLs, nil
}

