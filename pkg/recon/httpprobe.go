package recon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/collector"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"golang.org/x/net/html"
)

// HTTPProber probes HTTP/HTTPS endpoints and extracts metadata.
type HTTPProber struct {
	client      *http.Client
	concurrency int
	timeout     time.Duration
}

// NewHTTPProber creates a new HTTP prober.
func NewHTTPProber(concurrency int, timeout time.Duration) *HTTPProber {
	return &HTTPProber{
		client: httpx.NewClientWithRedirect(timeout, func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		}),
		concurrency: concurrency,
		timeout:     timeout,
	}
}

// ProbeResult holds the result of an HTTP probe.
type ProbeResult struct {
	URL     string
	Alive   bool
	Status  int
	Title   string
	Headers map[string]string
	Length  int64
	Error   string
}

// Probe probes a single URL and returns the result.
func (p *HTTPProber) Probe(ctx context.Context, urlStr string) *ProbeResult {
	result := &ProbeResult{URL: urlStr}

	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("User-Agent", collector.GetRandomUserAgent())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")

	resp, err := p.client.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	result.Alive = true
	result.Status = resp.StatusCode
	result.Length = resp.ContentLength

	// Collect headers
	result.Headers = make(map[string]string)
	for k, v := range resp.Header {
		result.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}

	// Extract title from HTML
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 100*1024)) // 100KB max
	title := extractTitle(string(body))
	result.Title = title

	return result
}

// ProbeBatch probes multiple URLs concurrently.
func (p *HTTPProber) ProbeBatch(ctx context.Context, baseDomains []string, ports []int) []model.Endpoint {
	type job struct {
		domain string
		port   int
	}

	var jobs []job
	for _, domain := range baseDomains {
		for _, port := range ports {
			jobs = append(jobs, job{domain: domain, port: port})
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, p.concurrency)
	mu := sync.Mutex{}

	var endpoints []model.Endpoint

	for _, j := range jobs {
		select {
		case <-ctx.Done():
			return endpoints
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()

			eps := p.probeHostPort(ctx, j.domain, j.port)
			if len(eps) == 0 {
				return
			}

			mu.Lock()
			endpoints = append(endpoints, eps...)
			mu.Unlock()
		}(j)
	}
	wg.Wait()

	return endpoints
}

// schemesForPort returns the protocols worth probing for a port. Port 80
// speaks plain HTTP (an HTTPS attempt there can only fail or hang on a timeout),
// well-known TLS ports speak HTTPS, and any other port may serve either scheme.
func schemesForPort(port int) []string {
	switch port {
	case 443, 8443, 9443:
		return []string{"https"}
	case 80:
		return []string{"http"}
	default:
		return []string{"http", "https"}
	}
}

// probeHostPort probes one host:port across the schemes that make sense for
// it, stopping at the first scheme that reaches a live service. Trying HTTP
// first on ambiguous ports means HTTPS-only services are still found, while a
// plain-HTTP service is probed once instead of twice.
func (p *HTTPProber) probeHostPort(ctx context.Context, domain string, port int) []model.Endpoint {
	var endpoints []model.Endpoint
	for _, scheme := range schemesForPort(port) {
		result := p.Probe(ctx, fmt.Sprintf("%s://%s:%d", scheme, domain, port))
		if !result.Alive {
			continue
		}
		endpoints = append(endpoints, model.Endpoint{
			URL:             result.URL,
			StatusCode:      result.Status,
			ContentType:     result.Headers["content-type"],
			ContentLength:   result.Length,
			Title:           result.Title,
			ResponseHeaders: result.Headers,
			DiscoveredAt:    time.Now(),
		})
		break
	}
	return endpoints
}

// extractTitle extracts the <title> tag content from HTML.
func extractTitle(htmlContent string) string {
	doc, err := html.Parse(strings.NewReader(htmlContent))
	if err != nil {
		return ""
	}

	var title string
	var findTitle func(*html.Node)
	findTitle = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "title" && n.FirstChild != nil {
			title = strings.TrimSpace(n.FirstChild.Data)
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findTitle(c)
		}
	}
	findTitle(doc)

	if len(title) > 200 {
		title = title[:200]
	}
	return title
}

// QuickPortCheck checks if a port is open on a host.
func QuickPortCheck(ctx context.Context, host string, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

