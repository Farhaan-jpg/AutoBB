package collector

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/httpx"
)

// EvidenceCollector collects and stores evidence for findings.
type EvidenceCollector struct {
	OutputDir string
}

// New creates a new EvidenceCollector.
func New(outputDir string) *EvidenceCollector {
	return &EvidenceCollector{
		OutputDir: outputDir,
	}
}

// CaptureResponse captures an HTTP response.
func (ec *EvidenceCollector) CaptureResponse(resp *http.Response, findingID string) (string, error) {
	dir := filepath.Join(ec.OutputDir, "evidence", "responses")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("creating response dir: %w", err)
	}

	dump, err := httputil.DumpResponse(resp, true)
	if err != nil {
		return "", fmt.Errorf("dumping response: %w", err)
	}

	// Truncate very large responses
	if len(dump) > 1024*100 {
		dump = dump[:1024*100]
	}

	filename := fmt.Sprintf("resp_%s.txt", findingID)
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, dump, 0644); err != nil {
		return "", fmt.Errorf("writing response: %w", err)
	}

	return path, nil
}

// CaptureRequest captures an HTTP request.
func (ec *EvidenceCollector) CaptureRequest(req *http.Request, findingID string) (string, error) {
	dir := filepath.Join(ec.OutputDir, "evidence", "requests")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("creating request dir: %w", err)
	}

	dump, err := httputil.DumpRequestOut(req, true)
	if err != nil {
		return "", fmt.Errorf("dumping request: %w", err)
	}

	if len(dump) > 1024*100 {
		dump = dump[:1024*100]
	}

	filename := fmt.Sprintf("req_%s.txt", findingID)
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, dump, 0644); err != nil {
		return "", fmt.Errorf("writing request: %w", err)
	}

	return path, nil
}

// CaptureResponseBody captures just the response body.
func (ec *EvidenceCollector) CaptureResponseBody(body io.ReadCloser, findingID, ext string) (string, error) {
	dir := filepath.Join(ec.OutputDir, "evidence", "bodies")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("creating bodies dir: %w", err)
	}

	data, err := io.ReadAll(body)
	if err != nil {
		return "", fmt.Errorf("reading body: %w", err)
	}
	body.Close()

	if ext == "" {
		ext = ".txt"
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}

	filename := fmt.Sprintf("body_%s%s", findingID, ext)
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, data, 0644); err != nil {
		return "", fmt.Errorf("writing body: %w", err)
	}

	return path, nil
}

// HTTPCapture is a convenience struct capturing both request and response.
type HTTPCapture struct {
	RequestDump  string `json:"request_dump"`
	ResponseDump string `json:"response_dump"`
}

// CapturePair captures a full request/response pair and returns the dumps.
func CapturePair(req *http.Request, resp *http.Response) (*HTTPCapture, error) {
	c := &HTTPCapture{}

	reqDump, err := httputil.DumpRequestOut(req, true)
	if err != nil {
		return nil, fmt.Errorf("dumping request: %w", err)
	}
	c.RequestDump = truncate(string(reqDump), 50*1024)

	respDump, err := httputil.DumpResponse(resp, true)
	if err != nil {
		return nil, fmt.Errorf("dumping response: %w", err)
	}
	c.ResponseDump = truncate(string(respDump), 100*1024)

	return c, nil
}

// MakeHTTPRequest performs an HTTP request with sensible defaults.
func MakeHTTPRequest(method, url string, headers map[string]string, body []byte, timeout time.Duration) (*http.Response, error) {
	client := httpx.NewClientWithRedirect(timeout, func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	})

	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequest(method, url, bytes.NewReader(body))
	} else {
		req, err = http.NewRequest(method, url, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	// Set default headers
	req.Header.Set("User-Agent", GetRandomUserAgent())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}

	return resp, nil
}

// GetRandomUserAgent returns a random browser User-Agent string.
func GetRandomUserAgent() string {
	agents := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
	}
	return agents[time.Now().UnixNano()%int64(len(agents))]
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n... [truncated]"
}

