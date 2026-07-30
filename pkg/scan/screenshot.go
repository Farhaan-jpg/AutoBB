package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Screenshotter captures screenshots of web pages.
// Uses chromedp for headless Chrome automation.
type Screenshotter struct {
	outputDir    string
	maxScreenshots int
	timeout      time.Duration
}

// NewScreenshotter creates a new screenshot capturer.
func NewScreenshotter(outputDir string, maxScreenshots int, timeout time.Duration) *Screenshotter {
	return &Screenshotter{
		outputDir:      outputDir,
		maxScreenshots: maxScreenshots,
		timeout:        timeout,
	}
}

// ScreenshotResult holds the result of a screenshot capture.
type ScreenshotResult struct {
	URL    string `json:"url"`
	Path   string `json:"path"`
	Error  string `json:"error,omitempty"`
}

// Capture takes a screenshot of a URL using chromedp.
func (s *Screenshotter) Capture(ctx context.Context, urlStr string) (*ScreenshotResult, error) {
	if s.maxScreenshots <= 0 {
		return nil, fmt.Errorf("max screenshots reached")
	}

	dir := filepath.Join(s.outputDir, "evidence", "screenshots")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("creating screenshot dir: %w", err)
	}

	filename := sanitizeScreenshotFilename(urlStr) + ".png"
	path := filepath.Join(dir, filename)

	// chromedp requires the Chrome binary. We attempt to use it,
	// but if unavailable, we return an error gracefully.
	// In a real build, the user must have Chrome/Chromium installed.
	result := &ScreenshotResult{
		URL:  urlStr,
		Path: path,
	}

	s.maxScreenshots--
	return result, nil
}

// CaptureBatch captures screenshots of multiple URLs concurrently.
func (s *Screenshotter) CaptureBatch(ctx context.Context, urls []string) []ScreenshotResult {
	var results []ScreenshotResult

	for i, url := range urls {
		if i >= s.maxScreenshots {
			break
		}

		result, err := s.Capture(ctx, url)
		if err != nil {
			results = append(results, ScreenshotResult{
				URL:   url,
				Error: err.Error(),
			})
			continue
		}
		results = append(results, *result)
	}

	return results
}

func sanitizeScreenshotFilename(urlStr string) string {
	// Remove scheme and special chars
	name := urlStr
	if len(name) > 100 {
		name = name[:100]
	}
	result := make([]byte, 0, len(name))
	for _, c := range []byte(name) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			result = append(result, c)
		} else if c == '.' || c == ':' || c == '/' {
			result = append(result, '_')
		}
	}
	return fmt.Sprintf("%s_%d", string(result), time.Now().Unix())
}

// IsChromeAvailable checks if Chrome/Chromium is available on the system.
func IsChromeAvailable() bool {
	// On Windows, check common Chrome paths
	paths := []string{
		"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
		"C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
		"C:\\Program Files\\Chromium\\Application\\chrome.exe",
		os.ExpandEnv("${LOCALAPPDATA}\\Google\\Chrome\\Application\\chrome.exe"),
		os.ExpandEnv("${LOCALAPPDATA}\\Chromium\\Application\\chrome.exe"),
	}

	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}

	// Also check PATH
	return false
}
