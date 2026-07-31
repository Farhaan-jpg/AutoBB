package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/collector"
	"github.com/Farhaan-jpg/autobb/pkg/httpx"
)

// DirResult represents a discovered directory or file.
type DirResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Size       int64  `json:"size"`
	Title      string `json:"title,omitempty"`
}

// DirectoryBruteforcer performs directory and file brute-forcing.
type DirectoryBruteforcer struct {
	client      *http.Client
	concurrency int
	wordlist    []string
	extensions  []string
	interesting []int
	exclude     []int
	maxResults  int
}

// NewDirectoryBruteforcer creates a new directory brute-forcer.
func NewDirectoryBruteforcer(wordlist []string, extensions []string,
	interestingCodes, excludeStatus []int, concurrency, maxResults int, timeout time.Duration) *DirectoryBruteforcer {

	return &DirectoryBruteforcer{
		client: httpx.NewClientWithRedirect(timeout, func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		}),
		concurrency: concurrency,
		wordlist:    wordlist,
		extensions:  extensions,
		interesting: interestingCodes,
		exclude:     excludeStatus,
		maxResults:  maxResults,
	}
}

// Scan performs directory brute-forcing on a base URL.
func (d *DirectoryBruteforcer) Scan(ctx context.Context, baseURL string) ([]DirResult, error) {
	baseURL = addTrailingSlash(baseURL)
	results := make([]DirResult, 0, d.maxResults)
	mu := sync.Mutex{}
	sem := make(chan struct{}, d.concurrency)
	var wg sync.WaitGroup

	// Build wordlist with extensions
	var paths []string
	for _, word := range d.wordlist {
		word = cleanWord(word)
		if word == "" {
			continue
		}
		paths = append(paths, word)
		for _, ext := range d.extensions {
			paths = append(paths, word+ext)
		}
	}

	// Limit total paths to scan
	if len(paths) > d.maxResults*10 {
		paths = paths[:d.maxResults*10]
	}

	for _, path := range paths {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()

			urlStr := baseURL + p
			result := d.testURL(ctx, urlStr)
			if result != nil {
				mu.Lock()
				if len(results) < d.maxResults {
					results = append(results, *result)
				}
				mu.Unlock()
			}
		}(path)
	}

	wg.Wait()

	// Sort by status code
	sortResults(results)
	return results, nil
}

// testURL tests a single URL path.
func (d *DirectoryBruteforcer) testURL(ctx context.Context, urlStr string) *DirResult {
	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", collector.GetRandomUserAgent())

	resp, err := d.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// Check if status is interesting
	for _, exclude := range d.exclude {
		if resp.StatusCode == exclude {
			return nil
		}
	}

	isInteresting := false
	for _, code := range d.interesting {
		if resp.StatusCode == code {
			isInteresting = true
			break
		}
	}

	// Also include 200-399 range if not excluded
	if !isInteresting && resp.StatusCode >= 200 && resp.StatusCode < 400 {
		isInteresting = true
	}

	if !isInteresting {
		return nil
	}

	// Drain the response body
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	return &DirResult{
		URL:        urlStr,
		StatusCode: resp.StatusCode,
		Size:       resp.ContentLength,
	}
}

// DefaultDirWordlist returns a default directory wordlist.
func DefaultDirWordlist() []string {
	return []string{
		"admin", "administrator", "api", "backup", "backups", "bak",
		"config", "configuration", "conf", "data", "db", "debug",
		"dev", "development", "docker", "dump", "env", "error",
		"errors", "etc", "files", "git", "graphql", "health",
		"home", "html", "images", "img", "include", "includes",
		"info", "js", "json", "lib", "library", "log", "login",
		"logs", "mail", "manage", "management", "metrics", "mobile",
		"new", "old", "panel", "passwd", "password", "phpmyadmin",
		"private", "public", "rest", "s3", "secret", "secure",
		"security", "server", "service", "services", "session",
		"setup", "sql", "src", "ssh", "ssl", "staff", "stage",
		"staging", "static", "status", "storage", "store", "svn",
		"swagger", "test", "tmp", "trash", "upload", "uploads",
		"user", "users", "vendor", "version", "web", "webapp",
		"webroot", "www", "wwwroot", "xml", "api/v1", "api/v2",
		"api/v3", "graphiql", "playground", "docs", "documentation",
		"react", "app", "assets", "dist", "build", "public",
		"robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
		".well-known", "security.txt", ".git/config", ".env",
		".gitignore", "Dockerfile", "docker-compose.yml",
		"package.json", "composer.json", "Gemfile", "Gemfile.lock",
		"yarn.lock", "package-lock.json", "webpack.config.js",
		"nginx.conf", ".htaccess", ".htpasswd", "wp-admin",
		"wp-content", "wp-includes", "wp-config.php", "install",
		"readme.html", "license.txt",
	}
}

func addTrailingSlash(urlStr string) string {
	if urlStr[len(urlStr)-1] != '/' {
		return urlStr + "/"
	}
	return urlStr
}

func cleanWord(w string) string {
	cleaned := ""
	for _, c := range []byte(w) {
		if c == '/' || c == '\\' {
			continue
		}
		cleaned += string(c)
	}
	return cleaned
}

func sortResults(results []DirResult) {
	// Simple sort by status code (200s first, then 300s, then 400s)
	codes := make(map[int][]DirResult)
	for _, r := range results {
		codes[r.StatusCode] = append(codes[r.StatusCode], r)
	}

	sorted := make([]DirResult, 0, len(results))
	for code := 200; code < 600; code++ {
		sorted = append(sorted, codes[code]...)
	}
	copy(results, sorted)
}

