package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/httpx"
	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// SubdomainCollector handles subdomain discovery from various sources.
type SubdomainCollector struct {
	client      *http.Client
	wordlist    []string
	apiKeys     map[string]string
	concurrency int
}

// NewSubdomainCollector creates a new subdomain collector.
func NewSubdomainCollector(apiKeys map[string]string, wordlist []string, concurrency int) *SubdomainCollector {
	return &SubdomainCollector{
		client:      httpx.NewClient(30 * time.Second),
		wordlist:    wordlist,
		apiKeys:     apiKeys,
		concurrency: concurrency,
	}
}

// CRTshResult represents a crt.sh API result.
type CRTshResult struct {
	Name string `json:"name_value"`
}

// DiscoverFromCRTsh discovers subdomains from crt.sh.
func (s *SubdomainCollector) DiscoverFromCRTsh(ctx context.Context, domain string) ([]string, error) {
	var allSubdomains []string
	seen := make(map[string]bool)
	mu := sync.Mutex{}

	apiURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating crt.sh request: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching crt.sh: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading crt.sh response: %w", err)
	}

	// Try parsing as structured JSON array
	var results []CRTshResult
	if err := json.Unmarshal(body, &results); err != nil {
		// Fallback: try generic parsing
		var altResults []map[string]interface{}
		if err2 := json.Unmarshal(body, &altResults); err2 != nil {
			return allSubdomains, nil
		}
		for _, item := range altResults {
			if nameVal, ok := item["name_value"]; ok {
				nameStr, ok := nameVal.(string)
				if ok {
					subs := strings.Split(nameStr, "\n")
					for _, sub := range subs {
						sub = strings.TrimSpace(strings.ToLower(sub))
						sub = cleanSubdomain(sub)
						if sub != "" && strings.HasSuffix(sub, "."+domain) && sub != domain {
							mu.Lock()
							if !seen[sub] {
								seen[sub] = true
								allSubdomains = append(allSubdomains, sub)
							}
							mu.Unlock()
						}
					}
				}
			}
		}
		return allSubdomains, nil
	}

	for _, result := range results {
		subs := strings.Split(result.Name, "\n")
		for _, sub := range subs {
			sub = strings.TrimSpace(strings.ToLower(sub))
			sub = cleanSubdomain(sub)
			if sub != "" && strings.HasSuffix(sub, "."+domain) && sub != domain {
				mu.Lock()
				if !seen[sub] {
					seen[sub] = true
					allSubdomains = append(allSubdomains, sub)
				}
				mu.Unlock()
			}
		}
	}

	return allSubdomains, nil
}

// DiscoverFromSecurityTrails discovers subdomains via SecurityTrails API.
func (s *SubdomainCollector) DiscoverFromSecurityTrails(ctx context.Context, domain string) ([]string, error) {
	apiKey := s.apiKeys["securitytrails"]
	if apiKey == "" {
		return nil, nil
	}

	apiURL := fmt.Sprintf("https://api.securitytrails.com/v1/domain/%s/subdomains", domain)
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating securitytrails request: %w", err)
	}
	req.Header.Set("APIKEY", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching securitytrails: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, nil
	}

	var result struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decoding securitytrails response: %w", err)
	}

	var subdomains []string
	for _, sub := range result.Subdomains {
		fullDomain := sub + "." + domain
		fullDomain = strings.TrimSpace(strings.ToLower(fullDomain))
		if fullDomain != domain {
			subdomains = append(subdomains, fullDomain)
		}
	}
	return subdomains, nil
}

// DiscoverFromShodan discovers subdomains via Shodan API.
func (s *SubdomainCollector) DiscoverFromShodan(ctx context.Context, domain string) ([]string, error) {
	apiKey := s.apiKeys["shodan"]
	if apiKey == "" {
		return nil, nil
	}

	apiURL := fmt.Sprintf("https://api.shodan.io/dns/domain/%s?key=%s", domain, apiKey)
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating shodan request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching shodan: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, nil
	}

	var result struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
		Tags       []string `json:"tags,omitempty"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decoding shodan response: %w", err)
	}

	var subdomains []string
	for _, sub := range result.Subdomains {
		fullDomain := sub + "." + domain
		fullDomain = strings.TrimSpace(strings.ToLower(fullDomain))
		if fullDomain != domain {
			subdomains = append(subdomains, fullDomain)
		}
	}
	return subdomains, nil
}

// DiscoverFromDNSBruteforce performs DNS brute-force subdomain discovery.
func (s *SubdomainCollector) DiscoverFromDNSBruteforce(ctx context.Context, domain string) ([]string, error) {
	if len(s.wordlist) == 0 {
		return nil, nil
	}

	var discovered []string
	seen := make(map[string]bool)
	mu := sync.Mutex{}
	sem := make(chan struct{}, s.concurrency)
	var wg sync.WaitGroup

	for _, word := range s.wordlist {
		word = strings.TrimSpace(word)
		if word == "" {
			continue
		}

		select {
		case <-ctx.Done():
			return discovered, ctx.Err()
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(sub string) {
			defer wg.Done()
			defer func() { <-sem }()

			fqdn := sub + "." + domain
			ips, err := net.LookupHost(fqdn)
			if err != nil || len(ips) == 0 {
				return
			}

			fqdn = strings.ToLower(fqdn)
			mu.Lock()
			if !seen[fqdn] {
				seen[fqdn] = true
				discovered = append(discovered, fqdn)
			}
			mu.Unlock()
		}(word)
	}
	wg.Wait()

	return discovered, nil
}

// DiscoverAll runs all enabled subdomain discovery sources concurrently.
func (s *SubdomainCollector) DiscoverAll(ctx context.Context, domain string, sources []string) ([]model.Subdomain, error) {
	var allSubdomains []string
	seen := make(map[string]bool)

	type sourceResult struct {
		name string
		subs []string
		err  error
	}

	var wg sync.WaitGroup
	results := make(chan sourceResult, len(sources))

	for _, source := range sources {
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			var subs []string
			var err error

			switch src {
			case "crtsh":
				subs, err = s.DiscoverFromCRTsh(ctx, domain)
			case "securitytrails":
				subs, err = s.DiscoverFromSecurityTrails(ctx, domain)
			case "bruteforce":
				subs, err = s.DiscoverFromDNSBruteforce(ctx, domain)
			default:
				return
			}

			results <- sourceResult{name: src, subs: subs, err: err}
		}(source)
	}

	wg.Wait()
	close(results)

	for r := range results {
		if r.err != nil {
			continue
		}
		for _, sub := range r.subs {
			if !seen[sub] {
				seen[sub] = true
				allSubdomains = append(allSubdomains, sub)
			}
		}
	}

	var subdomainModels []model.Subdomain
	for _, sub := range allSubdomains {
		subdomainModels = append(subdomainModels, model.Subdomain{
			FQDN:         sub,
			Source:       "discovery",
			Resolved:     false,
			DiscoveredAt: time.Now(),
		})
	}

	return subdomainModels, nil
}

// cleanSubdomain removes URL scheme, path, and wildcard prefixes.
func cleanSubdomain(sub string) string {
	sub = strings.TrimPrefix(sub, "*.")
	sub = strings.TrimPrefix(sub, "https://")
	sub = strings.TrimPrefix(sub, "http://")
	if idx := strings.Index(sub, "/"); idx > 0 {
		sub = sub[:idx]
	}
	return strings.TrimSpace(sub)
}

// DefaultSubdomainWordlist returns a list of common subdomains for brute-forcing.
func DefaultSubdomainWordlist() []string {
	return []string{
		"www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
		"smtp", "secure", "vpn", "admin", "ftp", "api", "dev", "test",
		"portal", "cdn", "m", "app", "beta", "shop", "support", "status",
		"docs", "help", "forum", "demo", "wiki", "news", "stage", "web",
		"dns1", "dns2", "www2", "www1", "mx", "pop3", "info", "en",
		"store", "img", "img1", "static", "assets", "media", "video",
		"email", "cloud", "dns", "proxy", "panel", "direct", "cp",
		"whm", "cpanel", "autodiscover", "owa", "exchange", "vps",
		"dev-api", "staging", "dashboard", "api-dev", "api-staging",
		"jenkins", "jira", "gitlab", "bitbucket", "svn", "gerrit",
		"confluence", "wiki", "git", "phpmyadmin", "pma", "mysql",
		"phpPgAdmin", "adminer", "redis", "memcached", "rabbitmq",
		"kibana", "grafana", "prometheus", "alertmanager", "influxdb",
		"consul", "nomad", "vault", "traefik", "kong", "apigee",
		"swagger", "api-docs", "api-documentation", "docs-api",
		"graphql", "graphiql", "playground", "sentry", "log",
		"logs", "logs-api", "analytics", "data", "metrics",
		"monitor", "monitoring", "health", "healthcheck", "ping",
		"liveness", "readiness", "config", "configuration",
		"admin-console", "console", "management", "manage",
		"auth", "login", "signin", "logout", "signup", "register",
		"oauth", "oauth2", "saml", "sso", "identity", "account",
		"accounts", "user", "users", "profile", "profiles",
		"payment", "payments", "checkout", "cart", "billing",
		"invoice", "invoices", "order", "orders", "receipt",
		"chat", "notification", "notifications", "message",
		"messages", "feed", "activity", "events", "webhook",
		"webhooks", "callback", "callbacks", "service",
		"services", "search", "discovery", "register",
		"upload", "uploads", "download", "downloads", "file",
		"files", "img", "image", "images", "photo", "photos",
		"video", "videos", "media", "asset", "assets",
		"static1", "static2", "static3", "cdn1", "cdn2",
		"mobile", "mobi", "wap", "m-site", "mobile-api",
		"test-api", "dev-api", "qa", "qa-api", "uat",
		"preprod", "pre-prod", "prod", "production",
		"dr", "backup", "backups", "snapshot", "snapshots",
		"recovery", "disaster-recovery", "mirror", "mirrors",
		"cache", "caching", "session", "sessions", "shared",
		"partner", "partners", "vendor", "vendors", "supplier",
		"reseller", "resellers", "affiliate", "affiliates",
		"legal", "privacy", "terms", "security", "trust",
		"bugbounty", "hackerone", "responsible-disclosure",
		".env", ".git", ".svn", ".hg", ".idea", ".vscode",
		"backup", "db", "database", "sql", "mysql", "pgsql",
		"mongo", "mongodb", "couchdb", "cassandra", "elastic",
		"elasticsearch", "solr", "redis", "rabbitmq", "kafka",
		"zookeeper", "etcd", "coredns", "istio", "linkerd",
		"envoy", "haproxy", "nginx", "apache", "tomcat",
		"wildfly", "jboss", "jetty", "glassfish", "weblogic",
		"websphere", "iis", "node", "nodejs", "react", "angular",
		"vue", "next", "nuxt", "gatsby", "docusaurus",
	}
}

