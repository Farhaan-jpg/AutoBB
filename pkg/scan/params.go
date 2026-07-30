package scan

import (
	"net/url"
	"strings"
)

// ParamDiscoverer discovers URL parameters.
type ParamDiscoverer struct{}

// NewParamDiscoverer creates a new parameter discoverer.
func NewParamDiscoverer() *ParamDiscoverer {
	return &ParamDiscoverer{}
}

// DiscoveredParam holds information about a discovered parameter.
type DiscoveredParam struct {
	URL      string
	Params   []string
	Method   string
}

// CommonParams returns a list of commonly tested URL parameters.
func CommonParams() []string {
	return []string{
		"id", "page", "search", "q", "query", "s", "term", "keyword",
		"category", "tag", "type", "sort", "order", "dir", "limit",
		"offset", "page_size", "count", "start", "end", "from", "to",
		"date", "before", "after", "since", "until", "timestamp",
		"user", "username", "login", "email", "password", "pass",
		"token", "secret", "key", "api_key", "apikey", "access_token",
		"auth", "authorization", "session", "sid", "cookie",
		"redirect", "url", "link", "path", "return", "return_to",
		"next", "goto", "target", "destination", "continue",
		"file", "filename", "document", "download", "upload",
		"image", "img", "avatar", "photo", "icon",
		"lang", "language", "locale", "country", "region",
		"callback", "format", "response", "output", "view",
		"debug", "test", "env", "environment", "config",
		"action", "method", "mode", "module", "controller",
		"r", "route", "_method", "do", "exec", "command",
		"data", "json", "xml", "raw", "body", "payload",
		"name", "title", "slug", "permalink", "ref",
		"source", "medium", "campaign", "content", "term",
		"admin", "manage", "setting", "setting_id",
		"uid", "gid", "pid", "post_id", "user_id",
		"article_id", "product_id", "order_id", "group_id",
		"role", "permission", "level", "access",
		"tab", "section", "panel", "widget",
		"version", "v", "rev", "revision",
		"hash", "checksum", "signature", "hmac",
		"nonce", "state", "scope", "response_type", "grant_type",
		"client_id", "client_secret", "redirect_uri",
	}
}

// DiscoverFromURL extracts parameters from an existing URL.
func (d *ParamDiscoverer) DiscoverFromURL(rawURL string) *DiscoveredParam {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}

	queryParams := parsed.Query()
	if len(queryParams) == 0 {
		return nil
	}

	var params []string
	for k := range queryParams {
		params = append(params, k)
	}

	return &DiscoveredParam{
		URL:    rawURL,
		Params: params,
		Method: "URL",
	}
}

// GenerateTestURLs generates test URLs with common parameters.
// This is useful for fuzzing endpoints that might accept parameters.
func (d *ParamDiscoverer) GenerateTestURLs(baseURL string) []string {
	var testURLs []string
	base := strings.TrimRight(baseURL, "?&")

	for _, param := range CommonParams() {
		testURLs = append(testURLs, base+"?"+param+"=1")
	}

	return testURLs
}

// ExtractParamsFromBody extracts parameter-like strings from a request body.
func ExtractParamsFromBody(body string) []string {
	var params []string
	seen := make(map[string]bool)

	// Look for JSON-like key patterns
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, ":") {
			parts := strings.SplitN(line, ":", 2)
			key := strings.Trim(strings.TrimSpace(parts[0]), "\"' `")
			if len(key) > 1 && len(key) < 50 && !seen[key] {
				seen[key] = true
				if !strings.HasPrefix(key, "@") && !strings.HasPrefix(key, "#") {
					params = append(params, key)
				}
			}
		}
	}

	return params
}

// AnalyzeForIDORParams checks if a parameter looks like an IDOR candidate.
func AnalyzeForIDORParams(params []string) []string {
	var idorCandidates []string
	idorPatterns := []string{"id", "uid", "user_id", "account_id", "profile_id",
		"customer_id", "order_id", "payment_id", "invoice_id", "doc_id",
		"document_id", "file_id", "attachment_id", "pid", "gid",
		"group_id", "role_id", "permission_id", "product_id", "sku",
	}

	for _, param := range params {
		lower := strings.ToLower(param)
		for _, pattern := range idorPatterns {
			if lower == pattern || strings.Contains(lower, pattern) {
				idorCandidates = append(idorCandidates, param)
				break
			}
		}
	}
	return idorCandidates
}
