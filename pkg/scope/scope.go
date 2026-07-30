package scope

import (
	"strings"
)

// Manager handles scope validation for targets and domains.
type Manager struct {
	AllowedDomains  []string
	ExcludedDomains []string
	RootOnly        bool
}

// New creates a new scope Manager.
func New(allowed, excluded []string, rootOnly bool) *Manager {
	normalize := func(domains []string) []string {
		out := make([]string, len(domains))
		for i, d := range domains {
			out[i] = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*.")
		}
		return out
	}
	return &Manager{
		AllowedDomains:  normalize(allowed),
		ExcludedDomains: normalize(excluded),
		RootOnly:        rootOnly,
	}
}

// IsAllowed checks if a domain is within scope.
func (m *Manager) IsAllowed(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}

	// Check exclusions first
	for _, excl := range m.ExcludedDomains {
		if domain == excl || strings.HasSuffix(domain, "."+excl) {
			return false
		}
	}

	// If no allow list, everything not excluded is allowed
	if len(m.AllowedDomains) == 0 {
		return true
	}

	// Check against allowed domains
	for _, allowed := range m.AllowedDomains {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}

	return false
}

// IsRootDomain checks if a domain is exactly a root-level allowed domain.
func (m *Manager) IsRootDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, allowed := range m.AllowedDomains {
		if domain == allowed {
			return true
		}
	}
	return false
}

// FilterInScope filters a list of domains to only in-scope ones.
func (m *Manager) FilterInScope(domains []string) []string {
	var filtered []string
	for _, d := range domains {
		if m.IsAllowed(d) {
			filtered = append(filtered, d)
		}
	}
	return filtered
}

// FilterOutOfScope filters out any out-of-scope domains.
func (m *Manager) FilterOutOfScope(domains []string) []string {
	var filtered []string
	for _, d := range domains {
		if !m.IsAllowed(d) {
			filtered = append(filtered, d)
		}
	}
	return filtered
}

// WildcardMatches checks if a domain matches a wildcard pattern like *.example.com.
func WildcardMatches(pattern, domain string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	domain = strings.ToLower(strings.TrimSpace(domain))

	if !strings.HasPrefix(pattern, "*.") {
		return pattern == domain
	}

	suffix := pattern[1:] // remove *
	return strings.HasSuffix(domain, suffix)
}
