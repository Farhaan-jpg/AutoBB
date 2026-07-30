package target

import (
	"fmt"
	"regexp"
	"strings"
)

// Target represents a scope-validated target.
type Target struct {
	Domain     string
	RootDomain string
	Wildcard   bool
}

// New creates a new Target from a domain string.
func New(domain string) *Target {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "*.")
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.Split(domain, "/")[0]
	domain = strings.Split(domain, ":")[0]

	root := extractRootDomain(domain)

	return &Target{
		Domain:     domain,
		RootDomain: root,
	}
}

// MatchesScope checks if a domain is within the target's scope.
func (t *Target) MatchesScope(domain string) bool {
	domain = strings.TrimSpace(strings.ToLower(domain))
	return strings.HasSuffix(domain, "."+t.Domain) || domain == t.Domain
}

// String returns the string representation.
func (t *Target) String() string {
	return t.Domain
}

// IsSubdomain checks if a domain is a subdomain of the target.
func (t *Target) IsSubdomain(domain string) bool {
	domain = strings.TrimSpace(strings.ToLower(domain))
	return domain != t.Domain && strings.HasSuffix(domain, "."+t.Domain)
}

// extractRootDomain extracts the root domain (TLD+1).
func extractRootDomain(domain string) string {
	// Handle common multi-part TLDs
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return domain
	}

	// Check for known multi-part TLDs
	knownTwoPartTLDs := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.br": true, "org.br": true,
		"co.nz": true, "net.nz": true, "org.nz": true,
		"co.in": true, "net.in": true, "org.in": true,
	}

	if len(parts) >= 3 {
		lastTwo := strings.Join(parts[len(parts)-2:], ".")
		if knownTwoPartTLDs[lastTwo] {
			if len(parts) >= 3 {
				return strings.Join(parts[len(parts)-3:], ".")
			}
		}
	}

	// Default: last two parts are the root domain
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return domain
}

// IsValidDomain checks basic domain format validity.
func IsValidDomain(domain string) bool {
	re := regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	return re.MatchString(domain)
}

// ParseTargets parses a comma-separated list of target domains.
func ParseTargets(input string) []*Target {
	domains := strings.Split(input, ",")
	var targets []*Target
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d != "" && IsValidDomain(d) {
			targets = append(targets, New(d))
		}
	}
	return targets
}

// ScopeChecker validates domains against a scope definition.
type ScopeChecker struct {
	Included []string
	Excluded []string
}

// NewScopeChecker creates a new scope checker.
func NewScopeChecker(included, excluded []string) *ScopeChecker {
	for i := range included {
		included[i] = strings.TrimPrefix(strings.ToLower(included[i]), "*.")
	}
	for i := range excluded {
		excluded[i] = strings.TrimPrefix(strings.ToLower(excluded[i]), "*.")
	}
	return &ScopeChecker{
		Included: included,
		Excluded: excluded,
	}
}

// IsAllowed checks if a domain is in-scope and not excluded.
func (s *ScopeChecker) IsAllowed(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))

	// Check exclusion first
	for _, excl := range s.Excluded {
		if domain == excl || strings.HasSuffix(domain, "."+excl) {
			return false
		}
	}

	// If no included specified, allow all
	if len(s.Included) == 0 {
		return true
	}

	// Check inclusion
	for _, incl := range s.Included {
		if domain == incl || strings.HasSuffix(domain, "."+incl) {
			return true
		}
	}

	return false
}

// ValidateDomainList validates and deduplicates a list of domains.
func ValidateDomainList(domains []string) ([]string, error) {
	seen := make(map[string]bool)
	var valid []string
	for _, d := range domains {
		d = strings.TrimSpace(strings.ToLower(d))
		if d == "" {
			continue
		}
		if !IsValidDomain(d) {
			return nil, fmt.Errorf("invalid domain: %s", d)
		}
		if !seen[d] {
			seen[d] = true
			valid = append(valid, d)
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("no valid domains provided")
	}
	return valid, nil
}
