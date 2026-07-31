package cmd

import (
	"net/url"
	"strings"

	"github.com/Farhaan-jpg/autobb/pkg/config"
	"github.com/Farhaan-jpg/autobb/pkg/model"
	"github.com/Farhaan-jpg/autobb/pkg/target"
)

// makeScopeChecker builds a scope checker from the config. It returns nil when
// scope enforcement is disabled (target.in_scope_only: false), which preserves
// the tool's original unrestricted behavior. When enabled, the allowed set is
// scope.include if non-empty, otherwise the configured target domains; the
// scope.exclude list is always applied on top.
func makeScopeChecker(cfg *config.Config) *target.ScopeChecker {
	if cfg == nil || !cfg.Target.InScopeOnly {
		return nil
	}
	include := cfg.Scope.Include
	if len(include) == 0 {
		include = cfg.Target.Domains
	}
	return target.NewScopeChecker(include, cfg.Scope.Exclude)
}

// probeDomains returns the hostnames to HTTP-probe: every resolved subdomain
// plus the base target domain itself (deduplicated, trailing dots stripped).
// Without the base domain, a single-host target whose DNS enumeration finds
// nothing — a real case with 0 of 2000 subdomains resolving — would never be
// probed, leaving vuln testing with zero live endpoints to work from.
func probeDomains(resolvedSubs []model.Subdomain, base string) []string {
	seen := make(map[string]bool, len(resolvedSubs)+1)
	domains := make([]string, 0, len(resolvedSubs)+1)
	for _, s := range resolvedSubs {
		fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.FQDN)), ".")
		if fqdn == "" || seen[fqdn] {
			continue
		}
		seen[fqdn] = true
		domains = append(domains, fqdn)
	}
	base = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(base), "."))
	if base != "" && !seen[base] {
		seen[base] = true
		domains = append(domains, base)
	}
	return domains
}

// hostOf extracts the hostname from a raw URL, or "" if it can't be parsed.
func hostOf(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// filterSubdomains drops any subdomains whose FQDN is outside the allowed
// scope, warning about each one so automated runs stay transparent.
func filterSubdomains(log Logger, checker *target.ScopeChecker, subs []model.Subdomain) []model.Subdomain {
	if checker == nil {
		return subs
	}
	var filtered []model.Subdomain
	for _, s := range subs {
		if checker.IsAllowed(s.FQDN) {
			filtered = append(filtered, s)
		} else {
			log.Warn("skipping out-of-scope host: %s", s.FQDN)
		}
	}
	return filtered
}

// filterEndpoints drops any endpoints whose host is outside the allowed scope.
func filterEndpoints(log Logger, checker *target.ScopeChecker, eps []model.Endpoint) []model.Endpoint {
	if checker == nil {
		return eps
	}
	var filtered []model.Endpoint
	for _, ep := range eps {
		host := hostOf(ep.URL)
		if host != "" && checker.IsAllowed(host) {
			filtered = append(filtered, ep)
		} else {
			log.Warn("skipping out-of-scope host: %s", ep.URL)
		}
	}
	return filtered
}

// filterURLs drops any URLs whose host is outside the allowed scope.
func filterURLs(log Logger, checker *target.ScopeChecker, urls []string) []string {
	if checker == nil {
		return urls
	}
	var filtered []string
	for _, u := range urls {
		host := hostOf(u)
		if host != "" && checker.IsAllowed(host) {
			filtered = append(filtered, u)
		} else {
			log.Warn("skipping out-of-scope URL: %s", u)
		}
	}
	return filtered
}

