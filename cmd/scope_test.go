package cmd

import (
	"testing"

	"github.com/Farhaan-jpg/autobb/pkg/config"
	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// quietLogger suppresses the warn lines the filters emit for dropped hosts.
func quietLogger() Logger { return Logger{Quiet: true} }

func TestMakeScopeCheckerDisabled(t *testing.T) {
	cfg := config.DefaultConfig()
	if sc := makeScopeChecker(cfg); sc != nil {
		t.Fatalf("expected nil scope checker when in_scope_only is false, got %v", sc)
	}
}

func TestMakeScopeCheckerUsesInclude(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Target.InScopeOnly = true
	cfg.Scope.Include = []string{"example.com"}

	sc := makeScopeChecker(cfg)
	if sc == nil {
		t.Fatal("expected non-nil scope checker")
	}
	if !sc.IsAllowed("api.example.com") {
		t.Error("expected api.example.com to be allowed")
	}
	if sc.IsAllowed("example.mx") {
		t.Error("did not expect example.mx to be allowed")
	}
}

func TestMakeScopeCheckerDefaultsToTargetDomains(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Target.InScopeOnly = true
	cfg.Target.Domains = []string{"example.com"}

	sc := makeScopeChecker(cfg)
	if sc == nil {
		t.Fatal("expected non-nil scope checker")
	}
	if !sc.IsAllowed("www.example.com") {
		t.Error("expected www.example.com to be allowed via target domain default")
	}
	if sc.IsAllowed("example.net") {
		t.Error("did not expect example.net to be allowed")
	}
}

func TestMakeScopeCheckerExcludeWins(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Target.InScopeOnly = true
	cfg.Scope.Include = []string{"example.com"}
	cfg.Scope.Exclude = []string{"evil.example.com"}

	sc := makeScopeChecker(cfg)
	if sc == nil {
		t.Fatal("expected non-nil scope checker")
	}
	if sc.IsAllowed("evil.example.com") {
		t.Error("expected evil.example.com to be excluded")
	}
	if !sc.IsAllowed("good.example.com") {
		t.Error("expected good.example.com to be allowed")
	}
}

func TestHostOf(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"https://api.example.com/x", "api.example.com"},
		{"http://example.com", "example.com"},
		{"", ""},
		{"not a url", ""},
	}
	for _, tt := range tests {
		if got := hostOf(tt.raw); got != tt.want {
			t.Errorf("hostOf(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestFilterSubdomains(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Target.InScopeOnly = true
	cfg.Scope.Include = []string{"example.com"}
	cfg.Scope.Exclude = []string{"evil.example.com"}
	sc := makeScopeChecker(cfg)

	subs := []model.Subdomain{
		{FQDN: "www.example.com"},
		{FQDN: "api.example.com"},
		{FQDN: "evil.example.com"},
		{FQDN: "other.com"},
	}
	got := filterSubdomains(quietLogger(), sc, subs)
	if len(got) != 2 {
		t.Fatalf("expected 2 subdomains, got %d: %v", len(got), got)
	}
	if got[0].FQDN != "www.example.com" || got[1].FQDN != "api.example.com" {
		t.Errorf("unexpected kept subdomains: %v", got)
	}
}

func TestFilterSubdomainsNoChecker(t *testing.T) {
	subs := []model.Subdomain{{FQDN: "anything.com"}}
	got := filterSubdomains(quietLogger(), nil, subs)
	if len(got) != 1 {
		t.Fatalf("expected no filtering without checker, got %d", len(got))
	}
}

func TestFilterEndpoints(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Target.InScopeOnly = true
	cfg.Scope.Include = []string{"example.com"}
	cfg.Scope.Exclude = []string{"evil.example.com"}
	sc := makeScopeChecker(cfg)

	eps := []model.Endpoint{
		{URL: "https://www.example.com/"},
		{URL: "https://evil.example.com/"},
		{URL: "https://other.com/"},
	}
	got := filterEndpoints(quietLogger(), sc, eps)
	if len(got) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(got))
	}
	if got[0].URL != "https://www.example.com/" {
		t.Errorf("unexpected kept endpoint: %q", got[0].URL)
	}
}

func TestFilterURLs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Target.InScopeOnly = true
	cfg.Scope.Include = []string{"example.com"}
	cfg.Scope.Exclude = []string{"evil.example.com"}
	sc := makeScopeChecker(cfg)

	urls := []string{
		"https://www.example.com/path?a=1",
		"https://evil.example.com/",
		"https://other.net/",
	}
	got := filterURLs(quietLogger(), sc, urls)
	if len(got) != 1 {
		t.Fatalf("expected 1 URL, got %d: %v", len(got), got)
	}
	if got[0] != "https://www.example.com/path?a=1" {
		t.Errorf("unexpected kept URL: %q", got[0])
	}
}

