package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCheckReflection(t *testing.T) {
	payload := `<script>alert(1)</script>`
	urlEncoded := url.QueryEscape(payload)

	cases := []struct {
		name string
		body string
		want bool
	}{
		{"exact reflection", fmt.Sprintf("hello %s bye", payload), true},
		{"html-encoded reflection", "hello &lt;script&gt;alert(1)&lt;/script&gt; bye", true},
		{"url-encoded reflection", fmt.Sprintf("hello %s bye", urlEncoded), true},
		// Fragment matches alone must NOT count — every page contains scripts/alert strings.
		{"fragment script tag only", "<p><script src=\"/app.js\"></script></p>", false},
		{"fragment alert keyword only", "window.alert('something unrelated')", false},
		{"no reflection", "<html><body>nothing here</body></html>", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkReflection(tc.body, payload); got != tc.want {
				t.Fatalf("checkReflection(%q, %q) = %v, want %v", tc.body, payload, got, tc.want)
			}
		})
	}
}

func TestTestReflectedRequiresLivePage(t *testing.T) {
	// A 404 error page that still echoes the URL/query is NOT a finding.
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "Not found: %s", r.URL.RawQuery)
	}))
	defer notFound.Close()

	// A live 200 HTML page that reflects the parameter IS a finding.
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<html><title>echo</title><body>%s</body></html>", r.URL.Query().Get("q"))
	}))
	defer live.Close()

	// A live 200 JSON API echoing the payload is NOT reflected XSS.
	jsonAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"echo": %q}`, r.URL.Query().Get("q"))
	}))
	defer jsonAPI.Close()

	checker := NewXSSChecker()

	if got := checker.TestReflected(context.Background(), notFound.URL+"/?q=x", []string{"q"}); len(got) != 0 {
		t.Fatalf("404 page produced %d findings, want 0: %+v", len(got), got)
	}
	if got := checker.TestReflected(context.Background(), jsonAPI.URL+"/?q=x", []string{"q"}); len(got) != 0 {
		t.Fatalf("JSON API produced %d findings, want 0: %+v", len(got), got)
	}
	if got := checker.TestReflected(context.Background(), live.URL+"/?q=x", []string{"q"}); len(got) != 1 {
		t.Fatalf("live HTML page produced %d findings, want 1: %+v", len(got), got)
	}
}

// TestTestReflectedPayloadClean keeps the dead-URL regression visible: a URL
// whose host refuses connections must never yield a finding.
func TestTestReflectedDeadHost(t *testing.T) {
	checker := NewXSSChecker()
	got := checker.TestReflected(context.Background(), "http://127.0.0.1:1/?q=x", []string{"q"})
	if len(got) != 0 {
		t.Fatalf("dead host produced %d findings, want 0: %+v", len(got), got)
	}
}

func TestTestReflectedPayloadInBody(t *testing.T) {
	// Prove the finding actually contains the payload (evidence sanity).
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("q"))
	}))
	defer live.Close()

	checker := NewXSSChecker()
	got := checker.TestReflected(context.Background(), live.URL+"/?q=x", []string{"q"})
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Evidence, "alert") {
		t.Fatalf("evidence does not mention payload: %q", got[0].Evidence)
	}
}
