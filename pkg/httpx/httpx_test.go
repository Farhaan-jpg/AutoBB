package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestHeaderInjection verifies that headers set via SetHeaders appear on every
// outgoing request made through a client built by NewClient.
func TestHeaderInjection(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = map[string]string{
			"X-Correlation-Id": r.Header.Get("X-Correlation-Id"),
			"X-Test-Header":    r.Header.Get("X-Test-Header"),
			"User-Agent":       r.Header.Get("User-Agent"),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	SetHeaders(map[string]string{
		"X-Correlation-Id": "your_handle",
		"X-Test-Header":    "abc123",
	})
	defer SetHeaders(nil)

	client := NewClient(10 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
	if got["X-Correlation-Id"] != "your_handle" {
		t.Errorf("X-Correlation-Id = %q, want %q", got["X-Correlation-Id"], "your_handle")
	}
	if got["X-Test-Header"] != "abc123" {
		t.Errorf("X-Test-Header = %q, want %q", got["X-Test-Header"], "abc123")
	}
}

// TestNoHeadersNoInjection verifies a request still works when no headers are
// configured (the default state).
func TestNoHeadersNoInjection(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Correlation-Id")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	SetHeaders(nil)

	client := NewClient(10 * time.Second)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()

	if got != "" {
		t.Errorf("X-Correlation-Id = %q, want empty when no headers configured", got)
	}
}

// TestHeadersFollowRedirects ensures injected headers survive redirects made
// by the default client policy (headers are applied per-request by the
// transport, so the redirected hop should carry them too).
func TestHeadersFollowRedirects(t *testing.T) {
	var targetGot string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		targetGot = r.Header.Get("X-Correlation-Id")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	SetHeaders(map[string]string{"X-Correlation-Id": "redirect-hop"})
	defer SetHeaders(nil)

	client := NewClient(10 * time.Second)
	resp, err := client.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()

	if targetGot != "redirect-hop" {
		t.Errorf("header on redirected request = %q, want %q", targetGot, "redirect-hop")
	}
}
