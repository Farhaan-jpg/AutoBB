// Package httpx provides the shared HTTP client used across AutoBB. Every
// package builds its client through httpx.NewClient / httpx.NewClientWithRedirect
// so that headers configured once at startup (SetHeaders) are injected into all
// outbound requests — e.g. a bug bounty program's required X-Correlation-Id.
package httpx

import (
	"net/http"
	"sync"
	"time"
)

// headers are the extra headers injected into every request. Guarded by mu
// because SetHeaders runs at startup while workers read it concurrently.
var (
	mu      sync.RWMutex
	headers = map[string]string{}
)

// SetHeaders installs the custom headers to add to every request. Empty map
// disables injection. It is meant to be called once at startup, before any
// requests are made.
func SetHeaders(h map[string]string) {
	mu.Lock()
	defer mu.Unlock()
	headers = make(map[string]string, len(h))
	for k, v := range h {
		headers[k] = v
	}
}

// headerTransport injects the configured headers into each outgoing request.
type headerTransport struct {
	base http.RoundTripper
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	mu.RLock()
	extra := headers
	if len(extra) == 0 {
		mu.RUnlock()
		return t.base.RoundTrip(req)
	}
	// Snapshot the map so the lock can be released before RoundTrip.
	extra = clone(extra)
	mu.RUnlock()

	// Clone the request rather than mutating the caller's, honoring the
	// RoundTripper contract (the request must stay reusable).
	r := req.Clone(req.Context())
	for k, v := range extra {
		r.Header.Set(k, v)
	}
	return t.base.RoundTrip(r)
}

func clone(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// NewClient returns an *http.Client that injects the headers configured with
// SetHeaders. It wraps http.DefaultTransport (connection pooling, proxy support,
// HTTP/2) and applies the given total timeout.
func NewClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &headerTransport{base: http.DefaultTransport},
	}
}

// NewClientWithRedirect is NewClient with a custom redirect policy, for
// callers that need to cap redirects or stop following them entirely.
func NewClientWithRedirect(timeout time.Duration, check func(req *http.Request, via []*http.Request) error) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     &headerTransport{base: http.DefaultTransport},
		CheckRedirect: check,
	}
}
