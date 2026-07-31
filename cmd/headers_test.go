package cmd

import "testing"

func TestParseHeaders(t *testing.T) {
	got := parseHeaders([]string{
		"X-Correlation-Id: your_handle",
		"X-API-Key: secret123",
		"  X-Spaced :  padded value  ",
	})
	want := map[string]string{
		"X-Correlation-Id": "your_handle",
		"X-API-Key":        "secret123",
		"X-Spaced":         "padded value",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("parseHeaders()[%q] = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("expected %d headers, got %d: %v", len(want), len(got), got)
	}
}

func TestParseHeadersSkipsInvalid(t *testing.T) {
	got := parseHeaders([]string{
		"",            // empty
		"MissingColon", // no colon
		": nope",       // empty name
		"  : nope2",    // whitespace-only name
	})
	if len(got) != 0 {
		t.Errorf("expected no headers, got %v", got)
	}
}

func TestSplitHeader(t *testing.T) {
	tests := []struct {
		in       string
		name     string
		value    string
		ok       bool
	}{
		{"X-Correlation-Id: handle", "X-Correlation-Id", "handle", true},
		{"X: a:b", "X", "a:b", true}, // value may itself contain a colon
		{"nocolon", "", "", false},
		{": x", "", "", false},
	}
	for _, tt := range tests {
		name, value, ok := splitHeader(tt.in)
		if ok != tt.ok || name != tt.name || value != tt.value {
			t.Errorf("splitHeader(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tt.in, name, value, ok, tt.name, tt.value, tt.ok)
		}
	}
}
