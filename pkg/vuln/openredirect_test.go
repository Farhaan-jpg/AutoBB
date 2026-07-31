package vuln

import "testing"

func TestIsRedirectingToExternal(t *testing.T) {
	const reqHost = "app.example.com"

	cases := []struct {
		name     string
		location string
		payload  string
		want     bool
	}{
		{
			name:     "off-host with reflected payload",
			location: "https://evil.com/?next=1",
			payload:  "https://evil.com",
			want:     true,
		},
		{
			name:     "off-host protocol-relative",
			location: "https://evil.com/path",
			payload:  "//evil.com",
			want:     true,
		},
		{
			name:     "same-host scheme upgrade",
			location: "https://app.example.com/?next=//evil.com",
			payload:  "//evil.com",
			want:     false,
		},
		{
			name:     "same-host path redirect",
			location: "/login",
			payload:  "https://evil.com",
			want:     false,
		},
		{
			name:     "same-host full URL with payload in query",
			location: "https://app.example.com/redirect?site=https://evil.com",
			payload:  "https://evil.com",
			want:     false,
		},
		{
			name:     "empty location",
			location: "",
			payload:  "https://evil.com",
			want:     false,
		},
		{
			name:     "off-host with URL-encoded payload",
			location: "https://evil.com/%3Cscript%3E",
			payload:  "<script>",
			want:     false, // payload not reflected, unrelated external redirect
		},
		{
			name:     "case-insensitive host comparison",
			location: "https://APP.EXAMPLE.COM/",
			payload:  "https://evil.com",
			want:     false,
		},
		{
			name:     "off-host no payload reflection",
			location: "https://attacker.example.net/",
			payload:  "https://evil.com",
			want:     false, // redirect goes elsewhere but payload never appeared
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRedirectingToExternal(tc.location, reqHost, tc.payload); got != tc.want {
				t.Fatalf("isRedirectingToExternal(%q, %q, %q) = %v, want %v",
					tc.location, reqHost, tc.payload, got, tc.want)
			}
		})
	}
}
