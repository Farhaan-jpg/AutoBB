package cmd

import (
	"reflect"
	"testing"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

func TestProbeDomainsIncludesBase(t *testing.T) {
	subs := []model.Subdomain{
		{FQDN: "a.example.com"},
		{FQDN: "b.example.com."}, // trailing dot
	}
	got := probeDomains(subs, "example.com")
	want := []string{"a.example.com", "b.example.com", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probeDomains = %v, want %v", got, want)
	}
}

func TestProbeDomainsBaseWhenNothingResolved(t *testing.T) {
	// The bug: a target whose DNS enumeration resolves nothing produced an
	// empty probe list, so the target itself was never probed.
	got := probeDomains(nil, "example.com")
	want := []string{"example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probeDomains(nil, base) = %v, want %v", got, want)
	}
}

func TestProbeDomainsDedup(t *testing.T) {
	subs := []model.Subdomain{
		{FQDN: "example.com"},
		{FQDN: "EXAMPLE.com"},
	}
	got := probeDomains(subs, "example.com")
	if len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("probeDomains did not dedup base against subdomains: %v", got)
	}
}

