package recon

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// DNSEntry represents a single DNS resolution record.
type DNSEntry struct {
	Type  string
	Value string
	TTL   time.Duration
}

// DNSEnumerator handles DNS record enumeration.
type DNSEnumerator struct {
	concurrency int
	resolver    *net.Resolver
}

// NewDNSEnumerator creates a new DNS enumerator.
func NewDNSEnumerator(concurrency int) *DNSEnumerator {
	return &DNSEnumerator{
		concurrency: concurrency,
		resolver: net.DefaultResolver,
	}
}

// Enumerate performs full DNS enumeration for a list of domains.
func (d *DNSEnumerator) Enumerate(ctx context.Context, domains []string) ([]model.Subdomain, error) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, d.concurrency)
	mu := sync.Mutex{}

	var results []model.Subdomain

	for _, domain := range domains {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(dmn string) {
			defer wg.Done()
			defer func() { <-sem }()

			sub := model.Subdomain{
				FQDN:         strings.ToLower(dmn),
				Resolved:     false,
				DiscoveredAt: time.Now(),
			}

			// Resolve A records
			ips, err := d.resolver.LookupHost(ctx, dmn)
			if err == nil && len(ips) > 0 {
				sub.Resolved = true
				for _, ip := range ips {
					sub.Records = append(sub.Records, model.DNSRecord{
						Type:  "A",
						Value: ip,
					})
				}
			}

			// CNAME record
			cname, err := d.resolver.LookupCNAME(ctx, dmn)
			if err == nil && cname != "" && cname != dmn+"." {
				sub.Records = append(sub.Records, model.DNSRecord{
					Type:  "CNAME",
					Value: strings.TrimSuffix(cname, "."),
				})
			}

			// MX records
			mxRecords, err := d.resolver.LookupMX(ctx, dmn)
			if err == nil {
				for _, mx := range mxRecords {
					sub.Records = append(sub.Records, model.DNSRecord{
						Type:  "MX",
						Value: strings.TrimSuffix(mx.Host, "."),
					})
				}
			}

			// NS records
			nsRecords, err := d.resolver.LookupNS(ctx, dmn)
			if err == nil {
				for _, ns := range nsRecords {
					sub.Records = append(sub.Records, model.DNSRecord{
						Type:  "NS",
						Value: strings.TrimSuffix(ns.Host, "."),
					})
				}
			}

			// TXT records (common security/misconfiguration checks)
			txtRecords, err := d.resolver.LookupTXT(ctx, dmn)
			if err == nil {
				for _, txt := range txtRecords {
					if len(txt) > 200 {
						txt = txt[:200]
					}
					sub.Records = append(sub.Records, model.DNSRecord{
						Type:  "TXT",
						Value: txt,
					})
				}
			}

			mu.Lock()
			results = append(results, sub)
			mu.Unlock()
		}(domain)
	}
	wg.Wait()

	return results, nil
}

// ResolveA records returns A record IPs for a domain.
func ResolveA(domain string) ([]string, error) {
	return net.DefaultResolver.LookupHost(context.Background(), domain)
}

// CheckDNSPropagation checks if a domain resolves (useful for checking
// if takeover-eligible domains no longer resolve).
func CheckDNSPropagation(domain string) bool {
	_, err := net.DefaultResolver.LookupHost(context.Background(), domain)
	return err == nil
}

// InterestingRecords filters for interesting DNS findings.
// Returns subdomains that have unusual or interesting DNS configurations.
func InterestingRecords(subdomains []model.Subdomain) []model.Subdomain {
	var interesting []model.Subdomain
	for _, sub := range subdomains {
		for _, rec := range sub.Records {
			// Check for external CNAME targets (subdomain takeover candidates)
			if rec.Type == "CNAME" {
				if isExternalCNAME(rec.Value) && !sub.Resolved {
					interesting = append(interesting, sub)
					break
				}
			}
		}
	}
	return interesting
}

// isExternalCNAME checks if a CNAME target is an external service.
func isExternalCNAME(target string) bool {
	externalDomains := []string{
		".amazonaws.com", ".cloudfront.net", ".azureedge.net",
		".azurewebsites.net", ".trafficmanager.net", ".blob.core.windows.net",
		".s3-website", ".compute.amazonaws.com", ".elb.amazonaws.com",
		".herokuapp.com", ".herokudns.com", ".firebaseio.com",
		".appspot.com", ".elasticbeanstalk.com", ".googledomains.com",
		".pantheonsite.io", ".squarespace.com", ". Shopify.com",
		".myshopify.com", ".fastly.net", ".github.io",
		".gitlab.io", ".bitbucket.io", ".surge.sh",
		".netlify.com", ".netlify.app", ".pages.dev",
		".fly.dev", ".railway.app", ".render.com",
		".vercel.app", ".vercel.com", ".zeit.co",
	}
	for _, ext := range externalDomains {
		if strings.HasSuffix(target, ext) {
			return true
		}
	}
	return false
}

