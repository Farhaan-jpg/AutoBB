package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// PortScanner performs TCP port scanning.
type PortScanner struct {
	concurrency int
	timeout     time.Duration
}

// NewPortScanner creates a new port scanner.
func NewPortScanner(concurrency int, timeout time.Duration) *PortScanner {
	return &PortScanner{
		concurrency: concurrency,
		timeout:     timeout,
	}
}

// ScanResult represents the result of a port scan on a single host.
type ScanResult struct {
	Host  string
	Ports []int
}

// Scan performs a TCP connect scan on the specified ports.
func (ps *PortScanner) Scan(ctx context.Context, host string, ports []int) ([]int, error) {
	mu := sync.Mutex{}
	var openPorts []int
	var wg sync.WaitGroup
	sem := make(chan struct{}, ps.concurrency)

	for _, port := range ports {
		select {
		case <-ctx.Done():
			return openPorts, ctx.Err()
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			addr := net.JoinHostPort(host, fmt.Sprintf("%d", p))
			conn, err := net.DialTimeout("tcp", addr, ps.timeout)
			if err != nil {
				return
			}
			conn.Close()

			mu.Lock()
			openPorts = append(openPorts, p)
			mu.Unlock()
		}(port)
	}

	wg.Wait()

	sort.Ints(openPorts)
	return openPorts, nil
}

// ScanMultiple scans multiple hosts for open ports.
func (ps *PortScanner) ScanMultiple(ctx context.Context, hosts []string, ports []int) ([]ScanResult, error) {
	var results []ScanResult
	var wg sync.WaitGroup
	mu := sync.Mutex{}

	for _, host := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()

			openPorts, err := ps.Scan(ctx, h, ports)
			if err != nil {
				return
			}
			if len(openPorts) > 0 {
				mu.Lock()
				results = append(results, ScanResult{Host: h, Ports: openPorts})
				mu.Unlock()
			}
		}(host)
	}

	wg.Wait()
	return results, nil
}

// CommonPorts returns a list of commonly targeted ports.
func CommonPorts() []int {
	return []int{
		21, 22, 23, 25, 53, 80, 81, 110, 111, 123, 135, 139, 143,
		161, 179, 389, 443, 445, 465, 500, 514, 543, 587, 593, 636,
		993, 995, 1080, 1194, 1352, 1433, 1521, 2049, 2082, 2083,
		2086, 2087, 2095, 2096, 2222, 2375, 2376, 3000, 3128, 3306,
		3389, 3690, 4000, 4040, 4443, 4500, 4560, 4567, 4848, 5000,
		5001, 5005, 5432, 5555, 5632, 5800, 5900, 5901, 5984, 6000,
		6001, 6379, 6666, 6667, 7000, 7001, 7002, 7077, 7777, 8000,
		8001, 8008, 8009, 8042, 8069, 8080, 8081, 8082, 8083, 8084,
		8085, 8086, 8087, 8088, 8089, 8090, 8091, 8092, 8093, 8094,
		8095, 8096, 8097, 8098, 8099, 8181, 8333, 8443, 8444, 8500,
		8600, 8649, 8880, 8888, 8889, 9000, 9001, 9002, 9060, 9080,
		9090, 9091, 9100, 9200, 9300, 9418, 9443, 9600, 9869, 9999,
		10000, 10001, 11211, 14000, 16010, 18000, 18091, 20000, 27017,
		28015, 28017, 30704, 37777, 45015, 45016, 49152, 49153, 49154,
		49155, 49156, 49157, 50000, 50001, 50070, 50090, 60000, 60001,
		61616, 61617,
	}
}

// WebPorts returns ports commonly used for web services.
func WebPorts() []int {
	return []int{80, 443, 8080, 8443, 3000, 8000, 5000, 9090, 9443, 9000, 6000, 8888, 8081, 8082, 8083}
}
