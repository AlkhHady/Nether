package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type dnsCandidate struct {
	name     string
	ips      []string
	records  []string
	resolved bool
	wildcard bool
}

func enumerateSubdomains(ctx context.Context, cfg scanConfig, service *httpService) ([]enumResult, *dnsReport, error) {
	resolver := net.DefaultResolver
	dnsLimiter := newRateLimiter(cfg.rate)
	wildcardName := "nether-wildcard-" + randomToken() + "." + cfg.domain
	wildcard := lookupDNS(ctx, resolver, dnsLimiter, wildcardName)
	wildcardIPs := make(map[string]struct{})
	for _, ip := range wildcard.ips {
		wildcardIPs[ip] = struct{}{}
	}
	wildcardCNAME := wildcardCNAMEValue(wildcard.records)

	seen := make(map[string]struct{})
	candidates := make([]string, 0, len(cfg.words))
	for _, word := range cfg.words {
		name, ok := normalizeHostCandidate(word, cfg.domain)
		if !ok || name == cfg.domain {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		candidates = append(candidates, name)
	}

	type lookupResult struct {
		candidate dnsCandidate
	}
	workers := cfg.workers
	if workers < 1 {
		workers = 1
	}
	if workers > len(candidates) {
		workers = len(candidates)
	}
	jobs := make(chan string)
	results := make(chan lookupResult, workers*2)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for name := range jobs {
				select {
				case <-ctx.Done():
					continue
				default:
				}
				lookup := lookupDNS(ctx, resolver, dnsLimiter, name)
				for _, ip := range lookup.ips {
					if _, exists := wildcardIPs[ip]; exists {
						lookup.wildcard = true
					}
				}
				if wildcardCNAME != "" && wildcardCNAMEValue(lookup.records) == wildcardCNAME {
					lookup.wildcard = true
				}
				if service.onFinding != nil && lookup.resolved {
					result := enumResult{
						Type: typeSubdomain, Name: lookup.name, DNSStatus: "RESOLVED",
						DNSRecords: lookup.records, IPs: lookup.ips, WildcardMatch: lookup.wildcard,
						Confidence: "HIGH", Evidence: []string{"DNS lookup completed"},
					}
					if lookup.wildcard {
						result.Confidence = "LOW"
						result.Evidence = append(result.Evidence, "DNS answer matches wildcard baseline; verify manually")
					}
					service.onFinding(result)
				}
				results <- lookupResult{candidate: lookup}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, name := range candidates {
			select {
			case <-ctx.Done():
				return
			case jobs <- name:
			}
		}
	}()
	go func() { group.Wait(); close(results) }()

	lookups := make([]dnsCandidate, 0, len(candidates))
	for result := range results {
		lookups = append(lookups, result.candidate)
	}
	sort.Slice(lookups, func(i, j int) bool { return lookups[i].name < lookups[j].name })

	var output []enumResult
	for _, item := range lookups {
		status := "UNRESOLVED"
		if item.resolved {
			status = "RESOLVED"
		}
		result := enumResult{
			Type: typeSubdomain, Name: item.name, DNSStatus: status,
			DNSRecords: item.records, IPs: item.ips, WildcardMatch: item.wildcard,
			Confidence: "HIGH", Evidence: []string{"DNS lookup completed"},
		}
		if item.wildcard {
			result.Confidence = "LOW"
			result.Evidence = append(result.Evidence, "DNS answer matches wildcard baseline; verify manually")
		}
		output = append(output, result)
	}

	if cfg.probeSubdomains {
		probeResolvedSubdomains(ctx, cfg, service, output)
	}
	duplicate := make(map[string][]string)
	for _, item := range lookups {
		for _, ip := range item.ips {
			duplicate[ip] = append(duplicate[ip], item.name)
		}
	}
	for ip, hosts := range duplicate {
		if len(hosts) < 2 {
			delete(duplicate, ip)
		} else {
			sort.Strings(hosts)
			duplicate[ip] = hosts
		}
	}
	apex, err := lookupApexRecords(ctx, resolver, cfg.domain)
	if err != nil {
		return output, nil, err
	}
	dnsInfo := &dnsReport{
		Domain: cfg.domain, Wildcard: wildcard.resolved || wildcardCNAME != "",
		WildcardIPs: wildcard.ips, ApexRecords: apex, DuplicateIPs: duplicate,
	}
	if err := ctx.Err(); err != nil {
		return output, dnsInfo, err
	}
	return output, dnsInfo, nil
}

func lookupDNS(ctx context.Context, resolver *net.Resolver, limiter *rateLimiter, name string) dnsCandidate {
	candidate := dnsCandidate{name: name}
	lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := limiter.wait(lookupCtx); err != nil {
		return candidate
	}
	addresses, err := resolver.LookupIPAddr(lookupCtx, name)
	if err == nil {
		for _, address := range addresses {
			ip := address.IP.String()
			candidate.ips = append(candidate.ips, ip)
			if address.IP.To4() != nil {
				candidate.records = append(candidate.records, "A")
			} else {
				candidate.records = append(candidate.records, "AAAA")
			}
		}
	}
	cname, cnameErr := resolver.LookupCNAME(lookupCtx, name)
	if cnameErr == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != strings.ToLower(name) && cname != "" {
			candidate.records = append(candidate.records, "CNAME="+cname)
		}
	}
	sort.Strings(candidate.ips)
	candidate.ips = uniqueStrings(candidate.ips)
	sort.Strings(candidate.records)
	candidate.records = uniqueStrings(candidate.records)
	candidate.resolved = len(candidate.ips) > 0 || len(candidate.records) > 0
	return candidate
}

func wildcardCNAMEValue(records []string) string {
	for _, record := range records {
		if strings.HasPrefix(record, "CNAME=") {
			return strings.TrimPrefix(record, "CNAME=")
		}
	}
	return ""
}

func lookupApexRecords(ctx context.Context, resolver *net.Resolver, domain string) ([]string, error) {
	var records []string
	if mx, err := resolver.LookupMX(ctx, domain); err == nil {
		for _, item := range mx {
			records = append(records, fmt.Sprintf("MX %d %s", item.Pref, strings.TrimSuffix(item.Host, ".")))
		}
	}
	if ns, err := resolver.LookupNS(ctx, domain); err == nil {
		for _, item := range ns {
			records = append(records, "NS "+strings.TrimSuffix(item.Host, "."))
		}
	}
	if txt, err := resolver.LookupTXT(ctx, domain); err == nil {
		for _, item := range txt {
			records = append(records, "TXT "+item)
		}
	}
	sort.Strings(records)
	return records, ctx.Err()
}

func probeResolvedSubdomains(ctx context.Context, cfg scanConfig, service *httpService, results []enumResult) {
	jobs := make(chan int)
	var group sync.WaitGroup
	workers := cfg.workers
	if workers < 1 {
		workers = 1
	}
	if workers > len(results) {
		workers = len(results)
	}
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				if results[index].DNSStatus != "RESOLVED" || ctx.Err() != nil {
					continue
				}
				schemes := []string{"http", "https"}
				if cfg.target.Port() != "" {
					schemes = []string{cfg.target.Scheme}
				}
				for _, scheme := range schemes {
					probeURL := hostURL(cfg.target, results[index].Name)
					probeURL.Scheme = scheme
					response, err := service.request(ctx, probeURL)
					if err != nil {
						continue
					}
					if scheme == "http" {
						results[index].HTTPStatusCode = response.StatusCode
						results[index].HTTPStatus = response.Status
					} else {
						results[index].HTTPSStatusCode = response.StatusCode
						results[index].HTTPSStatus = response.Status
					}
					if results[index].URL == "" {
						results[index].URL = response.TargetURL
						results[index].FinalURL = response.FinalURL
						results[index].StatusCode = response.StatusCode
						results[index].Status = response.Status
						results[index].ContentType = response.ContentType
						results[index].ContentDisposition = response.Disposition
						results[index].Size = response.Size
						results[index].SizeKnown = response.SizeKnown
						results[index].Title = response.Title
						results[index].Server = response.Server
					}
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i := range results {
			select {
			case <-ctx.Done():
				return
			case jobs <- i:
			}
		}
	}()
	group.Wait()
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}
