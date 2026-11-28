package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "nether: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, input io.Reader, output io.Writer) error {
	reader := bufio.NewReader(input)
	printBanner(output)
	fmt.Fprint(output, "Target URL (http:// or https://): ")
	rawTarget, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read target: %w", err)
	}
	target, err := parseTarget(rawTarget)
	if err != nil {
		return err
	}

	cfg, err := promptConfig(reader, output, target)
	if err != nil {
		return err
	}
	started := time.Now()
	service := newHTTPService(cfg.timeout, cfg.rate, cfg.method)
	report := scanReport{Target: target.String(), Domain: cfg.domain, StartedAt: started.UTC().Format(time.RFC3339)}

	if cfg.doDNS {
		fmt.Fprintln(output, "\n[+] Subdomain enumeration")
		results, dnsInfo, err := enumerateSubdomains(ctx, cfg, service)
		if err != nil {
			return fmt.Errorf("subdomain enumeration: %w", err)
		}
		report.Results = append(report.Results, results...)
		report.DNS = dnsInfo
		fmt.Fprintf(output, "    Processed %d candidates; %d resolved\n", len(results), countResolved(results))
	}

	var baseline *httpResult
	if cfg.doDirs || cfg.doFiles {
		baseline, err = makeBaseline(ctx, service, target)
		if err != nil {
			return fmt.Errorf("create HTTP baseline: %w", err)
		}
		fmt.Fprintf(output, "\n[+] HTTP baseline: %d %s (%s)\n", baseline.StatusCode, http.StatusText(baseline.StatusCode), baseline.FinalURL)
	}
	var discoveredDirectories []enumResult
	if cfg.doDirs {
		fmt.Fprintln(output, "[+] Directory enumeration")
		results, err := enumerateDirectories(ctx, cfg, service, target, baseline)
		if err != nil {
			return fmt.Errorf("directory enumeration: %w", err)
		}
		for _, result := range results {
			if result.Type == typeDirectory && result.Confidence != "LOW" && result.Depth < cfg.depth {
				discoveredDirectories = append(discoveredDirectories, result)
			}
		}
		report.Results = append(report.Results, results...)
		fmt.Fprintf(output, "    Found %d potential resources\n", len(results))
	}
	if cfg.doFiles {
		fmt.Fprintln(output, "[+] File enumeration")
		results, err := enumerateFiles(ctx, cfg, service, target, baseline, discoveredDirectories)
		if err != nil {
			return fmt.Errorf("file enumeration: %w", err)
		}
		report.Results = append(report.Results, results...)
		fmt.Fprintf(output, "    Found %d potential resources\n", len(results))
	}
	if cfg.doVHosts {
		fmt.Fprintln(output, "\n[+] Virtual host enumeration")
		results, info, err := enumerateVHosts(ctx, cfg, service, target)
		if err != nil {
			return fmt.Errorf("vhost enumeration: %w", err)
		}
		report.Results = append(report.Results, results...)
		report.VHost = info
		fmt.Fprintf(output, "    Found %d potential virtual hosts\n", len(results))
	}

	report.Results = dedupeResults(report.Results)
	report.Duration = time.Since(started).Round(time.Millisecond).String()
	printReport(output, report)
	if cfg.jsonPath != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("encode JSON report: %w", err)
		}
		if err := os.WriteFile(cfg.jsonPath, append(data, '\n'), 0600); err != nil {
			return fmt.Errorf("write JSON report: %w", err)
		}
		fmt.Fprintf(output, "\n[+] JSON report saved: %s\n", cfg.jsonPath)
	}
	return nil
}

func printBanner(out io.Writer) {
	fmt.Fprintln(out, ` _   _ _____ _____ _   _ _____ ____
| \ | | ____|_   _| | | | ____|  _ \
|  \| |  _|   | | | |_| |  _| | |_) |
| |\  | |___  | | |  _  | |___|  _ <
|_| \_|_____| |_| |_| |_|_____|_| \_\`)
	fmt.Fprintln(out, " ") 
	fmt.Fprintln(out, "   Website Reconnaissance & Enumeration")
	fmt.Fprintln(out, "   Use only on systems you are authorized to test.")
	fmt.Fprintln(out, "  ")
	fmt.Fprintln(out, "   Version : 1.0.0")
	fmt.Fprintln(out, "   Author  : Alkhalifi Zikri Hady")
	fmt.Fprintln(out, "   Github  : github.com/AlkhHady/Nether")
	fmt.Fprintln(out, "  ")
	fmt.Fprintln(out, "   Copyright (c) 2026 AlkhHady")
	fmt.Fprintln(out, strings.Repeat("-", 58))
}

func countResolved(results []enumResult) int {
	count := 0
	for _, result := range results {
		if result.DNSStatus == "RESOLVED" {
			count++
		}
	}
	return count
}

func printReport(out io.Writer, report scanReport) {
	fmt.Fprintln(out, "\n"+strings.Repeat("=", 58))
	fmt.Fprintln(out, " ENUMERATION RESULTS")
	fmt.Fprintln(out, strings.Repeat("=", 58))
	for _, result := range report.Results {
		fmt.Fprintf(out, "\n[%s] %s\n", result.Type, result.Name)
		if result.DNSStatus != "" {
			fmt.Fprintf(out, "  DNS:        %s\n", result.DNSStatus)
			fmt.Fprintf(out, "  Records:    %s\n", joinOrUnknown(result.DNSRecords))
			fmt.Fprintf(out, "  IP:         %s\n", joinOrUnknown(result.IPs))
			if result.HTTPStatus != "" {
				fmt.Fprintf(out, "  HTTP:       %s\n", result.HTTPStatus)
			}
			if result.HTTPSStatus != "" {
				fmt.Fprintf(out, "  HTTPS:      %s\n", result.HTTPSStatus)
			}
			if result.WildcardMatch {
				fmt.Fprintln(out, "  Note:       matches wildcard DNS baseline")
			}
		}
		if result.StatusCode != 0 {
			if result.DNSStatus == "" {
				fmt.Fprintf(out, "  HTTP:       %d %s\n", result.StatusCode, httpStatus(result.StatusCode))
				fmt.Fprintf(out, "  URL:        %s\n", result.FinalURL)
			} else {
				fmt.Fprintf(out, "  Probe URL:  %s\n", result.FinalURL)
			}
			fmt.Fprintf(out, "  Type:       %s\n", valueOrUnknown(result.ContentType))
			if result.ContentDisposition != "" {
				fmt.Fprintf(out, "  Disposition: %s\n", result.ContentDisposition)
			}
			if result.Server != "" {
				fmt.Fprintf(out, "  Server:     %s\n", result.Server)
			}
			fmt.Fprintf(out, "  Size:       %s\n", formatSize(result.Size, result.SizeKnown))
			if result.Title != "" {
				fmt.Fprintf(out, "  Title:      %s\n", result.Title)
			}
			if result.Location != "" {
				fmt.Fprintf(out, "  Location:   %s\n", result.Location)
			}
		}
		if result.Confidence != "" {
			fmt.Fprintf(out, "  Confidence: %s\n", result.Confidence)
		}
		if result.Interesting {
			fmt.Fprintln(out, "  Note:       potentially interesting resource name; verify manually")
		}
		for _, evidence := range result.Evidence {
			fmt.Fprintf(out, "  Evidence:   %s\n", evidence)
		}
	}
	if report.VHost != nil {
		fmt.Fprintf(out, "\nVHost baseline (%s): %s\n", report.VHost.TargetIP, report.VHost.Baseline)
		fmt.Fprintf(out, "VHost catch-all: %s\n", report.VHost.CatchAll)
	}
	if report.DNS != nil {
		fmt.Fprintf(out, "\nDNS wildcard: %t", report.DNS.Wildcard)
		if len(report.DNS.WildcardIPs) > 0 {
			fmt.Fprintf(out, " (%s)", strings.Join(report.DNS.WildcardIPs, ", "))
		}
		fmt.Fprintln(out)
		fmt.Fprintf(out, "DNS duplicate-IP groups:\n")
		if len(report.DNS.DuplicateIPs) == 0 {
			fmt.Fprintln(out, "  None found")
		}
		ips := make([]string, 0, len(report.DNS.DuplicateIPs))
		for ip := range report.DNS.DuplicateIPs {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		for _, ip := range ips {
			fmt.Fprintf(out, "  %s: %s\n", ip, strings.Join(report.DNS.DuplicateIPs[ip], ", "))
		}
		if len(report.DNS.ApexRecords) > 0 {
			fmt.Fprintf(out, "  Apex records: %s\n", strings.Join(report.DNS.ApexRecords, "; "))
		}
	}
	counts := make(map[resourceType]int)
	for _, result := range report.Results {
		counts[result.Type]++
	}
	fmt.Fprintf(out, "\nSummary: %d resources | Duration: %s\n", len(report.Results), report.Duration)
	for _, kind := range []resourceType{typeSubdomain, typeVHost, typeDirectory, typeFile, typeUnknown} {
		if counts[kind] > 0 {
			fmt.Fprintf(out, "  %-10s %d\n", kind, counts[kind])
		}
	}
}

func httpStatus(code int) string {
	if text := http.StatusText(code); text != "" {
		return text
	}
	return "Unknown Status"
}

func joinOrUnknown(values []string) string {
	if len(values) == 0 {
		return "unknown"
	}
	return strings.Join(values, ", ")
}
