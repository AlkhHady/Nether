package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type scanConfig struct {
	target          *url.URL
	domain          string
	wordlistPath    string
	words           []string
	doDNS           bool
	doDirs          bool
	doFiles         bool
	doVHosts        bool
	probeSubdomains bool
	method          string
	workers         int
	timeout         time.Duration
	rate            int
	depth           int
	extensions      []string
	vhostIP         string
	jsonPath        string
}

func promptConfig(reader *bufio.Reader, out io.Writer, target *url.URL, printer *findingPrinter) (scanConfig, error) {
	cfg := scanConfig{
		target:       target,
		domain:       target.Hostname(),
		wordlistPath: "wordlist.txt",
		method:       "GET",
		workers:      20,
		timeout:      8 * time.Second,
		rate:         10,
		depth:        2,
		extensions:   []string{".txt", ".php", ".html", ".js", ".json", ".xml", ".zip", ".bak", ".conf", ".log"},
		jsonPath:     "nether-results.json",
	}

	var err error
	if cfg.domain, err = ask(reader, out, printer, "Base domain", cfg.domain); err != nil {
		return cfg, err
	}
	cfg.domain, err = normalizeDomain(cfg.domain)
	if err != nil {
		return cfg, err
	}

	moduleDefault := "1,2,3,4"
	if net.ParseIP(cfg.domain) != nil {
		moduleDefault = "2,3"
	}
	selection, err := ask(reader, out, printer, "Modules: 1=Subdomains 2=Directories 3=Files 4=VHosts", moduleDefault)
	if err != nil {
		return cfg, err
	}
	for _, item := range strings.Split(selection, ",") {
		switch strings.TrimSpace(item) {
		case "1":
			cfg.doDNS = true
		case "2":
			cfg.doDirs = true
		case "3":
			cfg.doFiles = true
		case "4":
			cfg.doVHosts = true
		case "":
		default:
			return cfg, fmt.Errorf("unknown module selection %q; use 1, 2, 3, or 4", item)
		}
	}
	if !cfg.doDNS && !cfg.doDirs && !cfg.doFiles && !cfg.doVHosts {
		return cfg, fmt.Errorf("select at least one enumeration module")
	}
	if net.ParseIP(cfg.domain) != nil && (cfg.doDNS || cfg.doVHosts) {
		return cfg, fmt.Errorf("DNS and VHost modules require a DNS base domain; use modules 2/3 for an IP-only target or enter its domain")
	}
	profile, err := ask(reader, out, printer, "Performance profile (balanced/fast)", "balanced")
	if err != nil {
		return cfg, err
	}
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "balanced":
		cfg.workers, cfg.rate, cfg.timeout = 20, 10, 8*time.Second
	case "fast":
		cfg.workers, cfg.rate, cfg.timeout = 100, 0, 4*time.Second
	default:
		return cfg, fmt.Errorf("performance profile must be balanced or fast")
	}

	if cfg.wordlistPath, err = ask(reader, out, printer, "Wordlist path", cfg.wordlistPath); err != nil {
		return cfg, err
	}
	cfg.words, err = loadWordlist(cfg.wordlistPath)
	if err != nil {
		return cfg, err
	}
	if len(cfg.words) == 0 {
		return cfg, fmt.Errorf("wordlist %q contains no usable entries", cfg.wordlistPath)
	}

	if cfg.workers, err = askInt(reader, out, printer, "Workers (1-500)", cfg.workers, 1, 500); err != nil {
		return cfg, err
	}
	if cfg.rate, err = askInt(reader, out, printer, "Request rate per second (0 = unlimited, max 10000)", cfg.rate, 0, 10000); err != nil {
		return cfg, err
	}
	timeoutSeconds, err := askInt(reader, out, printer, "Request timeout in seconds (1-60)", int(cfg.timeout/time.Second), 1, 60)
	if err != nil {
		return cfg, err
	}
	cfg.timeout = time.Duration(timeoutSeconds) * time.Second
	if cfg.depth, err = askInt(reader, out, printer, "Directory recursion depth (0-5)", cfg.depth, 0, 5); err != nil {
		return cfg, err
	}
	method, err := ask(reader, out, printer, "HTTP method (GET, HEAD, or OPTIONS)", cfg.method)
	if err != nil {
		return cfg, err
	}
	cfg.method = strings.ToUpper(method)
	if cfg.method != "GET" && cfg.method != "HEAD" && cfg.method != "OPTIONS" {
		return cfg, fmt.Errorf("HTTP method must be GET, HEAD, or OPTIONS")
	}

	if cfg.doDNS {
		probe, err := ask(reader, out, printer, "Probe HTTP/HTTPS for resolved subdomains? (y/N)", "N")
		if err != nil {
			return cfg, err
		}
		cfg.probeSubdomains = strings.EqualFold(strings.TrimSpace(probe), "y") || strings.EqualFold(strings.TrimSpace(probe), "yes")
	}

	if cfg.doFiles {
		ext, err := ask(reader, out, printer, "File extensions (comma-separated)", strings.Join(cfg.extensions, ","))
		if err != nil {
			return cfg, err
		}
		cfg.extensions = parseExtensions(ext)
		if len(cfg.extensions) == 0 {
			return cfg, fmt.Errorf("at least one file extension is required")
		}
	}
	if cfg.doVHosts {
		if cfg.vhostIP, err = ask(reader, out, printer, "VHost target IP (blank = resolve base domain)", ""); err != nil {
			return cfg, err
		}
		if cfg.vhostIP != "" && net.ParseIP(cfg.vhostIP) == nil {
			return cfg, fmt.Errorf("invalid VHost IP address %q", cfg.vhostIP)
		}
	}
	if cfg.jsonPath, err = ask(reader, out, printer, "JSON report path (none to disable)", cfg.jsonPath); err != nil {
		return cfg, err
	}
	if strings.EqualFold(cfg.jsonPath, "none") {
		cfg.jsonPath = ""
	}
	return cfg, nil
}

func ask(reader *bufio.Reader, out io.Writer, printer *findingPrinter, label, defaultValue string) (string, error) {
	fmt.Fprintf(out, "%s %s [%s]: ", printer.paint("36", "[?]"), label, defaultValue)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return defaultValue, nil
	}
	return line, nil
}

func askInt(reader *bufio.Reader, out io.Writer, printer *findingPrinter, label string, defaultValue, min, max int) (int, error) {
	value, err := ask(reader, out, printer, label, strconv.Itoa(defaultValue))
	if err != nil {
		return 0, err
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < min || parsed > max {
		return 0, fmt.Errorf("%s must be between %d and %d", label, min, max)
	}
	return parsed, nil
}

func loadWordlist(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("open wordlist: %w", err)
	}
	defer file.Close()

	seen := make(map[string]struct{})
	var words []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}
		key := strings.ToLower(word)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		words = append(words, word)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read wordlist: %w", err)
	}
	return words, nil
}

func parseExtensions(raw string) []string {
	seen := make(map[string]struct{})
	var extensions []string
	for _, item := range strings.Split(raw, ",") {
		ext := strings.ToLower(strings.TrimSpace(item))
		ext = strings.TrimPrefix(ext, ".")
		if ext == "" {
			continue
		}
		valid := true
		for _, r := range ext {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		key := "." + ext
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		extensions = append(extensions, key)
	}
	return extensions
}
