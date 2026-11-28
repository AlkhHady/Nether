package main

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var dnsLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func parseTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("target URL is required")
	}
	target, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}
	target.Scheme = strings.ToLower(target.Scheme)
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, fmt.Errorf("target must use http:// or https://")
	}
	if target.Hostname() == "" || target.Opaque != "" {
		return nil, fmt.Errorf("target URL must include a valid hostname")
	}
	if target.User != nil {
		return nil, fmt.Errorf("credentials in target URLs are not supported")
	}
	if target.RawQuery != "" || target.Fragment != "" {
		return nil, fmt.Errorf("target URL must not contain a query string or fragment")
	}
	if target.Port() != "" {
		port, err := strconv.Atoi(target.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("target port must be between 1 and 65535")
		}
	}
	if target.Path == "" {
		target.Path = "/"
	}
	return target, nil
}

func normalizeDomain(raw string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if domain == "" || len(domain) > 253 {
		return "", fmt.Errorf("invalid base domain %q", raw)
	}
	if ip := net.ParseIP(domain); ip != nil {
		return ip.String(), nil
	}
	for _, label := range strings.Split(domain, ".") {
		if !dnsLabelPattern.MatchString(label) {
			return "", fmt.Errorf("invalid DNS label %q in base domain", label)
		}
	}
	return domain, nil
}

func normalizePathCandidate(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || strings.ContainsAny(value, "?#\\\x00") {
		return "", false
	}
	decoded, err := url.PathUnescape(value)
	if err != nil || strings.Contains(decoded, "\\") || strings.ContainsRune(decoded, '\x00') {
		return "", false
	}
	decoded = strings.Trim(decoded, "/")
	if decoded == "" {
		return "", false
	}
	for _, part := range strings.Split(decoded, "/") {
		if part == "." || part == ".." || part == "" {
			return "", false
		}
	}
	clean := path.Clean(decoded)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func makeURL(base *url.URL, candidate string) *url.URL {
	copyURL := *base
	copyURL.Path = path.Join(base.Path, candidate)
	copyURL.RawPath = ""
	return &copyURL
}

func hostURL(base *url.URL, hostname string) *url.URL {
	copyURL := *base
	if port := base.Port(); port != "" {
		copyURL.Host = net.JoinHostPort(hostname, port)
	} else {
		copyURL.Host = hostname
	}
	return &copyURL
}
