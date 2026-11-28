package main

import "strings"

type resourceType string

const (
	typeSubdomain resourceType = "SUBDOMAIN"
	typeVHost     resourceType = "VHOST"
	typeDirectory resourceType = "DIRECTORY"
	typeFile      resourceType = "FILE"
	typeUnknown   resourceType = "UNKNOWN"
)

type enumResult struct {
	Type               resourceType `json:"type"`
	Name               string       `json:"name"`
	URL                string       `json:"url,omitempty"`
	FinalURL           string       `json:"final_url,omitempty"`
	StatusCode         int          `json:"status_code,omitempty"`
	Status             string       `json:"status,omitempty"`
	HTTPStatusCode     int          `json:"http_status_code,omitempty"`
	HTTPStatus         string       `json:"http_status,omitempty"`
	HTTPSStatusCode    int          `json:"https_status_code,omitempty"`
	HTTPSStatus        string       `json:"https_status,omitempty"`
	ContentType        string       `json:"content_type,omitempty"`
	ContentDisposition string       `json:"content_disposition,omitempty"`
	Size               int64        `json:"size,omitempty"`
	SizeKnown          bool         `json:"size_known"`
	Title              string       `json:"title,omitempty"`
	Server             string       `json:"server,omitempty"`
	Location           string       `json:"location,omitempty"`
	DNSStatus          string       `json:"dns_status,omitempty"`
	DNSRecords         []string     `json:"dns_records,omitempty"`
	IPs                []string     `json:"ips,omitempty"`
	WildcardMatch      bool         `json:"wildcard_match,omitempty"`
	Confidence         string       `json:"confidence,omitempty"`
	Interesting        bool         `json:"interesting,omitempty"`
	Evidence           []string     `json:"evidence,omitempty"`
	Depth              int          `json:"depth,omitempty"`
}

type dnsReport struct {
	Domain       string              `json:"domain"`
	Wildcard     bool                `json:"wildcard_detected"`
	WildcardIPs  []string            `json:"wildcard_ips,omitempty"`
	ApexRecords  []string            `json:"apex_records,omitempty"`
	DuplicateIPs map[string][]string `json:"duplicate_ips,omitempty"`
}

type vhostReport struct {
	Domain   string `json:"domain"`
	TargetIP string `json:"target_ip"`
	Baseline string `json:"default_host_baseline"`
	CatchAll string `json:"catch_all_baseline"`
}

type scanReport struct {
	Target    string       `json:"target"`
	Domain    string       `json:"base_domain"`
	StartedAt string       `json:"started_at"`
	Duration  string       `json:"duration"`
	Results   []enumResult `json:"results"`
	DNS       *dnsReport   `json:"dns,omitempty"`
	VHost     *vhostReport `json:"vhost,omitempty"`
}

func dedupeResults(results []enumResult) []enumResult {
	indices := make(map[string]int, len(results))
	unique := make([]enumResult, 0, len(results))
	for _, result := range results {
		group := string(result.Type)
		name := result.Name
		if result.Type == typeDirectory || result.Type == typeFile || result.Type == typeUnknown {
			group = "PATH"
			name = strings.TrimSuffix(name, "/")
		}
		key := group + "|" + name
		index, exists := indices[key]
		if !exists {
			indices[key] = len(unique)
			unique = append(unique, result)
			continue
		}
		current := &unique[index]
		current.Evidence = mergeEvidence(current.Evidence, result.Evidence)
		current.Interesting = current.Interesting || result.Interesting
		if confidenceRank(result.Confidence) > confidenceRank(current.Confidence) {
			mergedEvidence := current.Evidence
			*current = result
			current.Evidence = mergeEvidence(current.Evidence, mergedEvidence)
		}
	}
	return unique
}

func mergeEvidence(first, second []string) []string {
	seen := make(map[string]struct{}, len(first)+len(second))
	merged := make([]string, 0, len(first)+len(second))
	for _, group := range [][]string{first, second} {
		for _, item := range group {
			if _, exists := seen[item]; exists || item == "" {
				continue
			}
			seen[item] = struct{}{}
			merged = append(merged, item)
		}
	}
	return merged
}

func confidenceRank(value string) int {
	switch value {
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}
