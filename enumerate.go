package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
)

type pathJob struct {
	path  string
	depth int
}

type pathOutcome struct {
	job    pathJob
	result *enumResult
}

func enumerateDirectories(ctx context.Context, cfg scanConfig, service *httpService, target *url.URL, baseline *httpResult) ([]enumResult, error) {
	return enumerateDirectoriesWithFindings(ctx, cfg, service, target, baseline)
}

func enumerateDirectoriesWithFindings(ctx context.Context, cfg scanConfig, service *httpService, target *url.URL, baseline *httpResult) ([]enumResult, error) {
	queue := []pathJob{{path: "", depth: 0}}
	visited := make(map[string]struct{})
	var found []enumResult

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return found, err
		}
		level := queue
		queue = nil
		outcomes := scanPathJobStream(ctx, cfg.workers, func(ctx context.Context, jobs chan<- pathJob) {
			for _, parent := range level {
				for _, word := range cfg.words {
					relative, ok := normalizePathCandidate(word)
					if !ok {
						continue
					}
					candidate := path.Join(parent.path, relative)
					if _, exists := visited[candidate]; exists {
						continue
					}
					visited[candidate] = struct{}{}
					select {
					case <-ctx.Done():
						return
					case jobs <- pathJob{path: candidate, depth: parent.depth}:
					}
				}
			}
		}, service, target, baseline, cfg.extensions, false)
		for _, outcome := range outcomes {
			if outcome.result == nil {
				continue
			}
			found = append(found, *outcome.result)
			if outcome.result.Type == typeDirectory && outcome.result.Confidence != "LOW" && outcome.job.depth < cfg.depth {
				queue = append(queue, pathJob{path: strings.TrimSuffix(outcome.job.path, "/"), depth: outcome.job.depth + 1})
			}
		}
	}
	return found, nil
}

func enumerateFiles(ctx context.Context, cfg scanConfig, service *httpService, target *url.URL, baseline *httpResult, directories []enumResult) ([]enumResult, error) {
	seen := make(map[string]struct{})
	parents := []pathJob{{path: "", depth: 0}}
	for _, directory := range directories {
		parent, ok := normalizePathCandidate(directory.Name)
		if !ok {
			continue
		}
		parents = append(parents, pathJob{path: parent, depth: directory.Depth + 1})
	}
	outcomes := scanPathJobStream(ctx, cfg.workers, func(ctx context.Context, jobs chan<- pathJob) {
		for _, parent := range parents {
			for _, word := range cfg.words {
				base, ok := normalizePathCandidate(word)
				if !ok {
					continue
				}
				if path.Ext(path.Base(base)) != "" || strings.HasPrefix(path.Base(base), ".") {
					fullPath := path.Join(parent.path, base)
					if _, exists := seen[fullPath]; exists {
						continue
					}
					seen[fullPath] = struct{}{}
					select {
					case <-ctx.Done():
						return
					case jobs <- pathJob{path: fullPath, depth: parent.depth}:
					}
					continue
				}
				for _, extension := range cfg.extensions {
					fullPath := path.Join(parent.path, base+extension)
					if _, exists := seen[fullPath]; exists {
						continue
					}
					seen[fullPath] = struct{}{}
					select {
					case <-ctx.Done():
						return
					case jobs <- pathJob{path: fullPath, depth: parent.depth}:
					}
				}
			}
		}
	}, service, target, baseline, cfg.extensions, true)
	var found []enumResult
	for _, outcome := range outcomes {
		if outcome.result != nil {
			found = append(found, *outcome.result)
		}
	}
	if err := ctx.Err(); err != nil {
		return found, err
	}
	return found, nil
}

func scanPathJobs(ctx context.Context, workers int, jobs []pathJob, service *httpService, target *url.URL, baseline *httpResult, extensions []string, fileMode bool) []pathOutcome {
	return scanPathJobStream(ctx, workers, func(ctx context.Context, jobCh chan<- pathJob) {
		for _, job := range jobs {
			select {
			case <-ctx.Done():
				return
			case jobCh <- job:
			}
		}
	}, service, target, baseline, extensions, fileMode)
}

func scanPathJobStream(ctx context.Context, workers int, produce func(context.Context, chan<- pathJob), service *httpService, target *url.URL, baseline *httpResult, extensions []string, fileMode bool) []pathOutcome {
	if workers < 1 {
		workers = 1
	}
	jobCh := make(chan pathJob, workers*2)
	resultCh := make(chan pathOutcome, workers*2)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for job := range jobCh {
				if ctx.Err() != nil {
					continue
				}
				requestURL := makeURL(target, job.path)
				response, err := service.request(ctx, requestURL)
				if err != nil {
					continue
				}
				if !fileMode && response.StatusCode >= 300 && response.StatusCode != http.StatusNotFound && responsesDiffer(response, baseline) {
					slashURL := *requestURL
					if !strings.HasSuffix(slashURL.Path, "/") {
						slashURL.Path += "/"
					}
					slashResponse, slashErr := service.request(ctx, &slashURL)
					if slashErr == nil && responsesDiffer(slashResponse, baseline) {
						response = slashResponse
						requestURL = &slashURL
						job.path += "/"
					}
				}
				if !responsesDiffer(response, baseline) {
					continue
				}
				kind, confidence, evidence := classifyResource(job.path, response, extensions)
				evidence = mergeEvidence(compareEvidence(response, baseline), evidence)
				if fileMode && kind == typeDirectory {
					kind = typeUnknown
					evidence = append(evidence, "directory-like response encountered during file enumeration")
				}
				result := enumResult{
					Type:               kind,
					Name:               "/" + job.path,
					URL:                requestURL.String(),
					FinalURL:           response.FinalURL,
					StatusCode:         response.StatusCode,
					Status:             response.Status,
					ContentType:        response.ContentType,
					ContentDisposition: response.Disposition,
					Size:               response.Size,
					SizeKnown:          response.SizeKnown,
					Title:              response.Title,
					Server:             response.Server,
					Location:           response.Location,
					Confidence:         confidence,
					Interesting:        isInterestingPath(job.path),
					Evidence:           evidence,
					Depth:              job.depth,
				}
				if len(response.Redirects) > 0 {
					result.Evidence = append(result.Evidence, "redirect chain: "+strings.Join(response.Redirects, " -> "))
				}
				if service.onFinding != nil {
					service.onFinding(result)
				}
				select {
				case <-ctx.Done():
				case resultCh <- pathOutcome{job: job, result: &result}:
				}
			}
		}()
	}
	go func() {
		defer close(jobCh)
		produce(ctx, jobCh)
	}()
	go func() {
		group.Wait()
		close(resultCh)
	}()

	var outcomes []pathOutcome
	for result := range resultCh {
		outcomes = append(outcomes, result)
	}
	sort.Slice(outcomes, func(i, j int) bool { return outcomes[i].job.path < outcomes[j].job.path })
	return outcomes
}

func classifyResource(candidate string, response *httpResult, extensions []string) (resourceType, string, []string) {
	var evidence []string
	if response.Disposition != "" && strings.Contains(strings.ToLower(response.Disposition), "filename=") {
		evidence = append(evidence, "Content-Disposition declares a filename")
		return typeFile, "HIGH", evidence
	}
	mime := normalizeMIME(response.ContentType)
	if mime != "" {
		evidence = append(evidence, "Content-Type: "+mime)
	}
	if response.StatusCode >= 400 {
		evidence = append(evidence, fmt.Sprintf("HTTP returned %d; status alone does not confirm resource type", response.StatusCode))
	}
	if isDirectoryRedirect(response) {
		evidence = append(evidence, "redirected to a trailing-slash path")
		return typeDirectory, "HIGH", evidence
	}
	if strings.HasSuffix(response.FinalURL, "/") && response.StatusCode < 400 {
		evidence = append(evidence, "final URL ends with a slash")
		return typeDirectory, "HIGH", evidence
	}
	bodyLower := strings.ToLower(string(response.Body))
	if strings.Contains(bodyLower, "<title>index of /") || strings.Contains(bodyLower, "directory listing for") {
		evidence = append(evidence, "response contains a directory-index signature")
		return typeDirectory, "HIGH", evidence
	}

	ext := strings.ToLower(path.Ext(path.Base(candidate)))
	knownExtension := false
	for _, item := range extensions {
		if ext == strings.ToLower(item) {
			knownExtension = true
			break
		}
	}
	if strings.HasPrefix(mime, "image/") || strings.HasPrefix(mime, "audio/") || strings.HasPrefix(mime, "video/") || mime == "application/pdf" || mime == "application/zip" || mime == "application/octet-stream" {
		evidence = append(evidence, "response media type is file-oriented")
		return typeFile, "HIGH", evidence
	}
	hiddenFile := strings.HasPrefix(path.Base(candidate), ".") && len(path.Base(candidate)) > 1
	if knownExtension || hiddenFile {
		if knownExtension {
			evidence = append(evidence, "path has a configured file extension: "+ext)
		} else {
			evidence = append(evidence, "path uses a hidden-file naming pattern")
		}
		if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusUnauthorized {
			return typeFile, "LOW", evidence
		}
		if mime == "text/html" && len(response.Body) > 0 {
			evidence = append(evidence, "HTML response may be an application fallback")
			return typeUnknown, "LOW", evidence
		}
		return typeFile, "MEDIUM", evidence
	}
	if strings.HasSuffix(candidate, "/") {
		evidence = append(evidence, "distinct response received for a trailing-slash path")
		if response.StatusCode >= 400 {
			return typeDirectory, "LOW", evidence
		}
		return typeDirectory, "MEDIUM", evidence
	}
	if mime != "" {
		evidence = append(evidence, "response metadata does not establish file or directory type")
	}
	if len(evidence) == 0 {
		evidence = append(evidence, "response differs from the negative baseline, but resource type is inconclusive")
	}
	return typeUnknown, "LOW", evidence
}

func isDirectoryRedirect(response *httpResult) bool {
	if response == nil || len(response.Redirects) == 0 {
		return false
	}
	last := response.Redirects[len(response.Redirects)-1]
	parsed, err := url.Parse(last)
	return err == nil && strings.HasSuffix(parsed.Path, "/")
}

func enumerateVHosts(ctx context.Context, cfg scanConfig, service *httpService, target *url.URL) ([]enumResult, *vhostReport, error) {
	if net.ParseIP(cfg.domain) != nil {
		return nil, nil, fmt.Errorf("VHost enumeration requires a DNS base domain")
	}
	ip := cfg.vhostIP
	if ip == "" {
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, cfg.domain)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve %s for VHost probing; provide a target IP: %w", cfg.domain, err)
		}
		if len(addresses) == 0 {
			return nil, nil, fmt.Errorf("no IP address found for %s; provide a target IP", cfg.domain)
		}
		ip = addresses[0].IP.String()
	}
	pinned := service.pinned(ip)
	baseURL := hostURL(target, cfg.domain)
	defaultResponse, err := pinned.request(ctx, baseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("probe base virtual host: %w", err)
	}
	catchAllHost := "nether-invalid-" + randomToken() + "." + cfg.domain
	catchAllResponse, err := pinned.request(ctx, hostURL(target, catchAllHost))
	if err != nil {
		return nil, nil, fmt.Errorf("probe catch-all virtual host: %w", err)
	}

	seen := make(map[string]struct{})
	var jobs []string
	for _, word := range cfg.words {
		candidate, ok := normalizeHostCandidate(word, cfg.domain)
		if !ok || strings.EqualFold(candidate, cfg.domain) {
			continue
		}
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}
		jobs = append(jobs, candidate)
	}

	results := make([]enumResult, 0)
	jobCh := make(chan string)
	resultCh := make(chan enumResult, len(jobs))
	workers := cfg.workers
	if workers > len(jobs) {
		workers = len(jobs)
	}
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for candidate := range jobCh {
				response, requestErr := pinned.request(ctx, hostURL(target, candidate))
				if requestErr != nil {
					continue
				}
				similarity := vhostDifference(response, catchAllResponse)
				if similarity < 0.35 || vhostDifference(response, defaultResponse) <= 0.25 {
					continue
				}
				confidence := "MEDIUM"
				if similarity >= 0.65 {
					confidence = "HIGH"
				}
				evidence := []string{"response differs from wildcard/catch-all baseline"}
				if response.StatusCode != catchAllResponse.StatusCode {
					evidence = append(evidence, "HTTP status differs from catch-all response")
				}
				if response.Title != catchAllResponse.Title {
					evidence = append(evidence, "page title differs from catch-all response")
				}
				if normalizeMIME(response.ContentType) != normalizeMIME(catchAllResponse.ContentType) {
					evidence = append(evidence, "Content-Type differs from catch-all response")
				}
				if response.Size != catchAllResponse.Size {
					evidence = append(evidence, "response size differs from catch-all response")
				}
				if response.Server != catchAllResponse.Server {
					evidence = append(evidence, "Server header differs from catch-all response")
				}
				if response.BodyHash != catchAllResponse.BodyHash {
					evidence = append(evidence, "response body fingerprint differs from catch-all response")
				}
				result := enumResult{
					Type: typeVHost, Name: candidate, URL: hostURL(target, candidate).String(), FinalURL: response.FinalURL,
					StatusCode: response.StatusCode, Status: response.Status, ContentType: response.ContentType,
					ContentDisposition: response.Disposition, Size: response.Size, SizeKnown: response.SizeKnown, Title: response.Title, Server: response.Server,
					Location: response.Location, Confidence: confidence, Evidence: evidence,
				}
				if service.onFinding != nil {
					service.onFinding(result)
				}
				resultCh <- result
			}
		}()
	}
	go func() {
		defer close(jobCh)
		for _, candidate := range jobs {
			select {
			case <-ctx.Done():
				return
			case jobCh <- candidate:
			}
		}
	}()
	go func() { group.Wait(); close(resultCh) }()
	for result := range resultCh {
		results = append(results, result)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	if err := ctx.Err(); err != nil {
		return results, nil, err
	}
	info := &vhostReport{Domain: cfg.domain, TargetIP: ip, Baseline: responseSummary(defaultResponse), CatchAll: responseSummary(catchAllResponse)}
	return results, info, nil
}

func normalizeHostCandidate(raw, domain string) (string, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimSuffix(value, ".")
	if strings.Contains(value, "://") || strings.ContainsAny(value, "/?#@") {
		return "", false
	}
	if strings.HasSuffix(value, "."+domain) {
		value = strings.TrimSuffix(value, "."+domain)
	}
	if value == "" {
		return "", false
	}
	for _, label := range strings.Split(value, ".") {
		if !dnsLabelPattern.MatchString(label) {
			return "", false
		}
	}
	return value + "." + domain, true
}

func vhostDifference(a, b *httpResult) float64 {
	if a == nil || b == nil {
		return 1
	}
	distance := 0.0
	if a.StatusCode != b.StatusCode {
		distance += 0.35
	}
	if a.Title != b.Title {
		distance += 0.25
	}
	if normalizeMIME(a.ContentType) != normalizeMIME(b.ContentType) {
		distance += 0.15
	}
	if a.BodyHash != b.BodyHash {
		distance += 0.25
	}
	if a.Server != b.Server {
		distance += 0.10
	}
	if a.Location != b.Location {
		distance += 0.10
	}
	delta := a.Size - b.Size
	if delta < 0 {
		delta = -delta
	}
	if delta > 64 && (b.Size == 0 || float64(delta)/float64(max64(b.Size, 1)) > 0.10) {
		distance += 0.20
	}
	if distance > 1 {
		return 1
	}
	return distance
}

func responseSummary(response *httpResult) string {
	return fmt.Sprintf("%d %s | type=%s | title=%q | size=%d | server=%s", response.StatusCode, http.StatusText(response.StatusCode), valueOrUnknown(normalizeMIME(response.ContentType)), response.Title, response.Size, valueOrUnknown(response.Server))
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

var interestingPathNames = map[string]struct{}{
	"admin": {}, "administrator": {}, "backup": {}, "backups": {}, "config": {},
	"configuration": {}, "private": {}, "internal": {}, "intranet": {}, "logs": {},
	"debug": {}, "uploads": {}, "console": {}, "manage": {}, "management": {},
	"actuator": {}, "phpmyadmin": {}, "server-status": {}, ".git": {}, ".svn": {},
	".hg": {}, ".env": {}, "dump": {}, "database": {},
}

func isInterestingPath(candidate string) bool {
	for _, part := range strings.Split(strings.ToLower(strings.Trim(candidate, "/")), "/") {
		if _, exists := interestingPathNames[part]; exists {
			return true
		}
		ext := strings.ToLower(path.Ext(part))
		switch ext {
		case ".bak", ".old", ".orig", ".sql", ".dump", ".zip", ".tar", ".gz", ".conf", ".ini", ".log", ".pem", ".key", ".db", ".sqlite":
			return true
		}
	}
	return false
}
