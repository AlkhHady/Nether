package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const maxResponseBody = 64 * 1024
const maxRedirects = 5

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var tagPattern = regexp.MustCompile(`(?s)<[^>]+>`)

type rateLimiter struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func newRateLimiter(perSecond int) *rateLimiter {
	if perSecond <= 0 {
		return &rateLimiter{}
	}
	return &rateLimiter{interval: time.Second / time.Duration(perSecond)}
}

func (r *rateLimiter) wait(ctx context.Context) error {
	if r.interval == 0 {
		return ctx.Err()
	}
	r.mu.Lock()
	now := time.Now()
	start := r.next
	if start.Before(now) {
		start = now
	}
	r.next = start.Add(r.interval)
	r.mu.Unlock()

	timer := time.NewTimer(time.Until(start))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type httpService struct {
	client    *http.Client
	limiter   *rateLimiter
	method    string
	timeout   time.Duration
	onFinding func(enumResult)
}

type httpResult struct {
	StatusCode    int      `json:"status_code"`
	Status        string   `json:"status"`
	TargetURL     string   `json:"target_url"`
	FinalURL      string   `json:"final_url"`
	ContentType   string   `json:"content_type,omitempty"`
	ContentLength int64    `json:"content_length"`
	Size          int64    `json:"body_size"`
	SizeKnown     bool     `json:"size_known"`
	Server        string   `json:"server,omitempty"`
	Location      string   `json:"location,omitempty"`
	Disposition   string   `json:"content_disposition,omitempty"`
	Title         string   `json:"title,omitempty"`
	BodyHash      string   `json:"-"`
	Body          []byte   `json:"-"`
	Redirects     []string `json:"redirects,omitempty"`
	Truncated     bool     `json:"truncated"`
}

func newHTTPService(timeout time.Duration, rate int, method string) *httpService {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1000,
		MaxIdleConnsPerHost:   500,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &httpService{
		client:  &http.Client{Transport: transport, Timeout: timeout},
		limiter: newRateLimiter(rate),
		method:  method,
		timeout: timeout,
	}
}

func (s *httpService) pinned(ip string) *httpService {
	baseTransport, ok := s.client.Transport.(*http.Transport)
	if !ok {
		return s
	}
	transport := baseTransport.Clone()
	transport.Proxy = nil
	previousDial := baseTransport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if previousDial != nil {
			return previousDial(ctx, network, net.JoinHostPort(ip, port))
		}
		return (&net.Dialer{Timeout: s.timeout}).DialContext(ctx, network, net.JoinHostPort(ip, port))
	}
	client := *s.client
	client.Transport = transport
	return &httpService{client: &client, limiter: s.limiter, method: s.method, timeout: s.timeout, onFinding: s.onFinding}
}

func (s *httpService) request(ctx context.Context, target *url.URL) (*httpResult, error) {
	if err := s.limiter.wait(ctx); err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, s.method, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create HTTP request: %w", err)
	}
	request.Header.Set("User-Agent", "Nether/2.0 (+authorized security testing)")
	request.Header.Set("Accept", "*/*")

	var redirects []string
	client := *s.client
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects || !sameOrigin(next.URL, via[0].URL) {
			return http.ErrUseLastResponse
		}
		if err := s.limiter.wait(next.Context()); err != nil {
			return err
		}
		redirects = append(redirects, next.URL.String())
		return nil
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	var body []byte
	truncated := false
	if s.method != http.MethodHead {
		limited, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBody+1))
		if readErr != nil {
			return nil, fmt.Errorf("read response body: %w", readErr)
		}
		if len(limited) > maxResponseBody {
			limited = limited[:maxResponseBody]
			truncated = true
		}
		body = limited
	}
	result := &httpResult{
		StatusCode:    response.StatusCode,
		Status:        response.Status,
		TargetURL:     target.String(),
		FinalURL:      response.Request.URL.String(),
		ContentType:   response.Header.Get("Content-Type"),
		ContentLength: response.ContentLength,
		Size:          int64(len(body)),
		SizeKnown:     response.ContentLength >= 0 || (s.method != http.MethodHead && !truncated),
		Server:        response.Header.Get("Server"),
		Location:      response.Header.Get("Location"),
		Disposition:   response.Header.Get("Content-Disposition"),
		Title:         extractTitle(body),
		Redirects:     redirects,
		Body:          body,
		Truncated:     truncated,
	}
	if response.ContentLength >= 0 {
		result.Size = response.ContentLength
	}
	hash := sha256.Sum256(body)
	result.BodyHash = hex.EncodeToString(hash[:])
	return result, nil
}

func makeBaseline(ctx context.Context, service *httpService, target *url.URL) (*httpResult, error) {
	token := randomToken()
	probeURL := makeURL(target, ".nether-not-found-"+token)
	return service.request(ctx, probeURL)
}

func randomToken() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

func extractTitle(body []byte) string {
	match := titlePattern.FindSubmatch(body)
	if len(match) < 2 {
		return ""
	}
	text := tagPattern.ReplaceAllString(string(match[1]), " ")
	return strings.Join(strings.Fields(html.UnescapeString(text)), " ")
}

func responsesDiffer(candidate, baseline *httpResult) bool {
	if candidate == nil || baseline == nil {
		return true
	}
	if candidate.StatusCode != baseline.StatusCode {
		return true
	}
	if normalizeMIME(candidate.ContentType) != normalizeMIME(baseline.ContentType) {
		return true
	}
	if candidate.Title != baseline.Title && (candidate.Title != "" || baseline.Title != "") {
		return true
	}
	delta := candidate.Size - baseline.Size
	if delta < 0 {
		delta = -delta
	}
	if delta >= 32 {
		return true
	}
	return candidate.BodyHash != baseline.BodyHash && len(candidate.Body) > 0 && len(baseline.Body) > 0
}

func normalizeMIME(value string) string {
	return strings.ToLower(strings.TrimSpace(strings.Split(value, ";")[0]))
}

func valueOrUnknown(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unknown"
	}
	return value
}

func formatSize(size int64, known bool) string {
	if !known {
		return "unknown"
	}
	return fmt.Sprintf("%d bytes", size)
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func compareEvidence(candidate, baseline *httpResult) []string {
	if candidate == nil || baseline == nil {
		return []string{"no baseline comparison available"}
	}
	var evidence []string
	if candidate.StatusCode != baseline.StatusCode {
		evidence = append(evidence, fmt.Sprintf("status differs from baseline: %d vs %d", candidate.StatusCode, baseline.StatusCode))
	}
	if normalizeMIME(candidate.ContentType) != normalizeMIME(baseline.ContentType) {
		evidence = append(evidence, "Content-Type differs from baseline")
	}
	if candidate.Title != baseline.Title {
		evidence = append(evidence, "page title differs from baseline")
	}
	if candidate.BodyHash != baseline.BodyHash {
		evidence = append(evidence, "response body fingerprint differs from baseline")
	}
	if candidate.Size != baseline.Size {
		evidence = append(evidence, "response size differs from baseline")
	}
	if len(evidence) == 0 {
		evidence = append(evidence, "response differs from baseline")
	}
	return evidence
}
