package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "https target", input: "https://example.com", want: "https://example.com/"},
		{name: "trim whitespace", input: "  http://example.com/path  ", want: "http://example.com/path"},
		{name: "missing scheme", input: "example.com", wantErr: true},
		{name: "unsupported scheme", input: "ftp://example.com", wantErr: true},
		{name: "missing host", input: "https:///path", wantErr: true},
		{name: "credentials", input: "https://user:pass@example.com", wantErr: true},
		{name: "query string", input: "https://example.com/?page=1", wantErr: true},
		{name: "fragment", input: "https://example.com/#section", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseTarget(test.input)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseTarget() error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && got.String() != test.want {
				t.Fatalf("parseTarget() = %q, want %q", got.String(), test.want)
			}
		})
	}
}

func TestNormalizeInputs(t *testing.T) {
	for _, input := range []string{"../etc/passwd", "%2e%2e/secret", "a/../../b", `a\\b`, "a?b", "a#b"} {
		if _, ok := normalizePathCandidate(input); ok {
			t.Errorf("normalizePathCandidate(%q) unexpectedly accepted", input)
		}
	}
	if got, ok := normalizePathCandidate("/admin/panel/"); !ok || got != "admin/panel" {
		t.Fatalf("normalizePathCandidate() = %q, %v", got, ok)
	}
	if got, err := normalizeDomain(" Example.COM. "); err != nil || got != "example.com" {
		t.Fatalf("normalizeDomain() = %q, %v", got, err)
	}
	if _, err := normalizeDomain("bad..example.com"); err == nil {
		t.Fatal("normalizeDomain accepted an empty label")
	}
}

func TestHTTPRequestCapturesRedirectAndMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/app/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "test-server")
		_, _ = w.Write([]byte("<title>App Home</title><p>ok</p>"))
	}))
	defer server.Close()

	target, err := url.Parse(server.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	service := newHTTPService(2*time.Second, 100, http.MethodGet)
	result, err := service.request(context.Background(), target)
	if err != nil {
		t.Fatalf("request() error = %v", err)
	}
	if result.StatusCode != http.StatusOK || result.FinalURL != server.URL+"/app/" {
		t.Fatalf("unexpected response: %#v", result)
	}
	if result.Title != "App Home" || result.Server != "test-server" || len(result.Redirects) != 1 {
		t.Fatalf("response metadata not captured: %#v", result)
	}
}

func TestRequestDoesNotFollowOffOriginRedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	service := newHTTPService(time.Second, 100, http.MethodGet)
	response, err := service.request(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusFound || len(response.Redirects) != 0 {
		t.Fatalf("off-origin redirect was followed: %#v", response)
	}
}

func TestClassifierUsesEvidenceNotStatusAlone(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusOK, http.StatusNotFound} {
		response := &httpResult{StatusCode: code, FinalURL: "https://example.test/odd", ContentType: "text/html", Body: []byte("generic page")}
		kind, confidence, _ := classifyResource("odd", response, []string{".txt", ".zip"})
		if kind != typeUnknown || confidence != "LOW" {
			t.Errorf("status %d classified as %s/%s without type evidence", code, kind, confidence)
		}
	}
	file := &httpResult{StatusCode: http.StatusForbidden, FinalURL: "https://example.test/backup.zip", ContentType: "application/zip"}
	kind, confidence, _ := classifyResource("backup.zip", file, []string{".zip"})
	if kind != typeFile || confidence != "HIGH" {
		t.Fatalf("file evidence classification = %s/%s", kind, confidence)
	}
	directory := &httpResult{StatusCode: http.StatusOK, FinalURL: "https://example.test/admin/", ContentType: "text/html"}
	kind, confidence, _ = classifyResource("admin", directory, nil)
	if kind != typeDirectory || confidence != "HIGH" {
		t.Fatalf("directory evidence classification = %s/%s", kind, confidence)
	}
}

func TestDirectoryEnumerationRecursesWithinDepth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin", "/admin/backup":
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
		case "/admin/", "/admin/backup/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<title>Index of /</title><a href='x'>x</a>"))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL + "/")
	service := newHTTPService(time.Second, 500, http.MethodGet)
	baseline, err := makeBaseline(context.Background(), service, target)
	if err != nil {
		t.Fatal(err)
	}
	cfg := scanConfig{words: []string{"admin", "backup"}, workers: 4, depth: 1}
	results, err := enumerateDirectories(context.Background(), cfg, service, target, baseline)
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]bool)
	for _, result := range results {
		found[result.Name] = true
	}
	if !found["/admin"] || !found["/admin/backup"] {
		t.Fatalf("recursive results missing expected paths: %#v", found)
	}
}

func TestDirectoryEnumerationChecksTrailingSlashVariant(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/docs/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<title>Index of /docs/</title>"))
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL + "/")
	service := newHTTPService(time.Second, 500, http.MethodGet)
	baseline, err := makeBaseline(context.Background(), service, target)
	if err != nil {
		t.Fatal(err)
	}
	cfg := scanConfig{words: []string{"docs"}, workers: 2, depth: 0}
	results, err := enumerateDirectories(context.Background(), cfg, service, target, baseline)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Type != typeDirectory || results[0].Name != "/docs/" {
		t.Fatalf("trailing-slash directory not identified: %#v", results)
	}
}

func TestParseTargetAllowsValidIPAndRejectsInvalidPort(t *testing.T) {
	if _, err := parseTarget("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("valid IP target rejected: %v", err)
	}
	if _, err := parseTarget("http://127.0.0.1:70000"); err == nil {
		t.Fatal("invalid port accepted")
	}
	if got, err := normalizeDomain("127.0.0.1"); err != nil || got != "127.0.0.1" {
		t.Fatalf("IP base target normalization = %q, %v", got, err)
	}
}

func TestVHostEnumerationPinsIPAndUsesHostHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "dev.example.test:") {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<title>Development</title><p>private app</p>"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<title>Default</title><p>unknown host response</p>"))
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	target := &url.URL{Scheme: "http", Host: "example.test:" + serverURL.Port(), Path: "/"}
	cfg := scanConfig{domain: "example.test", target: target, words: []string{"dev"}, workers: 2, vhostIP: "127.0.0.1"}
	service := newHTTPService(time.Second, 500, http.MethodGet)
	results, _, err := enumerateVHosts(context.Background(), cfg, service, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Name != "dev.example.test" {
		t.Fatalf("unexpected vhost results: %#v", results)
	}
}

func TestParseExtensions(t *testing.T) {
	got := parseExtensions(".TXT,php, bad/ext,zip,txt")
	if strings.Join(got, ",") != ".txt,.php,.zip" {
		t.Fatalf("parseExtensions() = %v", got)
	}
}

func TestDedupeResultsMergesPathDiscoveries(t *testing.T) {
	results := []enumResult{
		{Type: typeUnknown, Name: "/backup.zip", Confidence: "LOW", Evidence: []string{"response differs"}},
		{Type: typeFile, Name: "/backup.zip", Confidence: "MEDIUM", Evidence: []string{"file extension", "response differs"}},
		{Type: typeSubdomain, Name: "dev.example.test", Confidence: "HIGH"},
		{Type: typeVHost, Name: "dev.example.test", Confidence: "HIGH"},
	}
	got := dedupeResults(results)
	if len(got) != 3 {
		t.Fatalf("dedupeResults returned %d results, want 3: %#v", len(got), got)
	}
	if got[0].Type != typeFile || got[0].Confidence != "MEDIUM" || len(got[0].Evidence) != 2 {
		t.Fatalf("path result was not merged correctly: %#v", got[0])
	}
}

func TestFileEnumerationRunsInsideDiscoveredDirectories(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
		case "/admin/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<title>Admin</title>"))
		case "/admin/secret.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("private file"))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL + "/")
	service := newHTTPService(time.Second, 500, http.MethodGet)
	baseline, err := makeBaseline(context.Background(), service, target)
	if err != nil {
		t.Fatal(err)
	}
	cfg := scanConfig{words: []string{"secret"}, extensions: []string{".txt"}, workers: 2, depth: 1}
	directories := []enumResult{{Type: typeDirectory, Name: "/admin", Confidence: "HIGH", Depth: 0}}
	results, err := enumerateFiles(context.Background(), cfg, service, target, baseline, directories)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Name != "/admin/secret.txt" || results[0].Type != typeFile {
		t.Fatalf("nested file was not found: %#v", results)
	}
}

func TestInterestingPathHints(t *testing.T) {
	for _, name := range []string{"admin", "backup.zip", ".env", "private/config", "logs/app.log"} {
		if !isInterestingPath(name) {
			t.Errorf("isInterestingPath(%q) = false", name)
		}
	}
	if isInterestingPath("about/team") {
		t.Fatal("ordinary path marked interesting")
	}
}
