package intelupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwsecur1ty/inspectyn/internal/intel"
)

// Every test talks to a local fixture server. CVE numbers are fictional.
const (
	kevBody  = `{"catalogVersion":"2026.12.09","dateReleased":"2026-12-09T15:00:00.000Z","vulnerabilities":[{"cveID":"CVE-0000-10001","vendorProject":"Example Vendor","product":"Edge Gateway","dateAdded":"2026-12-01"}]}`
	epssBody = "#model_version:v2026.06.15,score_date:2026-12-09T00:00:00+0000\ncve,epss,percentile\nCVE-0000-10001,0.97,0.99\nCVE-0000-10002,0.10,0.50\n"
)

var now = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

func compress(t *testing.T, text string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func serve(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
}

// fixture returns an updater whose two sources are a local TLS server.
func fixture(t *testing.T, kev, epss http.HandlerFunc) *Updater {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", kev)
	mux.HandleFunc("/epss.csv.gz", epss)
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	updater := New("Inspectyn/test")
	updater.Client = server.Client()
	updater.Now = func() time.Time { return now }
	updater.Sources[0].URL = server.URL + "/kev.json"
	updater.Sources[1].URL = server.URL + "/epss.csv.gz"
	return updater
}

func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		contents[entry.Name()] = string(data)
	}
	return contents
}

func manifestIn(t *testing.T, dir string) Manifest {
	t.Helper()
	var manifest Manifest
	if err := json.Unmarshal([]byte(files(t, dir)[intel.CacheManifest]), &manifest); err != nil {
		t.Fatal(err)
	}
	return manifest
}

func update(t *testing.T, updater *Updater, dir string) []Result {
	t.Helper()
	results, err := updater.Update(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results: %+v", results)
	}
	return results
}

func TestUpdateWritesACacheThatScansCanLoad(t *testing.T) {
	agents := []string{}
	updater := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		agents = append(agents, r.UserAgent())
		_, _ = w.Write([]byte(kevBody))
	}, func(w http.ResponseWriter, r *http.Request) {
		agents = append(agents, r.UserAgent())
		// FIRST's stable URL redirects to the day's file on the same host.
		if r.URL.RawQuery == "" {
			http.Redirect(w, r, "/epss.csv.gz?dated", http.StatusFound)
			return
		}
		_, _ = w.Write(compress(t, epssBody))
	})
	dir := filepath.Join(t.TempDir(), "new", "cache")
	for _, result := range update(t, updater, dir) {
		if result.Err != nil {
			t.Fatalf("%s: %v", result.Source.Name, result.Err)
		}
	}
	if len(agents) != 3 || slices.ContainsFunc(agents, func(agent string) bool { return agent != "Inspectyn/test" }) {
		t.Fatalf("user agents: %q", agents)
	}
	got := files(t, dir)
	if len(got) != 3 || got[intel.CacheKEV] != kevBody || got[intel.CacheEPSS] != epssBody {
		t.Fatalf("cache: %q", got)
	}
	manifest := manifestIn(t, dir)
	if manifest.Schema != ManifestSchema || len(manifest.Files) != 2 {
		t.Fatalf("manifest: %+v", manifest)
	}
	for i, want := range []struct {
		kind, file, body, snapshot string
		entries                    int
	}{{"kev", intel.CacheKEV, kevBody, "2026-12-09T15:00:00.000Z", 1}, {"epss", intel.CacheEPSS, epssBody, "2026-12-09T00:00:00+0000", 2}} {
		sum := sha256.Sum256([]byte(want.body))
		entry := Entry{Kind: want.kind, File: want.file, URL: updater.Sources[i].URL, RetrievedAt: "2026-12-10T09:00:00Z", SHA256: hex.EncodeToString(sum[:]),
			Bytes: len(want.body), Entries: want.entries, Version: manifest.Files[i].Version, SnapshotDate: want.snapshot}
		if manifest.Files[i] != entry {
			t.Fatalf("entry = %+v, want %+v", manifest.Files[i], entry)
		}
	}
	paths, err := intel.CachePaths(dir)
	if err != nil {
		t.Fatal(err)
	}
	set, err := intel.Load(paths, now)
	if err != nil || len(set.Sources) != 2 || set.Sources[0].SHA256 != manifest.Files[0].SHA256 || set.Sources[1].SHA256 != manifest.Files[1].SHA256 {
		t.Fatalf("load: %+v %v", set, err)
	}
}

func TestUpdateNeverReplacesTheCacheWithABadDownload(t *testing.T) {
	gz := compress(t, epssBody)
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed a redirect to another host") }))
	defer elsewhere.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed a redirect to plain HTTP") }))
	defer plain.Close()
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); _, _ = w.Write([]byte(kevBody)) }
	}
	redirect := func(target string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) }
	}
	cut := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "5000")
		_, _ = w.Write([]byte(kevBody))
	}
	for name, test := range map[string]struct {
		source int
		bad    http.HandlerFunc
		limit  int64
	}{
		"kev truncated JSON":    {0, serve([]byte(kevBody[:60])), 0},
		"kev HTML page":         {0, serve([]byte("<html>maintenance</html>")), 0},
		"kev no entries":        {0, serve([]byte(`{"vulnerabilities":[]}`)), 0},
		"kev wrong JSON":        {0, serve([]byte(`{}`)), 0},
		"kev empty":             {0, serve(nil), 0},
		"kev HTTP 403":          {0, status(http.StatusForbidden), 0},
		"kev HTTP 503":          {0, status(http.StatusServiceUnavailable), 0},
		"kev short body":        {0, cut, 0},
		"kev too large":         {0, serve([]byte(kevBody)), int64(len(kevBody)) - 1},
		"kev other host":        {0, redirect(elsewhere.URL), 0},
		"kev plain HTTP":        {0, redirect(plain.URL), 0},
		"kev redirect loop":     {0, redirect("/kev.json"), 0},
		"epss truncated gzip":   {1, serve(gz[:len(gz)-9]), 0},
		"epss corrupt gzip":     {1, serve([]byte{0x1f, 0x8b, 0, 1, 2}), 0},
		"epss bad score":        {1, serve(compress(t, "cve,epss,percentile\nCVE-0000-10001,7,0.1\n")), 0},
		"epss header only":      {1, serve(compress(t, "cve,epss,percentile\n")), 0},
		"epss expands too much": {1, serve(compress(t, epssBody+strings.Repeat("CVE-0000-10003,0.1,0.1\n", 5000))), 4096},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			handlers := []http.HandlerFunc{serve([]byte(kevBody)), serve(gz)}
			update(t, fixture(t, handlers[0], handlers[1]), dir)
			before, recorded := files(t, dir), manifestIn(t, dir)

			handlers[test.source] = test.bad
			updater := fixture(t, handlers[0], handlers[1])
			updater.Now = func() time.Time { return now.Add(time.Hour) }
			if test.limit != 0 {
				updater.Sources[test.source].Limit = test.limit
			}
			results := update(t, updater, dir)
			if results[test.source].Err == nil || results[1-test.source].Err != nil {
				t.Fatalf("results: %+v", results)
			}
			after, rewritten := files(t, dir), manifestIn(t, dir)
			if len(after) != 3 || after[intel.CacheKEV] != before[intel.CacheKEV] || after[intel.CacheEPSS] != before[intel.CacheEPSS] {
				t.Fatalf("cache changed: %q", after)
			}
			if rewritten.Files[test.source] != recorded.Files[test.source] {
				t.Fatalf("manifest entry changed: %+v", rewritten.Files[test.source])
			}
			// The other source is independent and still updates.
			if rewritten.Files[1-test.source].RetrievedAt != "2026-12-10T10:00:00Z" {
				t.Fatalf("good source did not update: %+v", rewritten.Files[1-test.source])
			}
		})
	}
}

func TestFirstUpdateThatFailsLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	missing := http.NotFound
	for _, result := range update(t, fixture(t, missing, missing), dir) {
		if result.Err == nil {
			t.Fatalf("no error: %+v", result)
		}
	}
	if got := files(t, dir); len(got) != 0 {
		t.Fatalf("left behind: %q", got)
	}
	if _, err := intel.CachePaths(dir); err == nil || !strings.Contains(err.Error(), "intel update") {
		t.Fatalf("empty cache accepted: %v", err)
	}
}

func TestUnreadableManifestDoesNotBlockAnUpdate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, intel.CacheManifest), []byte("not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	update(t, fixture(t, serve([]byte(kevBody)), serve([]byte(epssBody))), dir)
	if manifest := manifestIn(t, dir); len(manifest.Files) != 2 {
		t.Fatalf("manifest: %+v", manifest)
	}
}

func TestDownloadsRequireVerifiedHTTPS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("contacted a plain HTTP source") }))
	defer plain.Close()
	updater := fixture(t, serve([]byte(kevBody)), serve([]byte(epssBody)))
	updater.Sources[0].URL = plain.URL
	if results := update(t, updater, t.TempDir()); results[0].Err == nil || !strings.Contains(results[0].Err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP: %+v", results[0])
	}
	// The real client does not trust the fixture server's certificate.
	updater = fixture(t, serve([]byte(kevBody)), serve([]byte(epssBody)))
	updater.Client = New("Inspectyn/test").Client
	for _, result := range update(t, updater, t.TempDir()) {
		if result.Err == nil || !strings.Contains(result.Err.Error(), "certificate") {
			t.Fatalf("untrusted certificate: %+v", result)
		}
	}
	for _, source := range New("").Sources {
		if !strings.HasPrefix(source.URL, "https://") || source.Limit <= 0 {
			t.Fatalf("official source: %+v", source)
		}
	}
	if New("").Client.Timeout <= 0 {
		t.Fatal("no request timeout")
	}
}

func TestRedirectsStayOnTheOfficialHTTPSHost(t *testing.T) {
	first := httptest.NewRequest(http.MethodGet, "https://feeds.example.org/kev.json", nil)
	for target, allowed := range map[string]bool{
		"https://feeds.example.org/2026/kev.json":     true,
		"https://FEEDS.example.org/kev.json":          true,
		"http://feeds.example.org/kev.json":           false,
		"https://other.example.org/kev.json":          false,
		"https://feeds.example.org:8443/kev.json":     false,
		"https://feeds.example.org.evil.test/a":       false,
		"https://evil.test/https://feeds.example.org": false,
	} {
		next, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRedirect(next, []*http.Request{first}); (err == nil) != allowed {
			t.Errorf("%s: %v", target, err)
		}
	}
}

func TestSlowServersAndCancellationStopAnUpdate(t *testing.T) {
	release := make(chan struct{})
	hang := func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	updater := fixture(t, hang, hang)
	t.Cleanup(func() { close(release) })
	updater.Client.Timeout = 50 * time.Millisecond
	dir := t.TempDir()
	for _, result := range update(t, updater, dir) {
		if result.Err == nil {
			t.Fatal("no timeout")
		}
	}
	updater.Client.Timeout = 0
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, err := updater.Update(ctx, dir)
	if err != nil || results[0].Err == nil || results[1].Err == nil || len(files(t, dir)) != 0 {
		t.Fatalf("cancelled: %+v %v", results, err)
	}
}

// Scans must never download intelligence. Enforce it where it cannot drift:
// only the CLI may import this package, and the loader has no network access.
func TestOnlyTheCommandLineCanDownloadIntelligence(t *testing.T) {
	root := filepath.Join("..", "..")
	const self = "github.com/cwsecur1ty/inspectyn/internal/intelupdate"
	checked := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return err
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		checked++
		dir, _ := filepath.Rel(root, filepath.Dir(path))
		for _, spec := range parsed.Imports {
			name, _ := strconv.Unquote(spec.Path.Value)
			if name == self && filepath.ToSlash(dir) != "cmd/inspectyn" {
				t.Errorf("%s imports the intel downloader", path)
			}
			if (name == "net" || name == "net/http") && filepath.ToSlash(dir) == "internal/intel" {
				t.Errorf("%s imports %s", path, name)
			}
		}
		return nil
	})
	if err != nil || checked < 10 {
		t.Fatalf("checked %d files: %v", checked, err)
	}
}
