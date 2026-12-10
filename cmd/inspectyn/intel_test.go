package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwsecur1ty/inspectyn/internal/inspect"
	"github.com/cwsecur1ty/inspectyn/internal/intel"
	"github.com/cwsecur1ty/inspectyn/internal/intelupdate"
)

const (
	kevFixture  = `{"dateReleased":"2026-12-09","vulnerabilities":[{"cveID":"CVE-0000-10001","vendorProject":"Example Vendor","product":"Edge Gateway"}]}`
	epssFixture = "cve,epss,percentile\nCVE-0000-10001,0.9,0.9\n"
)

// fixtureUpdater points intel update at a local TLS server.
func fixtureUpdater(t *testing.T, kev, epss string) *intelupdate.Updater {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := kev
		if r.URL.Path == "/epss" {
			body = epss
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	updater := intelupdate.New("Inspectyn/test")
	updater.Client = server.Client()
	updater.Sources[0].URL, updater.Sources[1].URL = server.URL+"/kev", server.URL+"/epss"
	return updater
}

func TestIntelUpdateThenScanFromTheCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	var stdout, stderr bytes.Buffer
	if code := runIntel(context.Background(), []string{"update", "--dir", dir}, &stdout, &stderr, fixtureUpdater(t, kevFixture, epssFixture)); code != 0 || stderr.Len() != 0 {
		t.Fatalf("update: %d %q", code, stderr.String())
	}
	if out := stdout.String(); !strings.Contains(out, "CISA KEV: 1 entries") || !strings.Contains(out, "FIRST EPSS: 1 entries") || !strings.Contains(out, `--intel-dir "`+dir+`"`) {
		t.Fatalf("update output: %s", out)
	}

	scan := func(args ...string) (inspect.Config, map[string]any) {
		t.Helper()
		var config inspect.Config
		var stdout, stderr bytes.Buffer
		args = append([]string{"scan", "-u", "https://example.com", "--format", "json"}, args...)
		runWithCollector(context.Background(), args, &stdout, &stderr, capturingCollector{&config})
		var report map[string]any
		if stderr.Len() != 0 || json.Unmarshal(stdout.Bytes(), &report) != nil {
			t.Fatalf("%v: %q", args, stderr.String())
		}
		return config, report
	}
	config, report := scan("--intel-dir", dir, "--intel-max-age", "30")
	if config.Intel == nil || config.Intel.KEV != filepath.Join(dir, intel.CacheKEV) || config.Intel.EPSS != filepath.Join(dir, intel.CacheEPSS) || config.Intel.Feed != "" || config.Intel.MaxAgeDays != 30 {
		t.Fatalf("cache paths: %+v", config.Intel)
	}
	if sources := report["threatContext"].(map[string]any)["sources"].([]any); len(sources) != 2 {
		t.Fatalf("sources: %v", sources)
	}

	// The feed is optional: it loads once someone copies it into the cache.
	feed := filepath.Join(dir, intel.CacheFeed)
	if err := os.WriteFile(feed, []byte(`{"schema":"exploited-tech.v1","entries":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if config, _ = scan("--intel-dir", dir); config.Intel.Feed != feed {
		t.Fatalf("feed: %+v", config.Intel)
	}

	// A file named on its own replaces the cached one.
	own := filepath.Join(t.TempDir(), "own-kev.json")
	if err := os.WriteFile(own, []byte(kevFixture), 0600); err != nil {
		t.Fatal(err)
	}
	if config, _ = scan("--intel-dir", dir, "--kev", own); config.Intel.KEV != own || config.Intel.EPSS != filepath.Join(dir, intel.CacheEPSS) {
		t.Fatalf("override: %+v", config.Intel)
	}

	// The cache goes through the existing loaders, staleness checks included.
	if err := os.WriteFile(filepath.Join(dir, intel.CacheKEV), []byte(strings.Replace(kevFixture, "2026-12-09", "2020-01-01", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	_, report = scan("--intel-dir", dir)
	if source := report["threatContext"].(map[string]any)["sources"].([]any)[0].(map[string]any); source["stale"] != true {
		t.Fatalf("stale cache not flagged: %v", source)
	}
}

func TestIntelUpdateReportsFailures(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runIntel(context.Background(), []string{"update", "--dir", t.TempDir()}, &stdout, &stderr, fixtureUpdater(t, "<html>", epssFixture))
	if code != 2 || !strings.Contains(stderr.String(), "CISA KEV was not updated") || !strings.Contains(stdout.String(), "FIRST EPSS: 1 entries") || strings.Contains(stdout.String(), "Use it with") {
		t.Fatalf("partial failure: %d %q %q", code, stdout.String(), stderr.String())
	}
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{}, {"fetch"}, {"update", "extra"}, {"update", "--dir", ""}, {"update", "--dir=a", "--dir=b"}, {"update", "--kev", "x"}, {"update", "--dir", blocked}} {
		stdout.Reset()
		stderr.Reset()
		if code := runIntel(context.Background(), args, &stdout, &stderr, &intelupdate.Updater{Client: http.DefaultClient}); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("%v => %d %q %q", args, code, stdout.String(), stderr.String())
		}
	}
	if code, out, _ := invoke("intel", "update", "--help"); code != 0 || !strings.Contains(out, "intel update") {
		t.Fatalf("help: %d %q", code, out)
	}
}

func TestIntelDirMustHoldACompleteCache(t *testing.T) {
	empty, partial := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(partial, intel.CacheKEV), []byte(kevFixture), 0600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{empty, partial, filepath.Join(empty, "missing"), ""} {
		code, out, stderr := invoke("scan", "-u", "https://example.com", "--intel-dir", dir)
		if code != 2 || out != "" || stderr == "" || (dir != "" && (strings.Contains(stderr, dir) || !strings.Contains(stderr, "run inspectyn intel update"))) {
			t.Fatalf("%q => %d %q %q", dir, code, out, stderr)
		}
	}
}
