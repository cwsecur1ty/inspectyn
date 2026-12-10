package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwsecur1ty/inspectyn/internal/inspect"
	"github.com/cwsecur1ty/inspectyn/internal/intel"
)

func TestHelpAndInvalidOptions(t *testing.T) {
	var output bytes.Buffer
	if err := run(context.Background(), []string{"--help"}, &output); err != nil || !strings.Contains(output.String(), "127.0.0.1") {
		t.Fatalf("help = %s, %v", output.String(), err)
	}
	for _, args := range [][]string{{"--port", "-1"}, {"--port", "65536"}, {"--host", "0.0.0.0"}, {"unexpected"}} {
		if err := run(context.Background(), args, &output); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestIntelFlagsResolveToAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{intel.CacheKEV, intel.CacheEPSS, intel.CacheFeed} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := intelConfig("", "", "", dir, 7)
	if err != nil || *config != (inspect.IntelConfig{KEV: filepath.Join(dir, intel.CacheKEV), EPSS: filepath.Join(dir, intel.CacheEPSS), Feed: filepath.Join(dir, intel.CacheFeed), MaxAgeDays: 7}) {
		t.Fatalf("cache: %+v %v", config, err)
	}
	config, err = intelConfig("own.json", "", "", dir, 0)
	if err != nil || !filepath.IsAbs(config.KEV) || filepath.Base(config.KEV) != "own.json" || config.EPSS != filepath.Join(dir, intel.CacheEPSS) {
		t.Fatalf("override: %+v %v", config, err)
	}
	if config, err = intelConfig("", "", "", "", 0); config != nil || err != nil {
		t.Fatalf("no intel: %+v %v", config, err)
	}
	if _, err = intelConfig("", "", "", "", 7); err == nil {
		t.Fatal("accepted a max age with no intel")
	}
	if _, err = intelConfig("", "", "", t.TempDir(), 0); err == nil || !strings.Contains(err.Error(), "intel update") {
		t.Fatalf("empty cache: %v", err)
	}
}
