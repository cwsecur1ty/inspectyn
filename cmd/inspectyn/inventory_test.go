package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwsecur1ty/inspectyn/internal/inspect"
)

// noNetwork fails the test if anything resolves a name or opens a connection.
func noNetwork(t *testing.T) *inspect.Collector {
	t.Helper()
	fail := func() { t.Error("the command used the network") }
	return &inspect.Collector{Resolver: failingResolver{fail}, DialContext: func(context.Context, string, string) (net.Conn, error) {
		fail()
		return nil, net.ErrClosed
	}}
}

type failingResolver struct{ fail func() }

func (r failingResolver) LookupIP(context.Context, string, string) ([]net.IP, error) {
	r.fail()
	return nil, net.ErrClosed
}

func (r failingResolver) LookupTXT(context.Context, string) ([]string, error) {
	r.fail()
	return nil, net.ErrClosed
}

func (r failingResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	r.fail()
	return nil, net.ErrClosed
}

func (r failingResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	r.fail()
	return nil, net.ErrClosed
}

func (r failingResolver) LookupCNAME(context.Context, string) (string, error) {
	r.fail()
	return "", net.ErrClosed
}

func savedReport(t *testing.T, dir, name, host string) string {
	t.Helper()
	data, err := json.Marshal(inspect.Report{SchemaVersion: 1, Tool: inspect.Tool{Name: "inspectyn", Version: "0.3.0-dev"}, Kind: "scan", GeneratedAt: "2026-12-01T00:00:00Z", Complete: true,
		Targets: []string{"https://" + host + "/"}, Observations: []inspect.Observation{{URL: "https://" + host + "/", Hostname: host, ObservedAt: "2026-12-01T00:00:00Z", Addresses: []string{"198.35.26.96"},
			HTTP: &inspect.HTTPObservation{Status: 200, Headers: inspect.HeaderValues{}}}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Safety invariant 12: importing a report contacts nothing and approves
// nothing. internal/inventory covers the approvals in detail.
func TestInventoryImportContactsAndApprovesNothing(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "data", "inventory.db")
	first, second := savedReport(t, dir, "first.json", "app.example.com"), savedReport(t, dir, "second.json", "www.example.com")
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runWithCollector(context.Background(), append([]string{"inventory", "import"}, args...), &stdout, &stderr, noNetwork(t))
		return code, stdout.String(), stderr.String()
	}
	code, out, errOut := run(first, second, "--db", db) // flags may follow the files
	if code != 0 || errOut != "" {
		t.Fatalf("import: %d %q", code, errOut)
	}
	for _, want := range []string{"new: 1 host, 1 apex domain, 1 address; already known: 0", "new: 1 host; already known: 2", "Nothing was contacted or approved. Waiting for review: 3 candidates.", db} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	code, out, _ = run("--db="+db, first)
	if code != 0 || !strings.Contains(out, "nothing new; already known: 3") {
		t.Fatalf("again: %d %q", code, out)
	}

	// A file that fails doesn't stop the others, and the exit code says so.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run("--db", db, bad, filepath.Join(dir, "missing.json"), second)
	if code != 2 || strings.Count(errOut, "was not imported") != 2 || !strings.Contains(out, "second.json") || strings.Contains(out, "Nothing was contacted") {
		t.Fatalf("partial: %d %q %q", code, out, errOut)
	}

	for _, args := range [][]string{{}, {"--db", db}, {"--db", "", first}, {"--db", db, "--db", db, first}, {"--format", "json", first}, {"--db", dir, first}, {"--db", bad, first}} {
		if code, out, errOut := run(args...); code != 2 || out != "" || errOut == "" {
			t.Errorf("%v => %d %q %q", args, code, out, errOut)
		}
	}
	if data, _ := os.ReadFile(bad); string(data) != "{}" {
		t.Fatal("--db overwrote another file")
	}
	if code, _, _ := invoke("inventory", "list"); code != 2 {
		t.Error("accepted an unknown inventory command")
	}
	if code, out, _ := invoke("inventory", "import", "--help"); code != 0 || !strings.Contains(out, "inventory import") {
		t.Errorf("help: %d", code)
	}
}

// answeringCollector finds an address for every target.
type answeringCollector struct{}

func (answeringCollector) Collect(_ context.Context, target string, _ inspect.Config, _ string) (inspect.Observation, []inspect.CheckError) {
	return inspect.Observation{URL: target, Hostname: "app.example.com", ObservedAt: "2026-12-01T00:00:00Z", Addresses: []string{"198.35.26.96"},
		DNS: &inspect.DNSObservation{SPF: inspect.DNSResult{Status: "absent"}, DMARC: inspect.DNSResult{Status: "absent"}, MX: inspect.DNSResult{Status: "absent"}}}, nil
}

// A report saved by this version's own commands imports, failures included.
func TestInventoryImportsWhatScanAndReconSave(t *testing.T) {
	dir := t.TempDir()
	answered, failed := filepath.Join(dir, "recon.json"), filepath.Join(dir, "scan.json")
	var stdout, stderr bytes.Buffer
	if code := runWithCollector(context.Background(), []string{"recon", "-u", "app.example.com", "--format", "json", "--out", answered, "--fail-on", "none"}, &stdout, &stderr, answeringCollector{}); code == 2 {
		t.Fatalf("recon: %s", stderr.String())
	}
	invoke("scan", "-u", "https://app.example.com", "--format", "json", "--out", failed)
	code, out, errOut := invoke("inventory", "import", answered, failed, "--db", filepath.Join(dir, "inventory.db"))
	if code != 0 || errOut != "" || !strings.Contains(out, "new: 1 host, 1 apex domain, 1 address") || strings.Count(out, "The report is incomplete.") != 1 {
		t.Fatalf("import: %d %q %q", code, out, errOut)
	}
}

// Naming a target is its own approval, but a scan leaves the inventory alone.
func TestScanWritesNothingToTheInventory(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"LocalAppData", "XDG_DATA_HOME", "HOME"} {
		t.Setenv(name, home)
	}
	invoke("scan", "-u", "https://example.com")
	err := filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			t.Errorf("scan wrote %s", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
