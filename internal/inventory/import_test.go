package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cwsecur1ty/inspectyn/internal/inspect"
	"github.com/cwsecur1ty/inspectyn/internal/intel"
)

const seenAt = "2026-12-01T10:00:00Z"

var fingerprint = strings.Repeat("ab", 32)

// sample is a report with one of everything the inventory records. Names and
// CVE numbers are fictional.
func sample() inspect.Report {
	ns := inspect.DNSResult{Status: "ok", Records: []string{"ns1.dns.example.net."}}
	cname := inspect.DNSResult{Status: "ok", Records: []string{"app.hosting.example.org."}}
	return inspect.Report{SchemaVersion: 1, Tool: inspect.Tool{Name: "inspectyn", Version: "0.3.0-dev"}, Kind: "scan", GeneratedAt: "2026-12-01T10:00:05Z", Complete: true,
		Targets: []string{"https://app.example.com/"}, Findings: []inspect.Finding{}, Errors: []inspect.CheckError{},
		Observations: []inspect.Observation{{
			URL: "https://app.example.com/", Hostname: "app.example.com", ObservedAt: seenAt, Address: "198.35.26.96", Addresses: []string{"198.35.26.96", "2620:0:860::1"},
			HTTP: &inspect.HTTPObservation{Status: 301, Headers: inspect.HeaderValues{"content-type": {"text/html"}, "strict-transport-security": {"max-age=600"}},
				Cookies:  &inspect.CookieObservation{Status: "ok", Total: 1, Items: []inspect.CookieAttributes{{Name: "sid", Secure: true, HTTPOnly: true, SameSite: "Lax", PathRoot: true}}},
				Redirect: &inspect.RedirectObservation{Status: "recorded", Origin: "https://www.example.co.uk"}},
			TLS: &inspect.TLSObservation{Authorized: true, Protocol: "TLS 1.3", Subject: "CN=app.example.com", Issuer: "CN=Example CA", ValidFrom: "2026-11-01T00:00:00Z", ValidTo: "2027-01-30T00:00:00Z",
				DNSNames: []string{"app.example.com", "*.example.com", "vpn.example.com"}, FingerprintSHA256: fingerprint, SerialNumber: "0a1b", SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048},
			DNS: &inspect.DNSObservation{A: inspect.DNSResult{Status: "ok"}, AAAA: inspect.DNSResult{Status: "ok"}, SPF: inspect.DNSResult{Status: "absent"},
				DMARC: inspect.DNSResult{Status: "ok", Records: []string{"v=DMARC1; p=reject"}}, MX: inspect.DNSResult{Status: "ok", Records: []string{"10 mx.mail.example.net.", "0 ."}}, NS: &ns, CNAME: &cname},
			SecurityTXT: &inspect.SecurityTXTObservation{Status: "present", Expires: "2027-06-01T00:00:00Z"},
			Page:        &inspect.PageObservation{Status: "analyzed", Generator: "ExampleCMS 4", ThirdPartyOrigins: []inspect.OriginReference{{Origin: "https://cdn.example.org", Kinds: []string{"script"}}}},
			Technologies: []inspect.Technology{{ID: "nginx", Name: "nginx", Category: "web-server", Version: "1.24.0", Confidence: "high"},
				{ID: "cloudflare", Name: "Cloudflare", Category: "cdn", Confidence: "high"}, {ID: "heroku-unclaimed", Name: "Heroku no such app", Category: "unclaimed-resource", Confidence: "high"}},
		}},
		ThreatContext: &inspect.ThreatContext{Candidates: []inspect.ExploitCandidate{{Target: "https://app.example.com/", TechnologyID: "nginx", Technology: "nginx",
			Match: intel.Match{CVE: "CVE-0000-10001", Vulnerability: "Example flaw", KEV: &intel.KEVInfo{DateAdded: "2026-11-20", KnownRansomwareUse: "Known"}, EPSS: &intel.EPSSInfo{Score: 0.97, Percentile: 0.999}, Assessment: "in-range"}}}},
		Context: map[string]any{}}
}

// render writes the report the way the CLI saves it.
func render(t *testing.T, report inspect.Report) []byte {
	t.Helper()
	data, err := inspect.RenderReport(report, "json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func load(t *testing.T, store *Store, data []byte) ImportSummary {
	t.Helper()
	summary, err := store.Import(context.Background(), data, now)
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

func same(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got:\n  %s\n want:\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

const (
	objectList = `SELECT id, key, state FROM objects ORDER BY type, id`
	linkList   = `SELECT a.key, l.relation, b.key FROM links l JOIN objects a ON a.id = l.from_id JOIN objects b ON b.id = l.to_id ORDER BY 1, 2, 3`
	valueList  = `SELECT p.name, p.value, p.source FROM current_properties p JOIN objects o ON o.id = p.object_id WHERE o.key = ? ORDER BY 1`
)

func TestImportRecordsWhatAReportSaw(t *testing.T) {
	store := newStore(t)
	data := render(t, sample())
	summary := load(t, store, data)
	same(t, "objects", rows(t, store, objectList),
		"IP-0001|198.35.26.96|", "IP-0002|2620:0:860::1|",
		"DOM-0001|example.com|candidate", "DOM-0002|example.org|candidate", "DOM-0003|example.net|candidate", "DOM-0004|example.co.uk|candidate",
		"CRT-0001|"+fingerprint+"|",
		"HST-0001|app.example.com|candidate", "HST-0002|app.hosting.example.org|candidate", "HST-0003|ns1.dns.example.net|candidate",
		"HST-0004|mx.mail.example.net|candidate", "HST-0005|www.example.co.uk|candidate", "HST-0006|vpn.example.com|candidate",
		"ORI-0001|https://cdn.example.org|", "PRV-0001|cloudflare|", "TEC-0001|nginx|", "VUL-0001|CVE-0000-10001|")
	same(t, "links", rows(t, store, linkList),
		fingerprint+"|covers|app.example.com", fingerprint+"|covers|vpn.example.com",
		"app.example.com|affected-by|CVE-0000-10001", "app.example.com|aliases|app.hosting.example.org", "app.example.com|delegated-to|ns1.dns.example.net",
		"app.example.com|loads-from|https://cdn.example.org", "app.example.com|mail-via|mx.mail.example.net", "app.example.com|part-of|example.com",
		"app.example.com|presents|"+fingerprint, "app.example.com|redirects-to|www.example.co.uk", "app.example.com|resolves-to|198.35.26.96",
		"app.example.com|resolves-to|2620:0:860::1", "app.example.com|runs|nginx", "app.example.com|served-by|cloudflare",
		"app.hosting.example.org|part-of|example.org", "mx.mail.example.net|part-of|example.net", "ns1.dns.example.net|part-of|example.net",
		"vpn.example.com|part-of|example.com", "www.example.co.uk|part-of|example.co.uk")
	same(t, "host properties", rows(t, store, valueList, "app.example.com"),
		"dns.dmarc|v=DMARC1; p=reject|dns", "dns.spf|none|dns",
		"http.cookies|sid: Secure; HttpOnly; SameSite=Lax; Path=/|sweep",
		"http.header.content-security-policy|none|sweep", "http.header.content-security-policy-report-only|none|sweep",
		"http.header.content-type|text/html|sweep", "http.header.permissions-policy|none|sweep",
		"http.header.referrer-policy|none|sweep", "http.header.strict-transport-security|max-age=600|sweep",
		"http.header.x-content-type-options|none|sweep", "http.header.x-frame-options|none|sweep",
		"http.status|301|sweep", "page.generator|ExampleCMS 4|sweep",
		"security-txt|present|sweep", "security-txt.expires|2027-06-01T00:00:00Z|sweep",
		"tls.protocol|TLS 1.3|sweep", "unclaimed-resource|Heroku no such app|sweep")
	same(t, "certificate", rows(t, store, `SELECT name, value FROM properties p JOIN objects o ON o.id = p.object_id WHERE o.type = 'certificate' AND name IN ('issuer', 'key', 'valid-to') ORDER BY 1`),
		"issuer|CN=Example CA", "key|RSA 2048", "valid-to|2027-01-30T00:00:00Z")
	same(t, "vulnerability", rows(t, store, valueList, "CVE-0000-10001"),
		"epss.percentile|0.999|intel", "epss.score|0.97|intel", "kev.added|2026-11-20|intel", "kev.ransomware|Known|intel", "name|Example flaw|intel")
	// A version belongs to the host's link, and a vulnerability is reached
	// through the software it affects.
	same(t, "link properties", rows(t, store, `SELECT b.key, p.name, p.value, p.source FROM properties p JOIN links l ON l.id = p.link_id JOIN objects b ON b.id = l.to_id ORDER BY 1, 2`),
		"CVE-0000-10001|assessment|in-range|intel", "cloudflare|confidence|high|sweep", "nginx|confidence|high|sweep", "nginx|version|1.24.0|sweep")
	if got := one(t, store, `SELECT b.key FROM links l JOIN links v ON v.id = l.via JOIN objects b ON b.id = v.to_id WHERE l.relation = 'affected-by'`); got != "nginx" {
		t.Errorf("affected-by came via %s", got)
	}
	// Every value carries its run and the time it was seen, not imported.
	same(t, "provenance", rows(t, store, `SELECT DISTINCT source, first_confirmed, last_confirmed, run_id FROM properties ORDER BY 1`),
		"dns|2026-12-01T10:00:00.000Z|2026-12-01T10:00:00.000Z|1", "intel|2026-12-01T10:00:05.000Z|2026-12-01T10:00:05.000Z|1", "sweep|2026-12-01T10:00:00.000Z|2026-12-01T10:00:00.000Z|1")
	same(t, "run", rows(t, store, `SELECT kind, complete, report_kind, length(report_sha256) FROM runs`), "import|1|scan|64")
	if summary.Added[Host] != 6 || summary.Added[Apex] != 4 || summary.Known != 0 || summary.Candidates != 10 || summary.Incomplete {
		t.Errorf("summary: %+v", summary)
	}

	// Importing it again finds everything and adds nothing.
	before := rows(t, store, objectList)
	summary = load(t, store, data)
	same(t, "objects after a second import", rows(t, store, objectList), before...)
	if len(summary.Added) != 0 || summary.Known != len(before) {
		t.Errorf("second summary: %+v", summary)
	}
	if got := one(t, store, `SELECT DISTINCT run_id FROM properties`); got != "2" {
		t.Errorf("properties were last confirmed by run %s", got)
	}
}

func TestOlderReportsDoNotReplaceNewerFacts(t *testing.T) {
	at := func(when string, status int) []byte {
		report := sample()
		report.Observations[0].ObservedAt, report.Observations[0].HTTP.Status = when, status
		return render(t, report)
	}
	const value = `SELECT value, first_confirmed, last_confirmed, run_id FROM current_properties WHERE name = 'http.status'`
	const object = `SELECT first_seen, last_seen, run_id FROM objects WHERE key = 'app.example.com'`
	const link = `SELECT first_seen, last_seen, run_id FROM links WHERE relation = 'runs'`
	store := newStore(t)
	load(t, store, at("2026-12-02T00:00:00Z", 200))
	load(t, store, at("2026-12-01T00:00:00Z", 503))
	same(t, "newest first", rows(t, store, value), "200|2026-12-02T00:00:00.000Z|2026-12-02T00:00:00.000Z|1")
	same(t, "seen", rows(t, store, object), "2026-12-01T00:00:00.000Z|2026-12-02T00:00:00.000Z|1")
	load(t, store, at("2026-12-03T00:00:00Z", 503))
	same(t, "a value that returns", rows(t, store, value), "503|2026-12-01T00:00:00.000Z|2026-12-03T00:00:00.000Z|3")
	same(t, "seen again", rows(t, store, object), "2026-12-01T00:00:00.000Z|2026-12-03T00:00:00.000Z|3")
	same(t, "linked again", rows(t, store, link), "2026-12-01T00:00:00.000Z|2026-12-03T00:00:00.000Z|3")
	// A manual value stands even when something newer disagrees.
	if _, err := store.db.Exec(`INSERT INTO properties (object_id, name, value, source, first_confirmed, last_confirmed, run_id) SELECT id, 'http.status', '418', 'manual', '2020-01-01', '2020-01-01', 1 FROM objects WHERE key = 'app.example.com'`); err != nil {
		t.Fatal(err)
	}
	if got := one(t, store, value); !strings.HasPrefix(got, "418|") {
		t.Errorf("manual value: %s", got)
	}
}

// Safety invariant 12, first half: importing approves nothing, and undoes no
// decision already made.
func TestImportApprovesNothing(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	load(t, store, render(t, sample()))
	id := func(kind, key string) string {
		return one(t, store, `SELECT id FROM objects WHERE type = ? AND key = ?`, kind, key)
	}
	if got := rows(t, store, `SELECT id FROM objects WHERE state <> 'candidate'`); len(got) != 0 {
		t.Fatalf("approved by import: %q", got)
	}
	decide := func(object, action string) {
		t.Helper()
		if err := store.Decide(ctx, Decision{ObjectID: object, Action: action, Who: "cam", Why: "test", At: now}); err != nil {
			t.Fatal(err)
		}
	}
	apex, host, ignored := id("apex", "example.com"), id("host", "app.example.com"), id("host", "vpn.example.com")
	decide(apex, Approve)
	decide(host, Approve)
	decide(ignored, Ignore)
	gone := id("host", "www.example.co.uk")
	if _, err := store.db.Exec(`UPDATE objects SET state = 'gone' WHERE id = ?`, gone); err != nil {
		t.Fatal(err)
	}
	history := rows(t, store, `SELECT * FROM approvals`)

	// The report now also names a new host under the approved domain.
	report := sample()
	report.Observations[0].TLS.DNSNames = append(report.Observations[0].TLS.DNSNames, "new.example.com")
	load(t, store, render(t, report))
	for object, want := range map[string]string{apex: Approved, host: Approved, ignored: Ignored, gone: "gone", id("host", "new.example.com"): Candidate} {
		if got := state(t, store, object); got != want {
			t.Errorf("%s is %s, want %s", object, got, want)
		}
	}
	same(t, "approvals", rows(t, store, `SELECT * FROM approvals`), history...)
}

// Safety invariant 12, second half: importing contacts nothing. This package
// can't: it imports nothing that opens a connection, and uses the scanner's
// package only for reports and names. cmd/inspectyn tests the command itself.
func TestImportCannotReachTheNetwork(t *testing.T) {
	failing := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("import looked up a name")
		return nil, net.ErrClosed
	}}
	oldResolver, oldTransport := net.DefaultResolver, http.DefaultTransport
	net.DefaultResolver, http.DefaultTransport = failing, nil
	t.Cleanup(func() { net.DefaultResolver, http.DefaultTransport = oldResolver, oldTransport })
	load(t, newStore(t), render(t, sample()))

	allowed := []string{"ParseReport", "ReportIncomplete", "Version", "ValidHostname", "NormalizeTarget", "IsPublicAddress", "RetainedHeaders", "ProviderRelation",
		"Observation", "DNSObservation", "DNSResult", "HTTPObservation", "TLSObservation", "Technology", "ExploitCandidate", "CookieAttributes"}
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, spec := range file.Imports {
			name, _ := strconv.Unquote(spec.Path.Value)
			if slices.Contains([]string{"net", "net/http", "crypto/tls", "os/exec", "syscall"}, name) || strings.HasSuffix(name, "/intelupdate") || strings.HasSuffix(name, "/webkit") {
				t.Errorf("%s imports %s", path, name)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				if from, ok := selector.X.(*ast.Ident); ok && from.Name == "inspect" && !slices.Contains(allowed, selector.Sel.Name) {
					t.Errorf("%s uses inspect.%s, which may reach the network", path, selector.Sel.Name)
				}
			}
			return true
		})
	}
	if checked < 2 {
		t.Fatalf("checked %d files", checked)
	}
}

func TestImportRefusesReportsItCannotTrust(t *testing.T) {
	limit := maxImportObjects
	maxImportObjects = 100
	t.Cleanup(func() { maxImportObjects = limit })
	names := make([]string, maxImportObjects)
	for i := range names {
		names[i] = fmt.Sprintf("h%d.example.com", i)
	}
	for name, change := range map[string]func(*inspect.Report){
		"review report":   func(r *inspect.Report) { r.Kind = "review" },
		"another tool":    func(r *inspect.Report) { r.Tool.Name = "other" },
		"another schema":  func(r *inspect.Report) { r.SchemaVersion = 2 },
		"future evidence": func(r *inspect.Report) { r.Observations[0].ObservedAt = "2099-01-01T00:00:00Z" },
		"future report":   func(r *inspect.Report) { r.GeneratedAt = "2099-01-01T00:00:00Z" },
		"disguised time":  func(r *inspect.Report) { r.GeneratedAt += "\x1b[2J" },
		"no valid time":   func(r *inspect.Report) { r.Observations[0].ObservedAt = "last Tuesday" },
		"mismatched host": func(r *inspect.Report) { r.Observations[0].Hostname = "bank.example.net" },
		"plain HTTP":      func(r *inspect.Report) { r.Observations[0].URL = "http://app.example.com/" },
		"address as target": func(r *inspect.Report) {
			r.Observations[0].URL, r.Observations[0].Hostname = "https://198.35.26.96/", "198.35.26.96"
		},
		"too many objects": func(r *inspect.Report) { r.Observations[0].TLS.DNSNames = names },
	} {
		t.Run(name, func(t *testing.T) {
			report := sample()
			change(&report)
			data, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			refuse(t, data)
		})
	}
	badHeaders := strings.Replace(string(render(t, sample())), `"max-age=600"`, `7`, 1)
	for name, data := range map[string]string{"empty": "", "not JSON": "<html>", "wrong JSON": `[]`, "empty object": `{}`, "bad headers": badHeaders} {
		t.Run(name, func(t *testing.T) { refuse(t, []byte(data)) })
	}
}

// refuse expects an import to fail and to leave the inventory empty.
func refuse(t *testing.T, data []byte) {
	t.Helper()
	store := newStore(t)
	if _, err := store.Import(context.Background(), data, now); err == nil {
		t.Error("accepted")
	}
	for _, table := range []string{"runs", "objects", "links", "properties", "sequences"} {
		if got := one(t, store, "SELECT count(*) FROM "+table); got != "0" {
			t.Errorf("%s has %s rows", table, got)
		}
	}
}

func TestImportLeavesOutNamesThatAreNotHosts(t *testing.T) {
	report := sample()
	o := &report.Observations[0]
	o.TLS.DNSNames = []string{"*.example.com", "localhost", "bad_name.example.com", "10.0.0.1", "", "x.example.com\x1b[31m", "VPN.Example.COM.", "github.io", "shop.github.io", strings.Repeat("a", 64) + ".example.com"}
	o.Addresses = []string{"not an address", "fe80::1%eth0", "::ffff:198.35.26.96", "10.1.2.3"}
	o.Page.ThirdPartyOrigins = []inspect.OriginReference{{Origin: "javascript:alert(1)"}, {Origin: "https://user:pw@CDN.example.org/path?q=1"}}
	o.TLS.Subject = "CN=\u202eevil\x00\x1b[31m"
	o.Technologies = append(o.Technologies, inspect.Technology{ID: "../etc", Name: "x", Category: "cms"})
	report.ThreatContext.Candidates = append(report.ThreatContext.Candidates,
		inspect.ExploitCandidate{Target: "https://elsewhere.example.com/", TechnologyID: "nginx", Match: intel.Match{CVE: "CVE-0000-20000"}},
		inspect.ExploitCandidate{Target: "https://app.example.com/", TechnologyID: "nginx", Match: intel.Match{CVE: "not a CVE"}})
	// Rendering would clean this report; a hostile file would not be.
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	store := newStore(t)
	load(t, store, data)
	same(t, "hosts", rows(t, store, `SELECT b.key FROM links l JOIN objects b ON b.id = l.to_id WHERE l.relation = 'covers' ORDER BY 1`), "github.io", "shop.github.io", "vpn.example.com")
	// github.io is a public suffix: hosts below it belong to different people.
	same(t, "github.io", rows(t, store, `SELECT key FROM objects WHERE type = 'apex' AND key LIKE '%github.io'`), "shop.github.io")
	same(t, "addresses", rows(t, store, `SELECT o.key, p.value FROM objects o JOIN properties p ON p.object_id = o.id WHERE o.type = 'address' ORDER BY 1`), "10.1.2.3|no", "198.35.26.96|yes")
	same(t, "origins", rows(t, store, `SELECT key FROM objects WHERE type = 'origin'`), "https://cdn.example.org")
	same(t, "subject", rows(t, store, `SELECT value FROM properties WHERE name = 'subject'`), "CN=evil[31m")
	same(t, "software", rows(t, store, `SELECT key FROM objects WHERE type IN ('technology', 'vulnerability') ORDER BY 1`), "CVE-0000-10001", "nginx")
}

func TestFailedChecksRecordNothing(t *testing.T) {
	report := sample()
	o := &report.Observations[0]
	failed := inspect.DNSResult{Status: "error", Error: "DNS_TIMEOUT"}
	o.DNS = &inspect.DNSObservation{SPF: failed, DMARC: failed, MX: failed, NS: &failed, CNAME: &failed}
	o.HTTP, o.TLS, o.Technologies, o.Addresses, o.Address = nil, nil, nil, nil, ""
	o.Page = &inspect.PageObservation{Status: "error"}
	o.SecurityTXT = &inspect.SecurityTXTObservation{Status: "unassessed"}
	report.Complete, report.ThreatContext = false, nil
	store := newStore(t)
	if summary := load(t, store, render(t, report)); !summary.Incomplete || one(t, store, `SELECT complete FROM runs`) != "0" {
		t.Fatalf("summary: %+v", summary)
	}
	same(t, "objects", rows(t, store, `SELECT key FROM objects ORDER BY type`), "example.com", "app.example.com")
	if got := rows(t, store, `SELECT name, value FROM properties`); len(got) != 0 {
		t.Fatalf("recorded from failed checks: %q", got)
	}
}

func TestResponsesAtOtherPathsStayApart(t *testing.T) {
	report := sample()
	health := report.Observations[0]
	health.URL = "https://app.example.com/health"
	health.HTTP = &inspect.HTTPObservation{Status: 204, Headers: inspect.HeaderValues{}}
	report.Observations = append(report.Observations, health)
	store := newStore(t)
	load(t, store, render(t, report))
	same(t, "status", rows(t, store, `SELECT name, value FROM current_properties WHERE name LIKE 'http.status%' ORDER BY 1`), "http.status|301", "http.status /health|204")
}

func TestImportReadsEarlierAndJavaScriptReports(t *testing.T) {
	const start = `{"schemaVersion":1,"generatedAt":"2026-06-01T00:00:00.123456789Z","complete":true,"targets":["https://www.example.com/"],"findings":[],"errors":[],"context":{},
		"observations":[{"url":"https://www.example.com/","hostname":"www.example.com","observedAt":"2026-06-01T00:00:00.000Z",`
	for name, test := range map[string]struct{ report, framing string }{
		"0.2.0": {start + `"address":"198.35.26.96","addresses":["198.35.26.96"],"http":{"status":200,"headers":{"x-frame-options":["DENY"]}},"tls":{"authorized":true,"protocol":"TLS 1.3","validTo":"2026-09-01T00:00:00Z"},
			"dns":{"a":{"status":"ok","records":["198.35.26.96"]},"aaaa":{"status":"absent","records":[]},"spf":{"status":"ok","records":["v=spf1 -all"]},"dmarc":{"status":"absent","records":[]},"mx":{"status":"absent","records":[]}}}],
			"kind":"scan","tool":{"name":"inspectyn","version":"0.2.0"}}`, "DENY"},
		// inspectyn-js writes a header sent once as a string, and no address list.
		"inspectyn-js": {start + `"address":"198.35.26.96","http":{"status":200,"headers":{"x-frame-options":"DENY","content-type":["text/html","text/plain"]}},"tls":{"authorized":true,"protocol":"TLSv1.3","validTo":null},
			"dns":{"spf":{"status":"ok","records":["v=spf1 -all"]},"dmarc":{"status":"absent","records":[]},"mx":{"status":"ok","records":["10 mx.example.com"]}}}],
			"kind":"scan","tool":{"name":"inspectyn","version":"0.2.0"}}`, "DENY"},
		"spectyn recon": {start + `"addresses":["198.35.26.96"],"dns":{"spf":{"status":"ok","records":["v=spf1 -all"]}}}],"kind":"recon","tool":{"name":"spectyn","version":"0.1.0"}}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			store := newStore(t)
			load(t, store, []byte(test.report))
			same(t, "address", rows(t, store, `SELECT key FROM objects WHERE type = 'address'`), "198.35.26.96")
			same(t, "spf", rows(t, store, `SELECT value FROM properties WHERE name = 'dns.spf'`), "v=spf1 -all")
			want := []string{}
			if test.framing != "" {
				want = append(want, test.framing)
			}
			same(t, "framing", rows(t, store, `SELECT value FROM properties WHERE name = 'http.header.x-frame-options'`), want...)
		})
	}
}

func TestIDsGrowPastFourDigitsAndAreNeverReused(t *testing.T) {
	store := newStore(t)
	load(t, store, render(t, sample()))
	// Even if the objects themselves were lost, their numbers stay taken.
	for _, query := range []string{`UPDATE sequences SET last = 9999 WHERE type = 'host'`, `DELETE FROM properties`, `DELETE FROM links WHERE via IS NOT NULL`, `DELETE FROM links`, `DELETE FROM objects`} {
		if _, err := store.db.Exec(query); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	load(t, store, render(t, sample()))
	same(t, "ids", rows(t, store, `SELECT id FROM objects WHERE key IN ('app.example.com', 'example.com') ORDER BY 1`), "DOM-0005", "HST-10000")
}

func TestDefaultPathIsInTheUserDataDirectory(t *testing.T) {
	path, err := DefaultPath()
	if err != nil || !filepath.IsAbs(path) || filepath.Base(path) != "inspectyn.db" {
		t.Fatalf("%q %v", path, err)
	}
	t.Setenv("XDG_DATA_HOME", "relative")
	if path, err := DefaultPath(); err != nil || !filepath.IsAbs(path) {
		t.Fatalf("relative XDG_DATA_HOME: %q %v", path, err)
	}
}
