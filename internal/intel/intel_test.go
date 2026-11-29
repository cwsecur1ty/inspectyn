package intel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func write(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// All fixtures are synthetic. CVE numbers use the reserved-looking 0000 year
// space so they cannot be confused with real advisories.
const kevFixture = `{"catalogVersion":"2026.11.28","dateReleased":"2026-11-28T15:00:00.000Z","vulnerabilities":[
 {"cveID":"CVE-0000-10001","vendorProject":"Example Vendor","product":"Edge Gateway","vulnerabilityName":"Example Gateway Auth Bypass","dateAdded":"2026-10-01","knownRansomwareCampaignUse":"Known"},
 {"cveID":"CVE-0000-10002","vendorProject":"Example Vendor","product":"Edge Gateway and Policy Gateway","vulnerabilityName":"Example Gateway Command Injection","dateAdded":"2026-11-01","knownRansomwareCampaignUse":"Unknown"},
 {"cveID":"CVE-0000-10003","vendorProject":"Other Vendor","product":"Edge Gateway","vulnerabilityName":"Unrelated","dateAdded":"2026-11-01","knownRansomwareCampaignUse":"Unknown"}]}`

const epssFixture = "#model_version:v2026.01.01,score_date:2026-11-27T00:00:00+0000\ncve,epss,percentile\nCVE-0000-10001,0.97000,0.99900\nCVE-0000-10002,0.12000,0.80000\n"

const feedFixture = `{"schema":"exploited-tech.v1","generatedAt":"2026-11-20T00:00:00Z",
 "sources":[{"id":"cisa-kev","url":"https://example.org/kev.json","retrievedAt":"2026-11-20T00:00:00Z","sha256":"abc","licence":"CC0"},{"id":"bad","url":"javascript:alert(1)"}],
 "entries":[
  {"cve":"CVE-0000-10001","vendor":"Example Vendor","product":"Edge Gateway","cpe":"cpe:2.3:a:examplevendor:edge_gateway:*:*:*:*:*:*:*:*",
   "affectedVersions":[{"introduced":"1.0","fixed":"1.4.2"}],
   "actors":[{"id":"actor-1","name":"Synthetic Panda","attribution":{"state":"assessed","source":"Example","url":"https://example.org/a"}}],
   "briefing":"https://example.org/briefings/1","lastChecked":"2026-11-20T00:00:00Z"},
  {"cve":"CVE-0000-20001","cpe":"cpe:2.3:a:examplevendor:edge_gateway:*:*:*:*:*:*:*:*","affectedVersions":[{"introduced":"2.0","lastAffected":"2.1.9"}],"briefing":"http://insecure.example.org/"}
 ]}`

var gateway = Product{Vendors: []string{"example vendor"}, Products: []string{"edge gateway"}, CPEs: []string{"cpe:2.3:a:examplevendor:edge_gateway"}}

func TestLoadRecordsProvenanceWithoutDirectories(t *testing.T) {
	set, err := Load(Paths{KEV: write(t, "kev.json", kevFixture), EPSS: write(t, "epss.csv", epssFixture), Feed: write(t, "feed.json", feedFixture)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Sources) != 3 || set.MaxAgeDays != DefaultMaxAge {
		t.Fatalf("sources: %+v", set.Sources)
	}
	kev, epss, feed := set.Sources[0], set.Sources[1], set.Sources[2]
	if kev.File != "kev.json" || len(kev.SHA256) != 64 || kev.Entries != 3 || kev.Version != "2026.11.28" || kev.AgeDays == nil || *kev.AgeDays != 0 || kev.Stale {
		t.Fatalf("kev source: %+v", kev)
	}
	if epss.Entries != 2 || epss.Version != "v2026.01.01" || !strings.HasPrefix(epss.SnapshotDate, "2026-11-27") || *epss.AgeDays != 2 {
		t.Fatalf("epss source: %+v", epss)
	}
	if feed.Entries != 2 || len(feed.Upstream) != 2 || feed.Upstream[0].URL != "https://example.org/kev.json" || feed.Upstream[1].URL != "" {
		t.Fatalf("feed source: %+v", feed)
	}
	for _, source := range set.Sources {
		if strings.ContainsAny(source.File, `/\`) {
			t.Fatalf("source path leaked: %q", source.File)
		}
	}
}

func TestMatchAssessesVersionsWithoutOverclaiming(t *testing.T) {
	set, err := Load(Paths{KEV: write(t, "kev.json", kevFixture), EPSS: write(t, "epss.csv", epssFixture), Feed: write(t, "feed.json", feedFixture)}, now)
	if err != nil {
		t.Fatal(err)
	}
	product := gateway
	product.Version = "1.3.0"
	matches := set.Match(product)
	byCVE := map[string]Match{}
	for _, match := range matches {
		byCVE[match.CVE] = match
	}
	if _, ok := byCVE["CVE-0000-10003"]; ok {
		t.Fatal("matched a different vendor's product")
	}
	first := byCVE["CVE-0000-10001"]
	if first.Assessment != "in-range" || first.Method != "cpe" || first.KEV == nil || first.KEV.KnownRansomwareUse != "Known" || first.EPSS == nil || first.EPSS.Score != 0.97 || len(first.Actors) != 1 || first.Briefing == "" || !first.InFeed {
		t.Fatalf("in-range candidate: %+v", first)
	}
	if !strings.Contains(first.AssessmentReason, "backport") {
		t.Fatalf("assessment reason should caution about backports: %q", first.AssessmentReason)
	}
	second := byCVE["CVE-0000-10002"]
	if second.Assessment != "not-assessable" || second.Method != "vendor-product" || !strings.Contains(second.AssessmentReason, "KEV lists affected products") {
		t.Fatalf("KEV-only candidate: %+v", second)
	}
	third := byCVE["CVE-0000-20001"]
	if third.Assessment != "outside-range" || third.KEV != nil || third.Briefing != "" {
		t.Fatalf("feed-only candidate: %+v", third)
	}
	if matches[0].CVE != "CVE-0000-10001" || matches[len(matches)-1].CVE != "CVE-0000-20001" {
		t.Fatalf("order: %v", []string{matches[0].CVE, matches[len(matches)-1].CVE})
	}
	product.Version = ""
	for _, match := range set.Match(product) {
		if match.Assessment != "not-assessable" || !strings.Contains(match.AssessmentReason, "No version") {
			t.Fatalf("missing version must be not-assessable: %+v", match)
		}
	}
	product.Version = "1.3.0-custom"
	if match := set.Match(product)[0]; match.CVE != "CVE-0000-10001" || match.Assessment != "in-range" {
		t.Fatalf("suffix inside clear numeric range: %+v", match)
	}
	product.Version = "1.4.2"
	if match := set.Match(product); match[0].Assessment == "in-range" {
		t.Fatalf("fixed version reported in range: %+v", match[0])
	}
}

func TestStaleAndUndatedSourcesAreFlaggedNotFailed(t *testing.T) {
	old := strings.Replace(kevFixture, "2026-11-28T15:00:00.000Z", "2026-09-01", 1)
	set, err := Load(Paths{KEV: write(t, "kev.json", old), MaxAgeDays: 30}, now)
	if err != nil || !set.Sources[0].Stale || *set.Sources[0].AgeDays != 89 {
		t.Fatalf("stale: %+v %v", set.Sources, err)
	}
	undated := strings.Replace(kevFixture, `"dateReleased":"2026-11-28T15:00:00.000Z",`, "", 1)
	set, err = Load(Paths{KEV: write(t, "kev.json", undated)}, now)
	if err != nil || !set.Sources[0].Undated || set.Sources[0].Stale || set.Sources[0].AgeDays != nil {
		t.Fatalf("undated: %+v %v", set.Sources, err)
	}
}

func TestMalformedIntelFailsClosed(t *testing.T) {
	cases := map[string]Paths{
		"kev json":       {KEV: write(t, "a.json", `{"vulnerabilities":`)},
		"kev missing":    {KEV: write(t, "b.json", `{"catalogVersion":"x"}`)},
		"kev cve":        {KEV: write(t, "c.json", `{"vulnerabilities":[{"cveID":"CVE-12"}]}`)},
		"epss header":    {EPSS: write(t, "d.csv", "id,score\nCVE-0000-1000,0.1\n")},
		"epss score":     {EPSS: write(t, "e.csv", "cve,epss,percentile\nCVE-0000-10001,1.5,0.1\n")},
		"feed schema":    {Feed: write(t, "f.json", `{"schema":"exploited-tech.v2","entries":[]}`)},
		"feed entries":   {Feed: write(t, "g.json", `{"schema":"exploited-tech.v1"}`)},
		"feed identity":  {Feed: write(t, "h.json", `{"schema":"exploited-tech.v1","entries":[{"cve":"CVE-0000-10001"}]}`)},
		"not utf8":       {KEV: write(t, "i.json", "\xff\xfe")},
		"missing file":   {KEV: filepath.Join(t.TempDir(), "absent.json")},
		"directory":      {KEV: t.TempDir()},
		"max age":        {KEV: write(t, "j.json", kevFixture), MaxAgeDays: 4000},
		"negative age":   {KEV: write(t, "k.json", kevFixture), MaxAgeDays: -1},
		"feed bad epss":  {Feed: write(t, "l.json", `{"schema":"exploited-tech.v1","entries":[{"cve":"CVE-0000-10001","vendor":"a","product":"b","epss":{"score":2}}]}`)},
		"epss short row": {EPSS: write(t, "m.csv", "cve,epss,percentile\nCVE-0000-10001,0.1\n")},
	}
	for name, paths := range cases {
		if _, err := Load(paths, now); err == nil {
			t.Errorf("%s: expected failure", name)
		} else if strings.Contains(err.Error(), t.TempDir()[:5]) && strings.Contains(err.Error(), string(filepath.Separator)) {
			t.Errorf("%s: error exposes a path: %v", name, err)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"1.2.3", "1.2.3", 0, true}, {"1.2", "1.2.0", 0, true}, {"1.10", "1.9", 1, true}, {"v2.0", "2.0.1", -1, true},
		{"15.1.2507.6", "15.1.2507.39", -1, true}, {"1.2.3-rc1", "1.2.3", 0, false}, {"1.2.4-rc1", "1.2.3", 1, true},
		{"abc", "1.0", 0, false}, {"1.0+deb11u2", "1.0+deb11u2", 0, true}, {"", "1.0", 0, false},
	}
	for _, c := range cases {
		cmp, ok := CompareVersions(c.a, c.b)
		if cmp != c.cmp || ok != c.ok {
			t.Errorf("CompareVersions(%q, %q) = %d %v, want %d %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
	if _, ok := InRange("1.0", Range{}); ok {
		t.Fatal("unbounded range must not be assessable")
	}
	if inside, ok := InRange("3.0", Range{Introduced: "2.0"}); !inside || !ok {
		t.Fatal("open-ended range")
	}
	if inside, ok := InRange("2.1.9", Range{Introduced: "0", LastAffected: "2.1.9"}); !inside || !ok {
		t.Fatal("lastAffected is inclusive")
	}
}

func TestNormalizeAndCPE(t *testing.T) {
	if Normalize(" Palo Alto Networks ") != "paloaltonetworks" || Normalize("Internet Information Services (IIS)") != "internetinformationservicesiis" {
		t.Fatal("normalize")
	}
	if cpeKey(`cpe:2.3:a:joomla:joomla\!:*`) != "joomla:joomla" || cpeKey("cpe:/a:old:format") != "" {
		t.Fatal("cpe parsing")
	}
}
