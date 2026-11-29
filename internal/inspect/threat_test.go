package inspect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic intelligence that names real product identities with fictional
// CVE numbers, so the fingerprint-to-intel mapping is exercised end to end.
const threatKEV = `{"catalogVersion":"fixture","dateReleased":"2099-01-01","vulnerabilities":[
 {"cveID":"CVE-0000-30001","vendorProject":"Microsoft","product":"Exchange Server","vulnerabilityName":"Fixture Exchange RCE","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Known"},
 {"cveID":"CVE-0000-30002","vendorProject":"F5","product":"BIG-IP","vulnerabilityName":"Fixture BIG-IP Auth Bypass","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Unknown"},
 {"cveID":"CVE-0000-30003","vendorProject":"Microsoft","product":"Windows","vulnerabilityName":"Unrelated","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Unknown"}]}`

const threatFeed = `{"schema":"exploited-tech.v1","generatedAt":"2099-01-01T00:00:00Z","sources":[],"entries":[
 {"cve":"CVE-0000-30001","cpe":"cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*","affectedVersions":[{"introduced":"15.1","fixed":"15.1.2507.39"}]},
 {"cve":"CVE-0000-30004","vendor":"F5","product":"NGINX","affectedVersions":[{"introduced":"1.0","fixed":"1.20.0"}]}]}`

func writeIntel(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func threatObservation(target string, technologies ...Technology) Observation {
	observation := healthyObservation(target)
	observation.Technologies = technologies
	return observation
}

func TestRunAddsThreatContextAndGroupedFindings(t *testing.T) {
	config := DefaultConfig()
	config.Targets = []string{"https://mail.example.com/owa/", "https://vpn.example.com/", "https://www.example.com/"}
	config.Intel = &IntelConfig{KEV: writeIntel(t, "kev.json", threatKEV), Feed: writeIntel(t, "feed.json", threatFeed)}
	collector := collectorFunc(func(_ context.Context, target string, _ Config, _ string) (Observation, []CheckError) {
		switch {
		case strings.Contains(target, "mail."):
			return threatObservation(target, Technology{ID: "microsoft-exchange", Name: "Microsoft Exchange Server (OWA)", Category: "mail", Version: "15.1.2507.6", Confidence: "high", Evidence: []string{"header x-owa-version: 15.1.2507.6"}}), nil
		case strings.Contains(target, "vpn."):
			return threatObservation(target, Technology{ID: "f5-big-ip", Name: "F5 BIG-IP", Category: "edge-appliance", Confidence: "high", Evidence: []string{"cookie name BIGipServerpool"}}), nil
		default:
			return threatObservation(target, Technology{ID: "nginx", Name: "nginx", Category: "web-server", Version: "1.25.3", Confidence: "high", Evidence: []string{"header server: nginx/1.25.3"}},
				Technology{ID: "cloudflare", Name: "Cloudflare", Category: "cdn", Confidence: "high", Evidence: []string{"header cf-ray present"}}), nil
		}
	})
	report, err := Run(context.Background(), "scan", config, collector)
	if err != nil {
		t.Fatal(err)
	}
	threat := report.ThreatContext
	if threat == nil || len(threat.Sources) != 2 || threat.Summary.Technologies != 3 || threat.Summary.MatchedTechnologies != 3 || threat.Summary.InRange != 1 || threat.Summary.OutsideRange != 1 || threat.Summary.KnownRansomware != 1 {
		t.Fatalf("threat context: %+v", threat)
	}
	rules := map[string]Finding{}
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.RuleID, "INSPECTYN_EXPLOITED_TECH") {
			rules[finding.Target+" "+finding.RuleID] = finding
		}
	}
	exchange := rules["https://mail.example.com/owa/ INSPECTYN_EXPLOITED_TECH_VERSION_MATCH"]
	if exchange.Severity != "high" || !strings.Contains(exchange.Evidence, "CVE-0000-30001 (KEV, ransomware use known)") || strings.Contains(exchange.Evidence, "CVE-0000-30003") || !strings.Contains(exchange.Evidence, "exploitability was not tested") {
		t.Fatalf("exchange finding: %+v", exchange)
	}
	bigip := rules["https://vpn.example.com/ INSPECTYN_EXPLOITED_TECH_EXPOSED"]
	if bigip.Severity != "medium" || bigip.State != "Needs review" || !strings.Contains(bigip.Evidence, "No version was observed") {
		t.Fatalf("BIG-IP finding: %+v", bigip)
	}
	nginx := rules["https://www.example.com/ INSPECTYN_EXPLOITED_TECH_OUTSIDE_RANGE"]
	if nginx.Severity != "info" || nginx.State != "Observed" {
		t.Fatalf("nginx finding: %+v", nginx)
	}
	if len(rules) != 3 {
		t.Fatalf("unexpected threat findings: %v", rules)
	}
	if !report.Complete {
		t.Fatal("threat context must not make a report incomplete")
	}
	if code, _ := ReportExitCode(report, "high"); code != 1 {
		t.Fatalf("version-match candidate should reach the high gate, got %d", code)
	}
	if report.Context["threatIntel"] != true || report.Surface == nil {
		t.Fatalf("context: %+v", report.Context)
	}
	encoded, _ := json.Marshal(report)
	if strings.Contains(string(encoded), filepath.Dir(config.Intel.KEV)) {
		t.Fatal("report exposes the intel directory")
	}
	for _, format := range []string{"text", "markdown", "html", "json"} {
		rendered, err := RenderReport(report, format)
		if err != nil || !strings.Contains(string(rendered), "CVE-0000-30001") {
			t.Fatalf("%s render: %v", format, err)
		}
	}
}

func TestRunRejectsBadIntelBeforeCollecting(t *testing.T) {
	config := DefaultConfig()
	config.Targets = []string{"https://example.com/"}
	config.Intel = &IntelConfig{KEV: writeIntel(t, "kev.json", "not json")}
	called := false
	_, err := Run(context.Background(), "scan", config, collectorFunc(func(context.Context, string, Config, string) (Observation, []CheckError) {
		called = true
		return Observation{}, nil
	}))
	if err == nil || called || !strings.Contains(err.Error(), "kev.json") {
		t.Fatalf("bad intel: called=%v err=%v", called, err)
	}
	config.Intel = &IntelConfig{MaxAgeDays: 5}
	if _, err := Run(context.Background(), "scan", config, nil); err == nil {
		t.Fatal("maxAgeDays without files should fail")
	}
}

func TestRunWithoutIntelOmitsThreatContext(t *testing.T) {
	config := DefaultConfig()
	config.Targets = []string{"https://example.com/"}
	report, err := Run(context.Background(), "scan", config, collectorFunc(func(_ context.Context, target string, _ Config, _ string) (Observation, []CheckError) {
		return threatObservation(target, Technology{ID: "microsoft-exchange", Name: "Exchange", Category: "mail", Confidence: "high", Evidence: []string{"x"}}), nil
	}))
	if err != nil || report.ThreatContext != nil || report.Context["threatIntel"] != false {
		t.Fatalf("unexpected threat context: %+v %v", report.ThreatContext, err)
	}
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.RuleID, "INSPECTYN_EXPLOITED") {
			t.Fatalf("threat finding without intel: %+v", finding)
		}
	}
}
