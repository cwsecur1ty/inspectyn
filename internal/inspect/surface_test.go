package inspect

import (
	"strconv"
	"strings"
	"testing"
)

func surfaceNode(surface *Surface, id string) *SurfaceNode {
	for i := range surface.Nodes {
		if surface.Nodes[i].ID == id {
			return &surface.Nodes[i]
		}
	}
	return nil
}

func hasEdge(surface *Surface, from, to, kind string) bool {
	for _, edge := range surface.Edges {
		if edge.From == from && edge.To == to && edge.Type == kind {
			return true
		}
	}
	return false
}

func TestBuildSurfaceRecordsRelatedAssetsWithoutExpandingScope(t *testing.T) {
	names := []string{"www.example.com", "api.example.com", "a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	observations := []Observation{
		{URL: "https://www.example.com/", Hostname: "www.example.com", Addresses: []string{"8.8.8.8"},
			HTTP: &HTTPObservation{Status: 301, Redirect: &RedirectObservation{Status: "recorded", Origin: "https://login.vendor.example", SameHost: false}},
			TLS:  &TLSObservation{Authorized: true, FingerprintSHA256: "aa11", Issuer: "CN=Test CA", DNSNames: names},
			DNS: &DNSObservation{MX: DNSResult{Status: "ok", Records: []string{"10 mx.example.com."}}, NS: &DNSResult{Status: "ok", Records: []string{"ns1.example.net"}},
				CNAME: &DNSResult{Status: "ok", Records: []string{"edge.cdn.example."}}},
			Technologies: []Technology{{ID: "cloudflare", Name: "Cloudflare", Category: "cdn"}, {ID: "nginx", Name: "nginx", Category: "web-server", Version: "1.25.3", Confidence: "high"}},
			Page:         &PageObservation{Status: "analyzed", ThirdPartyOrigins: []OriginReference{{Origin: "https://cdn.vendor.example", Kinds: []string{"script"}, Count: 2}, {Origin: "http://legacy.vendor.example", Kinds: []string{"style"}, Count: 1}}}},
		{URL: "https://api.example.com/health", Hostname: "api.example.com", Addresses: []string{"8.8.4.4"},
			TLS:          &TLSObservation{Authorized: true, FingerprintSHA256: "aa11", DNSNames: names},
			Technologies: []Technology{{ID: "unclaimed-github-pages", Name: "GitHub Pages unclaimed-site response", Category: "unclaimed-resource"}}},
	}
	surface := BuildSurface(observations, []string{"https://www.example.com/", "https://api.example.com/health"}, map[string]bool{"api.example.com": true})
	www, api := surfaceNode(surface, "host:www.example.com"), surfaceNode(surface, "host:api.example.com")
	if www == nil || api == nil || !www.InScope || !api.InScope || api.Attributes["dangling"] == "" || api.Attributes["unclaimed"] == "" {
		t.Fatalf("hosts: %+v %+v", www, api)
	}
	related := surfaceNode(surface, "name:a.example.com")
	if related == nil || related.InScope {
		t.Fatalf("related name must be recorded out of scope: %+v", related)
	}
	checks := [][3]string{
		{"host:www.example.com", "address:8.8.8.8", "resolves-to"},
		{"host:www.example.com", "certificate:aa11", "presents"},
		{"host:api.example.com", "certificate:aa11", "presents"},
		{"certificate:aa11", "host:api.example.com", "covers"},
		{"certificate:aa11", "name:e.example.com", "covers"},
		{"host:www.example.com", "provider:cloudflare", "served-by"},
		{"host:www.example.com", "technology:nginx@1.25.3", "runs"},
		{"host:www.example.com", "origin:https://cdn.vendor.example", "loads-from"},
		{"host:www.example.com", "origin:https://login.vendor.example", "redirects-to"},
		{"host:www.example.com", "mailserver:mx.example.com", "mail-via"},
		{"host:www.example.com", "nameserver:ns1.example.net", "delegated-to"},
		{"host:www.example.com", "alias:edge.cdn.example", "aliases"},
	}
	for _, check := range checks {
		if !hasEdge(surface, check[0], check[1], check[2]) {
			t.Errorf("missing edge %v", check)
		}
	}
	if legacy := surfaceNode(surface, "origin:http://legacy.vendor.example"); legacy == nil || legacy.Attributes["scheme"] != "http" {
		t.Fatalf("plain-http origin not flagged: %+v", legacy)
	}
	summary := surface.Summary
	if summary.Hosts != 2 || summary.SharedCertificates != 1 || summary.RelatedNames != 5 || summary.Providers != 1 || summary.Technologies != 1 || summary.ThirdPartyOrigins != 3 || summary.DanglingCandidates != 1 {
		t.Fatalf("summary: %+v", summary)
	}
	joined := strings.Join(surface.Highlights, "\n")
	if !strings.Contains(joined, "2 hosts present the same certificate") || !strings.Contains(joined, "names 5 hosts outside this run") || !strings.Contains(joined, "dangling") {
		t.Fatalf("highlights: %v", surface.Highlights)
	}
}

func TestBuildSurfaceIsBounded(t *testing.T) {
	names := make([]string, 0, maxSurfaceNodes+10)
	for i := 0; i < maxSurfaceNodes+10; i++ {
		names = append(names, "n"+strconv.Itoa(i)+".example.com")
	}
	surface := BuildSurface([]Observation{{URL: "https://x.example.com/", Hostname: "x.example.com", TLS: &TLSObservation{FingerprintSHA256: "ff", DNSNames: names}}}, []string{"https://x.example.com/"}, nil)
	if !surface.Truncated || len(surface.Nodes) > maxSurfaceNodes || cap(surface.Nodes) != maxSurfaceNodes {
		t.Fatalf("surface not bounded: %d nodes truncated=%v", len(surface.Nodes), surface.Truncated)
	}
}

func TestEvaluateDanglingCandidates(t *testing.T) {
	base := func() Observation {
		return Observation{URL: "https://docs.example.com/", Hostname: "docs.example.com",
			DNS: &DNSObservation{A: DNSResult{Status: "ok", Records: []string{"8.8.8.8"}}, AAAA: DNSResult{Status: "absent", Records: []string{}},
				CNAME: &DNSResult{Status: "ok", Records: []string{"example.github.io."}}}}
	}
	githubByCNAME := Technology{ID: "github-pages", Name: "GitHub Pages", Category: "paas", Evidence: []string{"canonical name example.github.io."}}
	githubByHeader := Technology{ID: "github-pages", Name: "GitHub Pages", Category: "paas", Evidence: []string{"header server: GitHub.com"}}

	observation := base()
	observation.Technologies = []Technology{githubByCNAME, {ID: "unclaimed-github-pages", Name: "GitHub Pages unclaimed-site response", Category: "unclaimed-resource", Evidence: []string{"page body: GitHub Pages missing-site text"}}}
	finding, ok := evaluateDangling(observation, nil)
	if !ok || finding.Severity != "high" || finding.RuleID != "INSPECTYN_DNS_DANGLING_CANDIDATE" || !strings.Contains(finding.Evidence, "GitHub Pages") || !strings.Contains(finding.Evidence, "example.github.io") {
		t.Fatalf("unclaimed page: %+v", finding)
	}

	observation = base()
	observation.DNS.A = DNSResult{Status: "absent", Records: []string{}}
	observation.Technologies = []Technology{githubByCNAME}
	if finding, ok = evaluateDangling(observation, nil); !ok || finding.Severity != "high" || !strings.Contains(finding.Title, "no address") {
		t.Fatalf("no address: %+v", finding)
	}

	observation = base()
	observation.Technologies = []Technology{githubByCNAME}
	failure := []CheckError{{Target: observation.URL, Code: "TLS_CERTIFICATE_INVALID", Message: tlsHostnameMismatch}}
	if finding, ok = evaluateDangling(observation, failure); !ok || finding.Severity != "medium" {
		t.Fatalf("certificate mismatch: %+v", finding)
	}
	if _, ok = evaluateDangling(observation, []CheckError{{Code: "TLS_CERTIFICATE_INVALID", Message: "The TLS certificate has expired."}}); ok {
		t.Fatal("an expired certificate is not a dangling indicator")
	}
	if _, ok = evaluateDangling(observation, nil); ok {
		t.Fatal("a healthy aliased host is not a candidate")
	}

	observation = base()
	observation.DNS.A = DNSResult{Status: "absent", Records: []string{}}
	observation.Technologies = []Technology{githubByHeader}
	if _, ok = evaluateDangling(observation, nil); ok {
		t.Fatal("provider evidence must come from the canonical name")
	}
	observation.Technologies = []Technology{{ID: "cloudflare", Name: "Cloudflare", Category: "cdn", Evidence: []string{"canonical name x.cdn.cloudflare.net."}}}
	if _, ok = evaluateDangling(observation, nil); ok {
		t.Fatal("providers without takeover reports are not candidates")
	}
}
