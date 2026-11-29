package inspect

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cwsecur1ty/inspectyn/internal/intel"
)

func technologyByID(technologies []Technology, id string) *Technology {
	for i := range technologies {
		if technologies[i].ID == id {
			return &technologies[i]
		}
	}
	return nil
}

func TestEmbeddedFingerprintsLoad(t *testing.T) {
	if FingerprintVersion() == "" || len(fingerprints.Technologies) < 50 {
		t.Fatalf("fingerprint set too small: %d", len(fingerprints.Technologies))
	}
	for _, entry := range fingerprints.Technologies {
		if entry.Category == "unclaimed-resource" && entry.Provider == "" {
			t.Fatalf("%s needs a provider", entry.ID)
		}
		if entry.Intel != nil && (len(entry.Intel.Vendors) == 0 || len(entry.Intel.Products) == 0) {
			t.Fatalf("%s has incomplete intel keys", entry.ID)
		}
		if entry.Intel != nil {
			// Product keys match as substrings of normalized intel names, so very
			// short keys (such as "asa", which occurs in "database") misfire.
			for _, product := range entry.Intel.Products {
				if len(intel.Normalize(product)) < 3 {
					t.Fatalf("%s has a product key too short to match safely: %q", entry.ID, product)
				}
			}
		}
	}
}

func TestLoadFingerprintsRejectsUnsafeDefinitions(t *testing.T) {
	cases := []string{
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c","headers":[{"name":"server","pattern":"("}]}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c","headers":[{"name":"Server"}]}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c","cookies":[{"confidence":"high"}]}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c"},{"id":"a","name":"B","category":"c"}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c","headers":[{"name":"server","pattern":"(a)(b)"}]}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c","unknown":true}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"unclaimed-resource","provider":"missing"}]}`,
		`{"version":"x","technologies":[{"id":"a","name":"A","category":"c","headers":[{"name":"server","confidence":"certain"}]}]}`,
	}
	for _, input := range cases {
		if _, _, err := loadFingerprints([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

func TestDetectTechnologiesFromPassiveSignals(t *testing.T) {
	headers := http.Header{}
	headers.Set("Server", "nginx/1.18.0 (Ubuntu)")
	headers.Set("X-OWA-Version", "15.1.2507.6")
	headers.Set("X-Powered-By", "PHP/8.1.2-1ubuntu2.14")
	headers.Set("CF-Ray", "abc123-LHR")
	signals := techSignals{
		Headers:     headers,
		CookieNames: []string{"BIGipServerpool_web", "PHPSESSID"},
		CertIssuer:  "CN=Amazon RSA 2048 M02,O=Amazon,C=US",
		CNAME:       []string{"d111111abcdef8.cloudfront.net."},
		NS:          []string{"ada.ns.cloudflare.com."},
		MX:          []string{"example-com.mail.protection.outlook.com.", "route1.mx.cloudflare.net."},
		Page: &pageFeatures{
			Body:       []byte(`<div id="__next"></div><script id="__NEXT_DATA__">{}</script>`),
			ScriptURLs: []string{"https://cdn.example.net/ajax/libs/jquery/3.4.1/jquery.min.js"},
			Meta:       map[string]string{"generator": "WordPress 6.4.2", "ajs-version-number": "8.5.1"},
		},
	}
	technologies := detectTechnologies(signals)
	expect := map[string]string{"nginx": "1.18.0", "microsoft-exchange": "15.1.2507.6", "php": "8.1.2-1ubuntu2.14", "wordpress": "6.4.2", "jquery": "3.4.1",
		"f5-big-ip": "", "cloudflare": "", "cloudflare-dns": "", "amazon-cloudfront": "", "microsoft-365-mail": "", "aws-acm": "", "nextjs": ""}
	for id, version := range expect {
		technology := technologyByID(technologies, id)
		if technology == nil {
			t.Fatalf("missing %s in %+v", id, technologies)
		}
		if technology.Version != version {
			t.Errorf("%s version = %q, want %q", id, technology.Version, version)
		}
		if technology.Confidence == "" || len(technology.Evidence) == 0 {
			t.Errorf("%s lacks confidence or evidence: %+v", id, technology)
		}
	}
	if technologyByID(technologies, "atlassian-confluence") != nil {
		t.Fatal("versionMeta alone must not identify a product")
	}
	bigip := technologyByID(technologies, "f5-big-ip")
	if bigip.Evidence[0] != "cookie name BIGipServerpool_web" || bigip.Confidence != "high" {
		t.Fatalf("cookie evidence: %+v", bigip)
	}
	cloudflare := technologyByID(technologies, "cloudflare")
	if cloudflare.Confidence != "high" || len(cloudflare.Evidence) != 1 || cloudflare.Category != "cdn" {
		t.Fatalf("CDN evidence: %+v", cloudflare)
	}
	if dns := technologyByID(technologies, "cloudflare-dns"); dns.Category != "dns" || !strings.HasPrefix(dns.Evidence[0], "nameserver ") {
		t.Fatalf("DNS hosting must be separate from CDN proxying: %+v", dns)
	}
	exchange := technologyByID(technologies, "microsoft-exchange")
	if exchange.Category != "mail" {
		t.Fatalf("exchange: %+v", exchange)
	}
	routing := technologyByID(technologies, "cloudflare-email-routing")
	if routing == nil || routing.Category != "email-provider" {
		t.Fatalf("Cloudflare Email Routing from MX route1.mx.cloudflare.net.: %+v", routing)
	}
}

func TestVersionMetaAppliesOnlyAfterIdentification(t *testing.T) {
	headers := http.Header{}
	headers.Set("X-Confluence-Request-Time", "1700000000000")
	technologies := detectTechnologies(techSignals{Headers: headers, Page: &pageFeatures{Meta: map[string]string{"ajs-version-number": "8.5.1"}}})
	confluence := technologyByID(technologies, "atlassian-confluence")
	if confluence == nil || confluence.Version != "8.5.1" || !strings.Contains(strings.Join(confluence.Evidence, " "), "ajs-version-number") {
		t.Fatalf("confluence: %+v", technologies)
	}
}

func TestDetectTechnologiesBoundsUntrustedValues(t *testing.T) {
	headers := http.Header{}
	headers.Set("Server", "nginx/"+strings.Repeat("9", 200))
	headers.Set("X-Jenkins", "2.400\x1b[31m")
	technologies := detectTechnologies(techSignals{Headers: headers})
	nginx := technologyByID(technologies, "nginx")
	if nginx == nil || nginx.Version != "" || len(nginx.Evidence[0]) > 200 {
		t.Fatalf("oversized version accepted: %+v", nginx)
	}
	jenkins := technologyByID(technologies, "jenkins")
	if jenkins == nil || strings.ContainsRune(strings.Join(jenkins.Evidence, ""), 0x1b) {
		t.Fatalf("control characters retained: %+v", jenkins)
	}
}
