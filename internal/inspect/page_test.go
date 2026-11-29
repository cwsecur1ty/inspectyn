package inspect

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestAnalyzePageInventoriesThirdPartyOriginsOnly(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/login")
	body := []byte(`<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2">
<meta property="og:site_name" content="Example">
<!-- <script src="https://commented.example.net/x.js"></script> -->
<script src="/static/app.js"></script>
<script src="https://cdn.example.net/lib/jquery-3.5.1.min.js?token=SECRET" integrity="sha384-abc"></script>
<script SRC='//cdn.example.net/other.js'></script>
<script>var s = '<script src="https://inline.example.net/evil.js"></script>';</script>
<link rel="stylesheet" href="https://fonts.example.org/css">
<link rel="preconnect" href="https://api.example.io">
<link rel="icon" href="https://icons.example.org/favicon.ico">
<iframe src="https://user:pass@widgets.example.com/embed#frag"></iframe>
<form action="https://forms.example.com/submit"></form>
<a href="https://links.example.com/">ignored</a>
<script src="javascript:alert(1)"></script><script src="data:text/javascript,1"></script>
<textarea><script src="https://textarea.example.net/x.js"></script></textarea>
</head></html>`)
	page, features := analyzePage(body, false, base)
	if page.Status != "analyzed" || page.BytesRead != len(body) || page.Generator != "WordPress 6.4.2" {
		t.Fatalf("page summary: %+v", page)
	}
	if page.ExternalScripts != 2 || page.ExternalScriptsWithIntegrity != 1 {
		t.Fatalf("script counts: %+v", page)
	}
	origins := map[string][]string{}
	for _, origin := range page.ThirdPartyOrigins {
		origins[origin.Origin] = origin.Kinds
	}
	want := map[string][]string{
		"https://cdn.example.net":     {"script"},
		"https://fonts.example.org":   {"style"},
		"https://api.example.io":      {"preconnect"},
		"https://widgets.example.com": {"frame"},
		"https://forms.example.com":   {"form"},
	}
	if !reflect.DeepEqual(origins, want) {
		t.Fatalf("origins = %v", origins)
	}
	encoded := fmt.Sprintf("%+v", page)
	for _, secret := range []string{"SECRET", "user:pass", "frag", "inline.example.net", "commented.example.net", "textarea.example.net", "links.example.com"} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("page observation retained %q: %s", secret, encoded)
		}
	}
	if len(features.ScriptURLs) != 3 || features.ScriptURLs[1] != "https://cdn.example.net/lib/jquery-3.5.1.min.js" {
		t.Fatalf("script URLs = %v", features.ScriptURLs)
	}
	if features.Meta["generator"] != "WordPress 6.4.2" || features.Meta["og:site_name"] != "Example" {
		t.Fatalf("meta = %v", features.Meta)
	}
}

func TestAnalyzePageHonoursBaseAndBounds(t *testing.T) {
	base, _ := url.Parse("https://www.example.com/")
	var body strings.Builder
	body.WriteString(`<base href="https://assets.example.net/v1/"><script src="app.js"></script>`)
	for i := 0; i < maxPageOrigins+20; i++ {
		fmt.Fprintf(&body, `<script src="https://cdn%d.example.org/x.js"></script>`, i)
	}
	body.WriteString(`<script src="https://unterminated.example.org/x.js`)
	page, _ := analyzePage([]byte(body.String()), true, base)
	if page.Status != "truncated" || !page.OriginsTruncated || len(page.ThirdPartyOrigins) != maxPageOrigins {
		t.Fatalf("bounds: status=%s truncated=%v origins=%d", page.Status, page.OriginsTruncated, len(page.ThirdPartyOrigins))
	}
	if page.ThirdPartyOrigins[0].Origin != "https://assets.example.net" {
		t.Fatalf("base href not applied: %v", page.ThirdPartyOrigins[0])
	}
}

func TestParseTagHandlesMalformedInput(t *testing.T) {
	for _, input := range []string{"<", "<1>", "<script", "<script src=", `<script src="x`, "<a b='c", "<!-- open", "<meta name=generator content=Ghost>"} {
		page, _ := analyzePage([]byte(input), false, &url.URL{Scheme: "https", Host: "example.com", Path: "/"})
		if page == nil || page.ThirdPartyOrigins == nil {
			t.Fatalf("%q produced nil output", input)
		}
	}
	page, _ := analyzePage([]byte("<meta name=generator content=Ghost>"), false, &url.URL{Scheme: "https", Host: "example.com", Path: "/"})
	if page.Generator != "Ghost" {
		t.Fatalf("unquoted attribute: %+v", page)
	}
}
