package inspect

import (
	"bytes"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

// Page analysis reads only the body of the endpoint response that the scan has
// already requested. It makes no extra requests, does not execute scripts and
// never retains the body. Only bounded, derived metadata is reported.
const (
	maxPageBytes        = 512 * 1024
	maxPageOrigins      = 100
	maxPageMeta         = 64
	maxPageScriptURLs   = 200
	maxPageAttribute    = 2048
	maxPageMetaValue    = 256
	maxPageGeneratorLen = 160
)

type PageObservation struct {
	Status                       string            `json:"status"`
	Reason                       string            `json:"reason,omitempty"`
	BytesRead                    int               `json:"bytesRead"`
	Generator                    string            `json:"generator,omitempty"`
	ExternalScripts              int               `json:"externalScripts"`
	ExternalScriptsWithIntegrity int               `json:"externalScriptsWithIntegrity"`
	ThirdPartyOrigins            []OriginReference `json:"thirdPartyOrigins"`
	OriginsTruncated             bool              `json:"originsTruncated,omitempty"`
}

type OriginReference struct {
	Origin string   `json:"origin"`
	Kinds  []string `json:"kinds"`
	Count  int      `json:"count"`
}

// pageFeatures is transient evidence used for fingerprinting. Script URLs and
// meta values stay in memory for the duration of one collection.
type pageFeatures struct {
	Body       []byte
	ScriptURLs []string
	Meta       map[string]string
}

var pageSkippedContent = map[string]string{"script": "</script", "style": "</style", "textarea": "</textarea", "title": "</title"}

func skippedPage(reason string) *PageObservation {
	return &PageObservation{Status: "skipped", Reason: reason, ThirdPartyOrigins: []OriginReference{}}
}

// analyzePage parses a bounded HTML document without building a DOM. It
// recognizes only the elements needed for passive inventory.
func analyzePage(body []byte, truncated bool, base *url.URL) (*PageObservation, *pageFeatures) {
	page := &PageObservation{Status: "analyzed", BytesRead: len(body), ThirdPartyOrigins: []OriginReference{}}
	if truncated {
		page.Status = "truncated"
	}
	features := &pageFeatures{Body: body, Meta: map[string]string{}}
	host := strings.ToLower(base.Hostname())
	documentBase := base
	baseSeen := false
	origins := map[string]*OriginReference{}
	addOrigin := func(raw, kind string) (*url.URL, bool) {
		resolved := resolvePageURL(documentBase, raw)
		if resolved == nil {
			return nil, false
		}
		if strings.ToLower(resolved.Hostname()) == host {
			return resolved, false
		}
		origin := resolved.Scheme + "://" + strings.ToLower(resolved.Host)
		entry := origins[origin]
		if entry == nil {
			if len(origins) >= maxPageOrigins {
				page.OriginsTruncated = true
				return resolved, true
			}
			entry = &OriginReference{Origin: origin, Kinds: []string{}}
			origins[origin] = entry
		}
		entry.Count++
		if !containsString(entry.Kinds, kind) {
			entry.Kinds = append(entry.Kinds, kind)
		}
		return resolved, true
	}
	for i := 0; i < len(body); {
		start := bytes.IndexByte(body[i:], '<')
		if start < 0 {
			break
		}
		i += start
		if bytes.HasPrefix(body[i:], []byte("<!--")) {
			end := bytes.Index(body[i+4:], []byte("-->"))
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		name, attributes, next := parseTag(body, i)
		if next <= i {
			i++
			continue
		}
		i = next
		switch name {
		case "base":
			if href := attributes["href"]; href != "" && !baseSeen {
				if resolved := resolvePageURL(base, href); resolved != nil {
					documentBase = resolved
				}
				baseSeen = true
			}
		case "script":
			if src := attributes["src"]; src != "" {
				resolved, external := addOrigin(src, "script")
				if resolved != nil && len(features.ScriptURLs) < maxPageScriptURLs {
					features.ScriptURLs = append(features.ScriptURLs, resolved.String())
				}
				if external {
					page.ExternalScripts++
					if _, ok := attributes["integrity"]; ok {
						page.ExternalScriptsWithIntegrity++
					}
				}
			}
		case "link":
			rel := " " + strings.ToLower(attributes["rel"]) + " "
			kind := ""
			switch {
			case strings.Contains(rel, " stylesheet "):
				kind = "style"
			case strings.Contains(rel, " preconnect ") || strings.Contains(rel, " dns-prefetch "):
				kind = "preconnect"
			case strings.Contains(rel, " modulepreload ") || strings.Contains(rel, " preload "):
				kind = "preload"
			case strings.Contains(rel, " manifest "):
				kind = "manifest"
			}
			if kind != "" && attributes["href"] != "" {
				addOrigin(attributes["href"], kind)
			}
		case "iframe", "frame":
			if src := attributes["src"]; src != "" {
				addOrigin(src, "frame")
			}
		case "form":
			if action := attributes["action"]; action != "" {
				addOrigin(action, "form")
			}
		case "meta":
			key := strings.ToLower(attributes["name"])
			if key == "" {
				key = strings.ToLower(attributes["property"])
			}
			if key != "" && len(key) <= 64 && len(features.Meta) < maxPageMeta {
				if _, exists := features.Meta[key]; !exists {
					features.Meta[key] = boundedPageText(attributes["content"], maxPageMetaValue)
				}
			}
		}
		// Browsers treat these elements as raw text even when a start tag ends in "/>".
		if closing, ok := pageSkippedContent[name]; ok {
			end := indexFold(body[i:], closing)
			if end < 0 {
				break
			}
			i += end
		}
	}
	if generator := features.Meta["generator"]; generator != "" {
		page.Generator = boundedPageText(generator, maxPageGeneratorLen)
	}
	for _, entry := range origins {
		sort.Strings(entry.Kinds)
		page.ThirdPartyOrigins = append(page.ThirdPartyOrigins, *entry)
	}
	sort.Slice(page.ThirdPartyOrigins, func(a, b int) bool {
		return page.ThirdPartyOrigins[a].Origin < page.ThirdPartyOrigins[b].Origin
	})
	return page, features
}

func indexFold(data []byte, needle string) int {
	n := len(needle)
	for i := 0; i+n <= len(data); i++ {
		if bytes.EqualFold(data[i:i+n], []byte(needle)) {
			return i
		}
	}
	return -1
}

// parseTag reads one start tag at body[at] ('<'). It returns a lowercase tag
// name, lowercase attribute names with decoded values, and the index after '>'.
func parseTag(body []byte, at int) (string, map[string]string, int) {
	i := at + 1
	if i >= len(body) || !isASCIILetter(body[i]) {
		return "", nil, at + 1
	}
	nameStart := i
	for i < len(body) && (isASCIILetter(body[i]) || (body[i] >= '0' && body[i] <= '9')) {
		i++
	}
	name := strings.ToLower(string(body[nameStart:i]))
	attributes := map[string]string{}
	for i < len(body) {
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			return name, attributes, len(body)
		}
		if body[i] == '>' {
			return name, attributes, i + 1
		}
		if body[i] == '/' {
			i++
			continue
		}
		keyStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '>' && body[i] != '/' {
			i++
		}
		key := strings.ToLower(string(body[keyStart:i]))
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		value := ""
		if i < len(body) && body[i] == '=' {
			i++
			for i < len(body) && isHTMLSpace(body[i]) {
				i++
			}
			if i < len(body) && (body[i] == '"' || body[i] == '\'') {
				quote := body[i]
				end := bytes.IndexByte(body[i+1:], quote)
				if end < 0 {
					return name, attributes, len(body)
				}
				value = string(body[i+1 : i+1+end])
				i += end + 2
			} else {
				valueStart := i
				for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				value = string(body[valueStart:i])
			}
		}
		if key != "" && len(attributes) < 64 {
			if _, exists := attributes[key]; !exists && len(value) <= maxPageAttribute {
				attributes[key] = decodeHTMLEntities(value)
			}
		}
	}
	return name, attributes, len(body)
}

func isASCIILetter(ch byte) bool { return ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' }

func isHTMLSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f'
}

var htmlEntities = strings.NewReplacer("&amp;", "&", "&#38;", "&", "&quot;", `"`, "&#34;", `"`, "&#39;", "'", "&apos;", "'", "&lt;", "<", "&gt;", ">", "&#x2F;", "/", "&#47;", "/", "&#x3A;", ":", "&#58;", ":")

func decodeHTMLEntities(value string) string {
	if !strings.Contains(value, "&") {
		return value
	}
	return htmlEntities.Replace(value)
}

// resolvePageURL accepts only http(s) references with a host. Credentials,
// queries and fragments are dropped before any value can leave this package.
func resolvePageURL(base *url.URL, raw string) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxPageAttribute || strings.ContainsAny(raw, "\x00\r\n\t") {
		return nil
	}
	reference, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	resolved := base.ResolveReference(reference)
	scheme := strings.ToLower(resolved.Scheme)
	if (scheme != "https" && scheme != "http") || resolved.Hostname() == "" || !validDNSName(resolved.Hostname()) && !IsPublicAddress(resolved.Hostname()) {
		return nil
	}
	resolved.Scheme = scheme
	resolved.User, resolved.RawQuery, resolved.Fragment, resolved.RawFragment, resolved.ForceQuery = nil, "", "", "", false
	return resolved
}

func boundedPageText(value string, limit int) string {
	value = strings.Map(func(ch rune) rune {
		if ch < 0x20 || ch == 0x7f || (ch >= 0x80 && ch <= 0x9f) {
			return ' '
		}
		return ch
	}, strings.ToValidUTF8(value, ""))
	value = strings.Join(strings.Fields(value), " ")
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
