package inspect

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Technology is a passive observation that a product, platform or provider
// appears to be present. It is never a statement about vulnerability.
type Technology struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Category   string   `json:"category"`
	Version    string   `json:"version,omitempty"`
	Confidence string   `json:"confidence"`
	Evidence   []string `json:"evidence"`
}

const maxTechnologyEvidence = 8
const maxTechnologies = 64

//go:embed fingerprints.json
var fingerprintData []byte

type fingerprintPattern struct {
	Name       string `json:"name,omitempty"`
	Pattern    string `json:"pattern,omitempty"`
	Label      string `json:"label,omitempty"`
	Confidence string `json:"confidence,omitempty"`
	expression *regexp.Regexp
}

type FingerprintIntel struct {
	Vendors  []string `json:"vendors"`
	Products []string `json:"products"`
	CPEs     []string `json:"cpes"`
}

type fingerprint struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Category    string               `json:"category"`
	Provider    string               `json:"provider,omitempty"`
	Intel       *FingerprintIntel    `json:"intel,omitempty"`
	Headers     []fingerprintPattern `json:"headers,omitempty"`
	Cookies     []fingerprintPattern `json:"cookies,omitempty"`
	Meta        []fingerprintPattern `json:"meta,omitempty"`
	Scripts     []fingerprintPattern `json:"scripts,omitempty"`
	Body        []fingerprintPattern `json:"body,omitempty"`
	CertIssuer  []fingerprintPattern `json:"certIssuer,omitempty"`
	CNAME       []fingerprintPattern `json:"cname,omitempty"`
	NS          []fingerprintPattern `json:"ns,omitempty"`
	MX          []fingerprintPattern `json:"mx,omitempty"`
	VersionMeta []string             `json:"versionMeta,omitempty"`
	Takeover    bool                 `json:"takeover,omitempty"`
}

type fingerprintSet struct {
	Version      string        `json:"version"`
	Note         string        `json:"note"`
	Technologies []fingerprint `json:"technologies"`
}

var fingerprints, fingerprintIndex = mustLoadFingerprints(fingerprintData)

// FingerprintVersion identifies the embedded fingerprint set in reports.
func FingerprintVersion() string { return fingerprints.Version }

var techVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~_-]{0,39}$`)
var confidenceRank = map[string]int{"low": 1, "medium": 2, "high": 3}
var fingerprintID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func mustLoadFingerprints(data []byte) (fingerprintSet, map[string]*fingerprint) {
	set, index, err := loadFingerprints(data)
	if err != nil {
		panic(err)
	}
	return set, index
}

func loadFingerprints(data []byte) (fingerprintSet, map[string]*fingerprint, error) {
	var set fingerprintSet
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&set); err != nil {
		return set, nil, fmt.Errorf("fingerprints: %w", err)
	}
	index := map[string]*fingerprint{}
	for i := range set.Technologies {
		entry := &set.Technologies[i]
		if !fingerprintID.MatchString(entry.ID) || entry.Name == "" || entry.Category == "" || index[entry.ID] != nil {
			return set, nil, fmt.Errorf("fingerprints: invalid or duplicate entry %q", entry.ID)
		}
		for _, group := range [][]fingerprintPattern{entry.Headers, entry.Cookies, entry.Meta, entry.Scripts, entry.Body, entry.CertIssuer, entry.CNAME, entry.NS, entry.MX} {
			for j := range group {
				pattern := &group[j]
				if pattern.Confidence != "" && confidenceRank[pattern.Confidence] == 0 {
					return set, nil, fmt.Errorf("fingerprints: %s has an invalid confidence", entry.ID)
				}
				if pattern.Pattern == "" {
					continue
				}
				expression, err := regexp.Compile("(?i)" + pattern.Pattern)
				if err != nil || expression.NumSubexp() > 1 {
					return set, nil, fmt.Errorf("fingerprints: %s has an invalid pattern", entry.ID)
				}
				pattern.expression = expression
			}
		}
		for _, group := range [][]fingerprintPattern{entry.Cookies, entry.Scripts, entry.Body, entry.CertIssuer, entry.CNAME, entry.NS, entry.MX} {
			for _, pattern := range group {
				if pattern.expression == nil {
					return set, nil, fmt.Errorf("fingerprints: %s needs a pattern for every non-header matcher", entry.ID)
				}
			}
		}
		for _, pattern := range append(append([]fingerprintPattern{}, entry.Headers...), entry.Meta...) {
			if pattern.Name == "" || strings.ToLower(pattern.Name) != pattern.Name {
				return set, nil, fmt.Errorf("fingerprints: %s header and meta names must be lowercase", entry.ID)
			}
		}
		if entry.Provider != "" && entry.Category != "unclaimed-resource" {
			return set, nil, fmt.Errorf("fingerprints: %s sets provider outside unclaimed-resource", entry.ID)
		}
		index[entry.ID] = entry
	}
	for _, entry := range set.Technologies {
		if entry.Provider != "" && index[entry.Provider] == nil {
			return set, nil, fmt.Errorf("fingerprints: %s references unknown provider %q", entry.ID, entry.Provider)
		}
	}
	return set, index, nil
}

// TechnologyIntel returns the vendor, product and CPE keys used to match a
// detected technology against supplied threat intelligence.
func TechnologyIntel(id string) *FingerprintIntel {
	if entry := fingerprintIndex[id]; entry != nil {
		return entry.Intel
	}
	return nil
}

func technologyTakeoverProne(id string) bool {
	entry := fingerprintIndex[id]
	return entry != nil && entry.Takeover
}

func technologyProvider(id string) string {
	if entry := fingerprintIndex[id]; entry != nil {
		return entry.Provider
	}
	return ""
}

// techSignals holds transient evidence for one endpoint. Nothing here is
// serialized; only the derived Technology entries are reported.
type techSignals struct {
	Headers     http.Header
	CookieNames []string
	CertIssuer  string
	Page        *pageFeatures
	CNAME       []string
	NS          []string
	MX          []string
}

type techMatch struct {
	tech       *Technology
	versionAt  int
	confidence int
}

func detectTechnologies(signals techSignals) []Technology {
	matches := map[string]*techMatch{}
	record := func(entry *fingerprint, evidence, version, confidence string) {
		match := matches[entry.ID]
		if match == nil {
			match = &techMatch{tech: &Technology{ID: entry.ID, Name: entry.Name, Category: entry.Category, Evidence: []string{}}}
			matches[entry.ID] = match
		}
		rank := confidenceRank[confidence]
		if rank > match.confidence {
			match.confidence = rank
			match.tech.Confidence = confidence
		}
		if version != "" && techVersion.MatchString(version) && rank > match.versionAt {
			match.tech.Version, match.versionAt = version, rank
		}
		evidence = boundedPageText(evidence, 200)
		if !containsString(match.tech.Evidence, evidence) && len(match.tech.Evidence) < maxTechnologyEvidence {
			match.tech.Evidence = append(match.tech.Evidence, evidence)
		}
	}
	check := func(entry *fingerprint, pattern fingerprintPattern, value, evidence, fallback string) {
		confidence := pattern.Confidence
		if pattern.expression == nil {
			if confidence == "" {
				confidence = "medium"
			}
			record(entry, evidence, "", confidence)
			return
		}
		groups := pattern.expression.FindStringSubmatch(value)
		if groups == nil {
			return
		}
		version := ""
		if len(groups) > 1 {
			version = groups[1]
		}
		if confidence == "" {
			confidence = fallback
		}
		record(entry, evidence, version, confidence)
	}
	for i := range fingerprints.Technologies {
		entry := &fingerprints.Technologies[i]
		for _, pattern := range entry.Headers {
			for _, value := range signals.Headers.Values(pattern.Name) {
				value = strings.TrimSpace(value)
				evidence := "header " + pattern.Name + ": " + boundedPageText(value, 120)
				if pattern.expression == nil {
					evidence = "header " + pattern.Name + " present"
				}
				check(entry, pattern, value, evidence, "high")
				if pattern.expression == nil {
					break
				}
			}
		}
		for _, pattern := range entry.Cookies {
			for _, name := range signals.CookieNames {
				if pattern.expression.MatchString(name) {
					check(entry, pattern, name, "cookie name "+boundedPageText(name, 80), "medium")
					break
				}
			}
		}
		if signals.CertIssuer != "" {
			for _, pattern := range entry.CertIssuer {
				check(entry, pattern, signals.CertIssuer, "certificate issuer: "+boundedPageText(signals.CertIssuer, 160), "medium")
			}
		}
		for _, source := range []struct {
			patterns []fingerprintPattern
			values   []string
			label    string
		}{{entry.CNAME, signals.CNAME, "canonical name "}, {entry.NS, signals.NS, "nameserver "}, {entry.MX, signals.MX, "mail exchanger "}} {
			for _, pattern := range source.patterns {
				for _, value := range source.values {
					if pattern.expression.MatchString(value) {
						check(entry, pattern, value, source.label+boundedPageText(value, 160), "high")
						break
					}
				}
			}
		}
		if signals.Page == nil {
			continue
		}
		for _, pattern := range entry.Meta {
			value, ok := signals.Page.Meta[pattern.Name]
			if !ok {
				continue
			}
			evidence := "meta " + pattern.Name + ": " + boundedPageText(value, 120)
			if pattern.expression == nil {
				evidence = "meta " + pattern.Name + " present"
			}
			check(entry, pattern, value, evidence, "high")
		}
		for _, pattern := range entry.Scripts {
			for _, raw := range signals.Page.ScriptURLs {
				if pattern.expression.MatchString(raw) {
					check(entry, pattern, raw, "script "+boundedPageText(scriptEvidence(raw), 160), "high")
					break
				}
			}
		}
		for _, pattern := range entry.Body {
			if groups := pattern.expression.FindSubmatch(signals.Page.Body); groups != nil {
				version := ""
				if len(groups) > 1 {
					version = string(groups[1])
				}
				confidence := pattern.Confidence
				if confidence == "" {
					confidence = "medium"
				}
				label := pattern.Label
				if label == "" {
					label = "marker"
				}
				record(entry, "page body: "+label, version, confidence)
			}
		}
	}
	for id, match := range matches {
		entry := fingerprintIndex[id]
		if signals.Page == nil || match.tech.Version != "" {
			continue
		}
		for _, name := range entry.VersionMeta {
			value := strings.TrimSpace(signals.Page.Meta[name])
			if techVersion.MatchString(value) {
				match.tech.Version = value
				if len(match.tech.Evidence) < maxTechnologyEvidence {
					match.tech.Evidence = append(match.tech.Evidence, "meta "+name+": "+boundedPageText(value, 60))
				}
				break
			}
		}
	}
	result := make([]Technology, 0, len(matches))
	for _, match := range matches {
		result = append(result, *match.tech)
	}
	sort.Slice(result, func(a, b int) bool { return result[a].ID < result[b].ID })
	if len(result) > maxTechnologies {
		result = result[:maxTechnologies]
	}
	return result
}

func scriptEvidence(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Host + parsed.EscapedPath()
}
