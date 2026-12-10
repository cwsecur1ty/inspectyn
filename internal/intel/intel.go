// Package intel loads user-supplied threat intelligence snapshots and matches
// passively observed products against them. It only reads local files; package
// intelupdate, which only "inspectyn intel update" uses, does the downloading.
//
// Supported inputs:
//   - CISA Known Exploited Vulnerabilities catalogue (JSON)
//   - FIRST EPSS scores (CSV, optionally with the "#model_version" comment line)
//   - exploited-tech.v1 feed published by the companion threat intel project
//
// A match means a supplied source names the observed vendor and product. It
// never establishes that an endpoint is vulnerable.
package intel

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxKEVBytes      = 16 << 20
	MaxEPSSBytes     = 64 << 20
	MaxFeedBytes     = 32 << 20
	DefaultMaxAge    = 14
	MaxAgeLimit      = 3650
	maxKEVEntries    = 100000
	maxEPSSRows      = 2000000
	maxFeedEntries   = 200000
	maxMatches       = 50
	maxActors        = 16
	maxTextField     = 512
	FeedSchema       = "exploited-tech.v1"
	ransomwareKnown  = "Known"
	stateInRange     = "in-range"
	stateOutside     = "outside-range"
	stateUnassessed  = "not-assessable"
	methodCPE        = "cpe"
	methodVendorName = "vendor-product"

	KindKEV  = "kev"
	KindEPSS = "epss"
)

// File names in an intel cache directory. "inspectyn intel update" writes the
// first two and the manifest; the feed is copied in by hand when there is one.
const (
	CacheKEV      = "known_exploited_vulnerabilities.json"
	CacheEPSS     = "epss_scores.csv"
	CacheFeed     = "exploited-tech.json"
	CacheManifest = "manifest.json"
)

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Paths names the local files to load. Empty paths are skipped.
type Paths struct {
	KEV        string
	EPSS       string
	Feed       string
	MaxAgeDays int
}

func (p Paths) Empty() bool { return p.KEV == "" && p.EPSS == "" && p.Feed == "" }

// CachePaths names the files in an intel cache directory. KEV and EPSS must
// both be there, so a run never quietly uses half of the cache it was given.
// The exploited-tech feed is optional because nothing downloads it.
func CachePaths(dir string) (Paths, error) {
	if dir == "" {
		return Paths{}, errors.New("the intel cache directory is empty")
	}
	paths := Paths{KEV: filepath.Join(dir, CacheKEV), EPSS: filepath.Join(dir, CacheEPSS)}
	for _, path := range []string{paths.KEV, paths.EPSS} {
		if _, err := os.Stat(path); err != nil {
			return Paths{}, fmt.Errorf("the intel cache has no readable %s; run inspectyn intel update first", filepath.Base(path))
		}
	}
	feed := filepath.Join(dir, CacheFeed)
	if _, err := os.Lstat(feed); err == nil {
		paths.Feed = feed
	} else if !os.IsNotExist(err) {
		return Paths{}, fmt.Errorf("the intel cache has no readable %s", CacheFeed)
	}
	return paths, nil
}

type UpstreamSource struct {
	ID          string `json:"id"`
	URL         string `json:"url,omitempty"`
	RetrievedAt string `json:"retrievedAt,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Licence     string `json:"licence,omitempty"`
}

// Source describes one loaded file. Only the base name is recorded so that
// reports do not disclose local directory layouts.
type Source struct {
	Kind         string           `json:"kind"`
	File         string           `json:"file"`
	SHA256       string           `json:"sha256"`
	Bytes        int              `json:"bytes"`
	Version      string           `json:"version,omitempty"`
	SnapshotDate string           `json:"snapshotDate,omitempty"`
	Entries      int              `json:"entries"`
	AgeDays      *int             `json:"ageDays,omitempty"`
	Stale        bool             `json:"stale"`
	Undated      bool             `json:"undated,omitempty"`
	Upstream     []UpstreamSource `json:"upstream,omitempty"`
}

type kevEntry struct {
	CVE, Vendor, Product, Name, DateAdded, Ransomware string
	vendorKey, productKey                             string
}

type Range struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"lastAffected,omitempty"`
}

type Attribution struct {
	State  string `json:"state,omitempty"`
	Source string `json:"source,omitempty"`
	URL    string `json:"url,omitempty"`
}

type Actor struct {
	ID          string       `json:"id,omitempty"`
	Name        string       `json:"name"`
	Attribution *Attribution `json:"attribution,omitempty"`
}

type feedEntry struct {
	CVE              string  `json:"cve"`
	Vendor           string  `json:"vendor"`
	Product          string  `json:"product"`
	CPE              string  `json:"cpe"`
	AffectedVersions []Range `json:"affectedVersions"`
	KEV              *struct {
		DateAdded          string `json:"dateAdded"`
		KnownRansomwareUse string `json:"knownRansomwareUse"`
	} `json:"kev"`
	EPSS *struct {
		Score      float64 `json:"score"`
		Percentile float64 `json:"percentile"`
		Date       string  `json:"date"`
	} `json:"epss"`
	Actors      []Actor `json:"actors"`
	Briefing    string  `json:"briefing"`
	LastChecked string  `json:"lastChecked"`
	vendorKey   string
	productKey  string
	cpeKey      string
}

type epssScore struct{ score, percentile float64 }

// Set is a loaded collection of intelligence snapshots.
type Set struct {
	Sources    []Source
	MaxAgeDays int
	kev        []kevEntry
	kevByCVE   map[string]*kevEntry
	epss       map[string]epssScore
	epssDate   string
	feed       []feedEntry
}

// Product is the matching key for one observed technology.
type Product struct {
	Vendors  []string
	Products []string
	CPEs     []string
	Version  string
}

type KEVInfo struct {
	DateAdded          string `json:"dateAdded,omitempty"`
	KnownRansomwareUse string `json:"knownRansomwareUse,omitempty"`
}

type EPSSInfo struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

// Match is a candidate: the supplied intel names this product. Assessment
// records whether the observed version could be compared with affected ranges.
type Match struct {
	CVE              string    `json:"cve"`
	Vulnerability    string    `json:"vulnerability,omitempty"`
	IntelVendor      string    `json:"intelVendor"`
	IntelProduct     string    `json:"intelProduct"`
	Method           string    `json:"method"`
	KEV              *KEVInfo  `json:"kev,omitempty"`
	EPSS             *EPSSInfo `json:"epss,omitempty"`
	InFeed           bool      `json:"inFeed"`
	Actors           []Actor   `json:"actors,omitempty"`
	Briefing         string    `json:"briefing,omitempty"`
	AffectedVersions []Range   `json:"affectedVersions,omitempty"`
	Assessment       string    `json:"assessment"`
	AssessmentReason string    `json:"assessmentReason"`
}

// Load reads every configured file. Any malformed file fails the whole load so
// that a report never silently omits intelligence the user asked for.
func Load(paths Paths, now time.Time) (*Set, error) {
	maxAge := paths.MaxAgeDays
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	if maxAge < 1 || maxAge > MaxAgeLimit {
		return nil, fmt.Errorf("intel maxAgeDays must be between 1 and %d", MaxAgeLimit)
	}
	set := newSet(maxAge)
	if paths.KEV != "" {
		data, source, err := readSource(paths.KEV, MaxKEVBytes, KindKEV)
		if err != nil {
			return nil, err
		}
		if err := set.loadKEV(data, &source); err != nil {
			return nil, fmt.Errorf("KEV catalogue %s: %w", source.File, err)
		}
		set.Sources = append(set.Sources, finishSource(source, now, maxAge))
	}
	if paths.EPSS != "" {
		data, source, err := readSource(paths.EPSS, MaxEPSSBytes, KindEPSS)
		if err != nil {
			return nil, err
		}
		if err := set.loadEPSS(data, &source); err != nil {
			return nil, fmt.Errorf("EPSS file %s: %w", source.File, err)
		}
		set.Sources = append(set.Sources, finishSource(source, now, maxAge))
	}
	if paths.Feed != "" {
		data, source, err := readSource(paths.Feed, MaxFeedBytes, FeedSchema)
		if err != nil {
			return nil, err
		}
		if err := set.loadFeed(data, &source); err != nil {
			return nil, fmt.Errorf("%s feed %s: %w", FeedSchema, source.File, err)
		}
		set.Sources = append(set.Sources, finishSource(source, now, maxAge))
	}
	return set, nil
}

func newSet(maxAge int) *Set {
	return &Set{MaxAgeDays: maxAge, Sources: []Source{}, kevByCVE: map[string]*kevEntry{}, epss: map[string]epssScore{}}
}

// Parse checks a KEV or EPSS snapshot held in memory with the same limits and
// loaders as Load, so a download that passes is one a scan can read.
func Parse(kind string, data []byte) (Source, error) {
	set, source := newSet(DefaultMaxAge), Source{Kind: kind}
	limit, load := MaxKEVBytes, set.loadKEV
	switch kind {
	case KindKEV:
	case KindEPSS:
		limit, load = MaxEPSSBytes, set.loadEPSS
	default:
		return source, fmt.Errorf("unknown intel kind %q", kind)
	}
	if len(data) > limit {
		return source, fmt.Errorf("%s intel file exceeds %d MiB", kind, limit>>20)
	}
	text, err := identify(data, &source)
	if err != nil {
		return source, err
	}
	return source, load(text, &source)
}

// identify records the hash and size of the file as stored, then returns its
// text without a byte-order mark.
func identify(data []byte, source *Source) ([]byte, error) {
	sum := sha256.Sum256(data)
	source.SHA256, source.Bytes = hex.EncodeToString(sum[:]), len(data)
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%s intel file must be UTF-8", source.Kind)
	}
	return data, nil
}

func readSource(path string, limit int, kind string) ([]byte, Source, error) {
	source := Source{Kind: kind, File: filepath.Base(path)}
	file, err := os.Open(path)
	if err != nil {
		return nil, source, fmt.Errorf("%s intel file could not be opened", kind)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, source, fmt.Errorf("%s intel file must be a regular file", kind)
	}
	if info.Size() > int64(limit) {
		return nil, source, fmt.Errorf("%s intel file exceeds %d MiB", kind, limit>>20)
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, source, fmt.Errorf("%s intel file could not be read within its size limit", kind)
	}
	data, err = identify(data, &source)
	return data, source, err
}

func finishSource(source Source, now time.Time, maxAge int) Source {
	date, ok := parseDate(source.SnapshotDate)
	if !ok {
		source.Undated = true
		return source
	}
	age := int(math.Floor(now.Sub(date).Hours() / 24))
	if age < 0 {
		age = 0
	}
	source.AgeDays = &age
	source.Stale = age > maxAge
	return source
}

func parseDate(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), true
		}
	}
	if len(value) >= 10 {
		if parsed, err := time.Parse("2006-01-02", value[:10]); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func (set *Set) loadKEV(data []byte, source *Source) error {
	var catalogue struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		return errors.New("invalid JSON")
	}
	if catalogue.Vulnerabilities == nil {
		return errors.New("missing vulnerabilities array")
	}
	if len(catalogue.Vulnerabilities) > maxKEVEntries {
		return errors.New("too many entries")
	}
	source.Version = bounded(catalogue.CatalogVersion, 64)
	source.SnapshotDate = bounded(catalogue.DateReleased, 40)
	for _, item := range catalogue.Vulnerabilities {
		if !cveID.MatchString(item.CVEID) {
			return fmt.Errorf("invalid cveID %q", bounded(item.CVEID, 40))
		}
		entry := kevEntry{CVE: item.CVEID, Vendor: bounded(item.VendorProject, maxTextField), Product: bounded(item.Product, maxTextField),
			Name: bounded(item.VulnerabilityName, maxTextField), DateAdded: bounded(item.DateAdded, 40), Ransomware: bounded(item.KnownRansomwareCampaignUse, 40)}
		entry.vendorKey, entry.productKey = Normalize(entry.Vendor), Normalize(entry.Product)
		set.kev = append(set.kev, entry)
	}
	for i := range set.kev {
		set.kevByCVE[set.kev[i].CVE] = &set.kev[i]
	}
	source.Entries = len(set.kev)
	return nil
}

func (set *Set) loadEPSS(data []byte, source *Source) error {
	reader := bufio.NewReader(bytes.NewReader(data))
	first, err := reader.Peek(1)
	if err == nil && len(first) == 1 && first[0] == '#' {
		line, _ := reader.ReadString('\n')
		for _, part := range strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "#")), ",") {
			key, value, _ := strings.Cut(part, ":")
			switch strings.TrimSpace(key) {
			case "model_version":
				source.Version = bounded(value, 64)
			case "score_date":
				source.SnapshotDate = bounded(value, 40)
			}
		}
	}
	records := csv.NewReader(reader)
	records.FieldsPerRecord = -1
	records.ReuseRecord = true
	header, err := records.Read()
	if err != nil {
		return errors.New("missing CSV header")
	}
	columns := map[string]int{}
	for i, name := range header {
		columns[strings.ToLower(strings.TrimSpace(name))] = i
	}
	cveColumn, okCVE := columns["cve"]
	scoreColumn, okScore := columns["epss"]
	percentileColumn, okPercentile := columns["percentile"]
	if !okCVE || !okScore || !okPercentile {
		return errors.New("CSV header must include cve, epss and percentile")
	}
	rows := 0
	for {
		record, err := records.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("malformed CSV near row %d", rows+2)
		}
		rows++
		if rows > maxEPSSRows {
			return errors.New("too many rows")
		}
		if len(record) <= max(cveColumn, scoreColumn, percentileColumn) {
			return fmt.Errorf("short CSV row %d", rows+1)
		}
		cve := strings.TrimSpace(record[cveColumn])
		score, scoreErr := strconv.ParseFloat(strings.TrimSpace(record[scoreColumn]), 64)
		percentile, percentileErr := strconv.ParseFloat(strings.TrimSpace(record[percentileColumn]), 64)
		if !cveID.MatchString(cve) || scoreErr != nil || percentileErr != nil || score < 0 || score > 1 || percentile < 0 || percentile > 1 {
			return fmt.Errorf("invalid EPSS row %d", rows+1)
		}
		set.epss[cve] = epssScore{score: score, percentile: percentile}
	}
	set.epssDate = source.SnapshotDate
	source.Entries = len(set.epss)
	return nil
}

func (set *Set) loadFeed(data []byte, source *Source) error {
	var feed struct {
		Schema      string           `json:"schema"`
		GeneratedAt string           `json:"generatedAt"`
		Sources     []UpstreamSource `json:"sources"`
		Entries     []feedEntry      `json:"entries"`
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		return errors.New("invalid JSON")
	}
	if feed.Schema != FeedSchema {
		return fmt.Errorf("schema must be %q", FeedSchema)
	}
	if feed.Entries == nil {
		return errors.New("missing entries array")
	}
	if len(feed.Entries) > maxFeedEntries {
		return errors.New("too many entries")
	}
	source.Version = FeedSchema
	source.SnapshotDate = bounded(feed.GeneratedAt, 40)
	for i, upstream := range feed.Sources {
		if i >= 32 {
			break
		}
		source.Upstream = append(source.Upstream, UpstreamSource{ID: bounded(upstream.ID, 64), URL: httpsURL(upstream.URL), RetrievedAt: bounded(upstream.RetrievedAt, 40), SHA256: bounded(upstream.SHA256, 64), Licence: bounded(upstream.Licence, 128)})
	}
	for i := range feed.Entries {
		entry := feed.Entries[i]
		if !cveID.MatchString(entry.CVE) {
			return fmt.Errorf("invalid cve %q in entry %d", bounded(entry.CVE, 40), i+1)
		}
		entry.Vendor, entry.Product, entry.CPE = bounded(entry.Vendor, maxTextField), bounded(entry.Product, maxTextField), bounded(entry.CPE, maxTextField)
		entry.vendorKey, entry.productKey, entry.cpeKey = Normalize(entry.Vendor), Normalize(entry.Product), cpeKey(entry.CPE)
		if entry.vendorKey == "" && entry.cpeKey == "" {
			return fmt.Errorf("entry %d needs a vendor/product or cpe", i+1)
		}
		if len(entry.Actors) > maxActors {
			entry.Actors = entry.Actors[:maxActors]
		}
		actors := make([]Actor, 0, len(entry.Actors))
		for _, actor := range entry.Actors {
			name := bounded(actor.Name, 128)
			if name == "" {
				continue
			}
			clean := Actor{ID: bounded(actor.ID, 128), Name: name}
			if actor.Attribution != nil {
				clean.Attribution = &Attribution{State: bounded(actor.Attribution.State, 64), Source: bounded(actor.Attribution.Source, 128), URL: httpsURL(actor.Attribution.URL)}
			}
			actors = append(actors, clean)
		}
		entry.Actors = actors
		entry.Briefing = httpsURL(entry.Briefing)
		if len(entry.AffectedVersions) > 64 {
			return fmt.Errorf("entry %d has too many affected ranges", i+1)
		}
		for j, r := range entry.AffectedVersions {
			entry.AffectedVersions[j] = Range{Introduced: bounded(r.Introduced, 64), Fixed: bounded(r.Fixed, 64), LastAffected: bounded(r.LastAffected, 64)}
		}
		if entry.EPSS != nil && (entry.EPSS.Score < 0 || entry.EPSS.Score > 1 || entry.EPSS.Percentile < 0 || entry.EPSS.Percentile > 1) {
			return fmt.Errorf("entry %d has an invalid EPSS score", i+1)
		}
		set.feed = append(set.feed, entry)
	}
	source.Entries = len(set.feed)
	return nil
}

// Match returns candidates for one product, strongest first.
func (set *Set) Match(product Product) []Match {
	if set == nil {
		return nil
	}
	vendors, products, cpes := keys(product.Vendors), keys(product.Products), map[string]bool{}
	for _, cpe := range product.CPEs {
		if key := cpeKey(cpe); key != "" {
			cpes[key] = true
		}
	}
	byCVE := map[string]*Match{}
	order := []string{}
	get := func(cve, vendor, name, method string) *Match {
		match := byCVE[cve]
		if match == nil {
			match = &Match{CVE: cve, IntelVendor: vendor, IntelProduct: name, Method: method}
			byCVE[cve] = match
			order = append(order, cve)
		} else if method == methodCPE {
			match.Method = methodCPE
		}
		return match
	}
	for i := range set.kev {
		entry := &set.kev[i]
		if vendors[entry.vendorKey] && containsKey(entry.productKey, products) {
			match := get(entry.CVE, entry.Vendor, entry.Product, methodVendorName)
			match.Vulnerability = entry.Name
			match.KEV = &KEVInfo{DateAdded: entry.DateAdded, KnownRansomwareUse: entry.Ransomware}
		}
	}
	for i := range set.feed {
		entry := &set.feed[i]
		method := ""
		if entry.cpeKey != "" && cpes[entry.cpeKey] {
			method = methodCPE
		} else if entry.vendorKey != "" && vendors[entry.vendorKey] && containsKey(entry.productKey, products) {
			method = methodVendorName
		}
		if method == "" {
			continue
		}
		vendor, name := entry.Vendor, entry.Product
		if vendor == "" {
			vendor, name = cpeParts(entry.CPE)
		}
		match := get(entry.CVE, vendor, name, method)
		match.InFeed = true
		match.AffectedVersions = append(match.AffectedVersions, entry.AffectedVersions...)
		if len(entry.Actors) > 0 {
			match.Actors = append(match.Actors, entry.Actors...)
		}
		if entry.Briefing != "" {
			match.Briefing = entry.Briefing
		}
		if match.KEV == nil && entry.KEV != nil {
			if kev := set.kevByCVE[entry.CVE]; kev != nil {
				match.KEV = &KEVInfo{DateAdded: kev.DateAdded, KnownRansomwareUse: kev.Ransomware}
			} else {
				match.KEV = &KEVInfo{DateAdded: bounded(entry.KEV.DateAdded, 40), KnownRansomwareUse: bounded(entry.KEV.KnownRansomwareUse, 40)}
			}
		}
		if entry.EPSS != nil && set.epss[entry.CVE] == (epssScore{}) {
			match.EPSS = &EPSSInfo{Score: entry.EPSS.Score, Percentile: entry.EPSS.Percentile, Date: bounded(entry.EPSS.Date, 40)}
		}
	}
	result := make([]Match, 0, len(order))
	for _, cve := range order {
		match := byCVE[cve]
		if score, ok := set.epss[cve]; ok {
			match.EPSS = &EPSSInfo{Score: score.score, Percentile: score.percentile, Date: set.epssDate}
		}
		match.Assessment, match.AssessmentReason = assess(product.Version, match.AffectedVersions, match.InFeed)
		result = append(result, *match)
	}
	rank := map[string]int{stateInRange: 0, stateUnassessed: 1, stateOutside: 2}
	sort.SliceStable(result, func(a, b int) bool {
		left, right := result[a], result[b]
		if rank[left.Assessment] != rank[right.Assessment] {
			return rank[left.Assessment] < rank[right.Assessment]
		}
		if ransomware(left) != ransomware(right) {
			return ransomware(left)
		}
		if epss(left) != epss(right) {
			return epss(left) > epss(right)
		}
		return left.CVE > right.CVE
	})
	if len(result) > maxMatches {
		result = result[:maxMatches]
	}
	return result
}

func ransomware(match Match) bool {
	return match.KEV != nil && strings.EqualFold(match.KEV.KnownRansomwareUse, ransomwareKnown)
}

func epss(match Match) float64 {
	if match.EPSS == nil {
		return -1
	}
	return match.EPSS.Score
}

func assess(version string, ranges []Range, inFeed bool) (string, string) {
	if version == "" {
		return stateUnassessed, "No version was observed, so affected ranges could not be compared."
	}
	if len(ranges) == 0 {
		if inFeed {
			return stateUnassessed, "The supplied feed lists no affected-version bounds for this CVE."
		}
		return stateUnassessed, "KEV lists affected products, not versions; supply an exploited-tech.v1 feed with version ranges to compare."
	}
	comparable := false
	for _, r := range ranges {
		inside, ok := InRange(version, r)
		if !ok {
			continue
		}
		comparable = true
		if inside {
			return stateInRange, "The observed version string falls inside a supplied affected range. Vendors and distributions backport fixes, so confirm the deployed build."
		}
	}
	if !comparable {
		return stateUnassessed, "The observed version could not be compared with the supplied ranges."
	}
	return stateOutside, "The observed version string falls outside every supplied affected range."
}

// InRange reports whether version lies in r. ok is false when the version or
// bounds cannot be compared numerically, or the range has no bounds at all.
func InRange(version string, r Range) (inside bool, ok bool) {
	if r.Introduced == "" && r.Fixed == "" && r.LastAffected == "" {
		return false, false
	}
	if r.Introduced != "" && r.Introduced != "0" {
		cmp, ok := CompareVersions(version, r.Introduced)
		if !ok {
			return false, false
		}
		if cmp < 0 {
			return false, true
		}
	}
	if r.Fixed != "" {
		cmp, ok := CompareVersions(version, r.Fixed)
		if !ok {
			return false, false
		}
		if cmp >= 0 {
			return false, true
		}
	}
	if r.LastAffected != "" {
		cmp, ok := CompareVersions(version, r.LastAffected)
		if !ok {
			return false, false
		}
		if cmp > 0 {
			return false, true
		}
	}
	return true, true
}

var numericVersion = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)([^0-9.].*)?$`)

// CompareVersions compares dotted numeric versions. A suffix such as "-rc1"
// or "+deb11u2" makes otherwise equal versions incomparable, which callers
// treat as not assessable rather than guessing.
func CompareVersions(a, b string) (int, bool) {
	left, right := numericVersion.FindStringSubmatch(strings.TrimSpace(a)), numericVersion.FindStringSubmatch(strings.TrimSpace(b))
	if left == nil || right == nil {
		return 0, false
	}
	leftParts, rightParts := strings.Split(left[1], "."), strings.Split(right[1], ".")
	for i := 0; i < max(len(leftParts), len(rightParts)); i++ {
		l, r := 0, 0
		var err error
		if i < len(leftParts) {
			if l, err = strconv.Atoi(leftParts[i]); err != nil {
				return 0, false
			}
		}
		if i < len(rightParts) {
			if r, err = strconv.Atoi(rightParts[i]); err != nil {
				return 0, false
			}
		}
		if l != r {
			if l < r {
				return -1, true
			}
			return 1, true
		}
	}
	if left[2] != "" || right[2] != "" {
		if left[2] == right[2] {
			return 0, true
		}
		return 0, false
	}
	return 0, true
}

// Normalize lowercases and drops everything except ASCII letters and digits.
func Normalize(value string) string {
	var output strings.Builder
	for _, ch := range strings.ToLower(value) {
		if ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' {
			output.WriteRune(ch)
		}
	}
	return output.String()
}

func keys(values []string) map[string]bool {
	result := map[string]bool{}
	for _, value := range values {
		if key := Normalize(value); key != "" {
			result[key] = true
		}
	}
	return result
}

func containsKey(value string, candidates map[string]bool) bool {
	for candidate := range candidates {
		if strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}

func cpeParts(cpe string) (string, string) {
	parts := strings.Split(cpe, ":")
	if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
		return "", ""
	}
	return strings.ReplaceAll(parts[3], `\`, ""), strings.ReplaceAll(parts[4], `\`, "")
}

func cpeKey(cpe string) string {
	vendor, product := cpeParts(cpe)
	if Normalize(vendor) == "" || Normalize(product) == "" {
		return ""
	}
	return Normalize(vendor) + ":" + Normalize(product)
}

func bounded(value string, limit int) string {
	value = strings.Map(func(ch rune) rune {
		if ch < 0x20 || ch == 0x7f || (ch >= 0x80 && ch <= 0x9f) || (ch >= 0x202a && ch <= 0x202e) || (ch >= 0x2066 && ch <= 0x2069) {
			return -1
		}
		return ch
	}, strings.TrimSpace(value))
	if len(value) <= limit {
		return value
	}
	value = value[:limit]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func httpsURL(value string) string {
	value = bounded(value, 2048)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	return parsed.String()
}
