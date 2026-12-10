package inventory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"

	"github.com/cwsecur1ty/inspectyn/internal/inspect"
)

// maxImportObjects bounds one report, which may not have come from this
// machine. Tests lower it.
var maxImportObjects = 10000

const (
	maxValueBytes = 16384
	maxClockSkew  = 24 * time.Hour

	// notPresent is recorded when a check ran and found nothing, so that a later
	// value reads as a change. A check that failed records nothing at all.
	notPresent = "none"
)

var (
	cveKey         = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	fingerprintKey = regexp.MustCompile(`^[0-9a-f]{64}$`)
	technologyKey  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// ImportSummary counts the objects one report named.
type ImportSummary struct {
	Kind        string
	GeneratedAt string
	Incomplete  bool
	Added       map[Type]int
	Known       int
	Candidates  int // waiting for review in the whole inventory
}

// Import records what a saved scan or recon report saw. It works from the
// report alone: it contacts nothing, and no object changes state. New hosts
// and apex domains start as candidates, whatever the rules say.
func (s *Store) Import(ctx context.Context, data []byte, now time.Time) (ImportSummary, error) {
	report, err := inspect.ParseReport(data)
	if err != nil {
		return ImportSummary{}, err
	}
	if report.Kind != "scan" && report.Kind != "recon" {
		return ImportSummary{}, fmt.Errorf("only scan and recon reports can be imported; this is a %s report", report.Kind)
	}
	generated, err := reportTime(report.GeneratedAt, now)
	if err != nil {
		return ImportSummary{}, err
	}
	summary := ImportSummary{Kind: report.Kind, GeneratedAt: generated, Incomplete: inspect.ReportIncomplete(report), Added: map[Type]int{}}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		sum := sha256.Sum256(data)
		var run int64
		started := now.UTC().Format(timeFormat)
		if err := tx.QueryRowContext(ctx, `INSERT INTO runs (kind, started_at, finished_at, complete, tool_version, report_kind, report_tool_version, report_generated_at, report_sha256)
			VALUES ('import', ?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) RETURNING id`,
			started, !summary.Incomplete, inspect.Version, report.Kind, clean(report.Tool.Version), generated, hex.EncodeToString(sum[:])).Scan(&run); err != nil {
			return err
		}
		w := &writer{ctx: ctx, tx: tx, run: run, now: now, ids: map[[2]string]string{}, added: summary.Added, software: map[[2]string]int64{}}
		for _, observation := range report.Observations {
			if err := w.observation(observation, generated); err != nil {
				return err
			}
		}
		if report.ThreatContext != nil {
			w.threats(report.ThreatContext.Candidates, generated)
		}
		if w.err != nil {
			return w.err
		}
		summary.Known = len(w.ids)
		for _, count := range w.added {
			summary.Known -= count
		}
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM objects WHERE state = 'candidate'`).Scan(&summary.Candidates)
	})
	return summary, explain(err)
}

// writer records one report inside one transaction. The first failure sticks,
// so callers can record several facts and check once.
type writer struct {
	ctx      context.Context
	tx       *sql.Tx
	run      int64
	now      time.Time
	ids      map[[2]string]string // type and key to object ID
	added    map[Type]int
	software map[[2]string]int64 // host and technology ID to the link between them
	err      error
}

// reportTime reads a time from a report. Evidence from the future would outrank
// everything seen after it, so a report that claims any is refused.
func reportTime(value string, now time.Time) (string, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return "", errors.New("the report has a time that is not valid")
	}
	if parsed.After(now.Add(maxClockSkew)) {
		return "", errors.New("the report is dated in the future; check this machine's clock and the one that made it")
	}
	return parsed.UTC().Format(timeFormat), nil
}

// object returns the ID for a key, adding the object if it is new. A known
// object keeps its state.
func (w *writer) object(kind Type, key, at string) string {
	if w.err != nil {
		return ""
	}
	id, known := w.ids[[2]string{string(kind), key}]
	if !known {
		w.err = w.tx.QueryRowContext(w.ctx, `SELECT id FROM objects WHERE type = ? AND key = ?`, kind, key).Scan(&id)
		if errors.Is(w.err, sql.ErrNoRows) {
			id = w.create(kind, key, at)
		}
		if len(w.ids) >= maxImportObjects {
			w.err = fmt.Errorf("the report names more than %d objects", maxImportObjects)
		}
		if w.err != nil {
			return ""
		}
		w.ids[[2]string{string(kind), key}] = id
	}
	_, w.err = w.tx.ExecContext(w.ctx, `UPDATE objects SET first_seen = min(first_seen, ?1), last_seen = max(last_seen, ?1),
		run_id = CASE WHEN ?1 >= last_seen THEN ?2 ELSE run_id END WHERE id = ?3`, at, w.run, id)
	return id
}

func (w *writer) create(kind Type, key, at string) string {
	var number int64
	if w.err = w.tx.QueryRowContext(w.ctx, `INSERT INTO sequences (type, last) VALUES (?, 1) ON CONFLICT (type) DO UPDATE SET last = last + 1 RETURNING last`, kind).Scan(&number); w.err != nil {
		return ""
	}
	id := fmt.Sprintf("%s-%04d", idPrefixes[kind], number)
	state := sql.NullString{String: Candidate, Valid: kind == Apex || kind == Host || kind == Netblock}
	_, w.err = w.tx.ExecContext(w.ctx, `INSERT INTO objects (id, type, key, state, first_seen, last_seen, run_id) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6)`, id, kind, key, state, at, w.run)
	w.added[kind]++
	return id
}

// link joins two objects and returns the link's ID. It ignores an empty ID, so
// a name that wasn't valid needs no special case.
func (w *writer) link(from, to, relation string, via int64, at string) int64 {
	if w.err != nil || from == "" || to == "" || from == to {
		return 0
	}
	var id int64
	w.err = w.tx.QueryRowContext(w.ctx, `INSERT INTO links (from_id, to_id, relation, via, first_seen, last_seen, run_id) VALUES (?1, ?2, ?3, nullif(?4, 0), ?5, ?5, ?6)
		ON CONFLICT (from_id, to_id, relation, ifnull(via, 0)) DO UPDATE SET
			run_id = CASE WHEN excluded.last_seen >= last_seen THEN excluded.run_id ELSE run_id END,
			first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)
		RETURNING id`, from, to, relation, via, at, w.run).Scan(&id)
	return id
}

// property records a value for an object (a string ID) or a link (an int64).
func (w *writer) property(owner any, name, value, source, at string) {
	object, link := sql.NullString{}, sql.NullInt64{}
	switch id := owner.(type) {
	case string:
		object = sql.NullString{String: id, Valid: id != ""}
	case int64:
		link = sql.NullInt64{Int64: id, Valid: id != 0}
	}
	value = clean(value)
	if w.err != nil || value == "" || (!object.Valid && !link.Valid) {
		return
	}
	_, w.err = w.tx.ExecContext(w.ctx, `INSERT INTO properties (object_id, link_id, name, value, source, first_confirmed, last_confirmed, run_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)
		ON CONFLICT (ifnull(object_id, ''), ifnull(link_id, 0), name, value, source) DO UPDATE SET
			run_id = CASE WHEN excluded.last_confirmed >= last_confirmed THEN excluded.run_id ELSE run_id END,
			first_confirmed = min(first_confirmed, excluded.first_confirmed), last_confirmed = max(last_confirmed, excluded.last_confirmed)`,
		object, link, name, value, source, at, w.run)
}

// host adds a hostname and the apex domain it belongs to. Names in a report
// are untrusted: anything that isn't a hostname, such as a wildcard, is left
// out and returns an empty ID.
func (w *writer) host(name, at string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if !inspect.ValidHostname(name) {
		return ""
	}
	id := w.object(Host, name, at)
	// A name that is itself a public suffix has no owner's domain above it.
	if apex, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		w.link(id, w.object(Apex, apex, at), "part-of", 0, at)
	}
	return id
}

func (w *writer) observation(o inspect.Observation, generated string) error {
	target, err := inspect.NormalizeTarget(o.URL)
	if err != nil {
		return errors.New("the report has an observation of something other than an HTTPS endpoint")
	}
	endpoint, _ := url.Parse(target)
	if endpoint.Hostname() != strings.ToLower(o.Hostname) {
		return errors.New("the report has an observation whose hostname doesn't match its URL")
	}
	if o.ObservedAt == "" {
		o.ObservedAt = generated
	}
	at, err := reportTime(o.ObservedAt, w.now)
	if err != nil {
		return err
	}
	host := w.host(endpoint.Hostname(), at)

	addresses := o.Addresses
	if len(addresses) == 0 && o.Address != "" {
		addresses = []string{o.Address}
	}
	for _, value := range addresses {
		parsed, err := netip.ParseAddr(value)
		if err != nil || parsed.Zone() != "" {
			continue
		}
		key := parsed.Unmap().String()
		address := w.object(Address, key, at)
		public := "no"
		if inspect.IsPublicAddress(key) {
			public = "yes"
		}
		w.property(address, "public", public, sourceDNS, at)
		w.link(host, address, "resolves-to", 0, at)
	}
	if o.DNS != nil {
		w.dns(host, *o.DNS, at)
	}
	if o.HTTP != nil {
		w.response(host, endpoint.EscapedPath(), *o.HTTP, at)
	}
	if o.TLS != nil {
		w.tls(host, *o.TLS, at)
	}
	if o.Page != nil {
		generator := o.Page.Generator
		if generator == "" && o.Page.Status == "analyzed" {
			generator = notPresent
		}
		w.property(host, atPath("page.generator", endpoint.EscapedPath()), generator, sourceSweep, at)
		for _, reference := range o.Page.ThirdPartyOrigins {
			w.origin(host, reference.Origin, at)
		}
	}
	if o.SecurityTXT != nil && slices.Contains([]string{"present", "absent", "invalid"}, o.SecurityTXT.Status) {
		w.property(host, "security-txt", o.SecurityTXT.Status, sourceSweep, at)
		w.property(host, "security-txt.expires", o.SecurityTXT.Expires, sourceSweep, at)
	}
	for _, technology := range o.Technologies {
		w.technology(host, technology, at)
	}
	return w.err
}

func (w *writer) dns(host string, dns inspect.DNSObservation, at string) {
	for _, policy := range []struct {
		name   string
		result inspect.DNSResult
	}{{"dns.spf", dns.SPF}, {"dns.dmarc", dns.DMARC}} {
		switch policy.result.Status {
		case "ok":
			w.property(host, policy.name, strings.Join(policy.result.Records, "\n"), sourceDNS, at)
		case "absent":
			w.property(host, policy.name, notPresent, sourceDNS, at)
		}
	}
	if dns.CNAME != nil {
		for _, name := range dns.CNAME.Records {
			w.link(host, w.host(name, at), "aliases", 0, at)
		}
	}
	if dns.NS != nil {
		for _, name := range dns.NS.Records {
			w.link(host, w.host(name, at), "delegated-to", 0, at)
		}
	}
	for _, record := range dns.MX.Records {
		if _, name, ok := strings.Cut(record, " "); ok {
			w.link(host, w.host(name, at), "mail-via", 0, at)
		}
	}
}

func (w *writer) response(host, path string, response inspect.HTTPObservation, at string) {
	w.property(host, atPath("http.status", path), strconv.Itoa(response.Status), sourceSweep, at)
	for _, name := range inspect.RetainedHeaders() {
		value := strings.Join(response.Headers[name], "\n")
		if strings.TrimSpace(value) == "" {
			value = notPresent
		}
		w.property(host, atPath("http.header."+name, path), value, sourceSweep, at)
	}
	if cookies := response.Cookies; cookies != nil && cookies.Status == "ok" {
		value := notPresent
		if len(cookies.Items) > 0 {
			value = describeCookies(cookies.Items)
		}
		w.property(host, atPath("http.cookies", path), value, sourceSweep, at)
	}
	if redirect := response.Redirect; redirect != nil && redirect.Origin != "" && !redirect.SameHost {
		if destination, err := url.Parse(redirect.Origin); err == nil {
			w.link(host, w.host(destination.Hostname(), at), "redirects-to", 0, at)
		}
	}
}

func (w *writer) tls(host string, tls inspect.TLSObservation, at string) {
	w.property(host, "tls.protocol", tls.Protocol, sourceSweep, at)
	fingerprint := strings.ToLower(tls.FingerprintSHA256)
	if !fingerprintKey.MatchString(fingerprint) {
		return // reports before 0.3.0 don't identify the certificate
	}
	certificate := w.object(Certificate, fingerprint, at)
	key := tls.PublicKeyAlgorithm
	if key != "" && tls.PublicKeyBits > 0 {
		key += " " + strconv.Itoa(tls.PublicKeyBits)
	}
	for _, property := range [][2]string{{"subject", tls.Subject}, {"issuer", tls.Issuer}, {"valid-from", tls.ValidFrom}, {"valid-to", tls.ValidTo},
		{"serial", tls.SerialNumber}, {"signature", tls.SignatureAlgorithm}, {"key", key}, {"names", strings.Join(tls.DNSNames, "\n")}} {
		w.property(certificate, property[0], property[1], sourceSweep, at)
	}
	w.link(host, certificate, "presents", 0, at)
	for _, name := range tls.DNSNames {
		w.link(certificate, w.host(name, at), "covers", 0, at)
	}
}

func (w *writer) origin(host, value, at string) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || len(value) > 2048 {
		return
	}
	// Keep the origin alone, even if the report holds more.
	w.link(host, w.object(Origin, parsed.Scheme+"://"+strings.ToLower(parsed.Host), at), "loads-from", 0, at)
}

func (w *writer) technology(host string, technology inspect.Technology, at string) {
	if technology.Category == "unclaimed-resource" {
		w.property(host, "unclaimed-resource", technology.Name, sourceSweep, at)
		return
	}
	if !technologyKey.MatchString(technology.ID) {
		return
	}
	kind, detail := Technology, "category"
	relation, provider := inspect.ProviderRelation(technology.Category)
	if provider {
		kind, detail = Provider, "role"
	} else {
		relation = "runs"
	}
	id := w.object(kind, technology.ID, at)
	w.property(id, "name", technology.Name, sourceSweep, at)
	w.property(id, detail, technology.Category, sourceSweep, at)
	link := w.link(host, id, relation, 0, at)
	// The version is a fact about this host, not about the product.
	w.property(link, "version", technology.Version, sourceSweep, at)
	w.property(link, "confidence", technology.Confidence, sourceSweep, at)
	w.software[[2]string{host, technology.ID}] = link
}

// threats records vulnerability candidates against the software that led to
// them. They stay candidates: nothing here says a host is vulnerable.
func (w *writer) threats(candidates []inspect.ExploitCandidate, at string) {
	for _, candidate := range candidates {
		target, err := url.Parse(candidate.Target)
		if err != nil || !cveKey.MatchString(candidate.CVE) {
			continue
		}
		host := w.ids[[2]string{string(Host), strings.ToLower(target.Hostname())}]
		via := w.software[[2]string{host, candidate.TechnologyID}]
		if via == 0 {
			continue
		}
		id := w.object(Vulnerability, candidate.CVE, at)
		w.property(id, "name", candidate.Vulnerability, sourceIntel, at)
		if candidate.KEV != nil {
			w.property(id, "kev.added", candidate.KEV.DateAdded, sourceIntel, at)
			w.property(id, "kev.ransomware", candidate.KEV.KnownRansomwareUse, sourceIntel, at)
		}
		if candidate.EPSS != nil {
			w.property(id, "epss.score", strconv.FormatFloat(candidate.EPSS.Score, 'f', -1, 64), sourceIntel, at)
			w.property(id, "epss.percentile", strconv.FormatFloat(candidate.EPSS.Percentile, 'f', -1, 64), sourceIntel, at)
		}
		w.property(w.link(host, id, "affected-by", via, at), "assessment", candidate.Assessment, sourceIntel, at)
	}
}

// atPath keeps a response at another path apart from the one at the root.
func atPath(name, path string) string {
	if path == "" || path == "/" {
		return name
	}
	return name + " " + path
}

func describeCookies(items []inspect.CookieAttributes) string {
	lines := make([]string, 0, len(items))
	for _, cookie := range items {
		parts := []string{}
		for _, flag := range []struct {
			set  bool
			name string
		}{{cookie.Secure, "Secure"}, {cookie.HTTPOnly, "HttpOnly"}, {cookie.SameSite != "", "SameSite=" + cookie.SameSite},
			{cookie.DomainScoped, "Domain"}, {cookie.PathRoot, "Path=/"}, {cookie.Partitioned, "Partitioned"}} {
			if flag.set {
				parts = append(parts, flag.name)
			}
		}
		lines = append(lines, cookie.Name+": "+strings.Join(parts, "; "))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// clean drops control and direction-changing characters, which could disguise
// a value when it is shown, and bounds its length.
func clean(value string) string {
	value = strings.Map(func(ch rune) rune {
		if ch != '\n' && ch < 0x20 || ch >= 0x7f && ch <= 0x9f || ch == 0x061c || ch == 0x200e || ch == 0x200f || ch >= 0x202a && ch <= 0x202e || ch >= 0x2066 && ch <= 0x2069 {
			return -1
		}
		return ch
	}, strings.ToValidUTF8(value, ""))
	value = strings.TrimSpace(value)
	if len(value) > maxValueBytes {
		value = value[:maxValueBytes]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}
