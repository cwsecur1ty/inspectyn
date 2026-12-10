package inspect

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// The attack-surface map is derived only from evidence already in the report.
// Names found in certificates, DNS answers, redirects or page references are
// recorded as related assets; they are never added to the scan scope.
const (
	maxSurfaceNodes = 1500
	maxSurfaceEdges = 4000
)

type Surface struct {
	Nodes      []SurfaceNode  `json:"nodes"`
	Edges      []SurfaceEdge  `json:"edges"`
	Summary    SurfaceSummary `json:"summary"`
	Highlights []string       `json:"highlights"`
	Truncated  bool           `json:"truncated,omitempty"`
}

type SurfaceNode struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Label      string            `json:"label"`
	InScope    bool              `json:"inScope,omitempty"`
	Category   string            `json:"category,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type SurfaceEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

type SurfaceSummary struct {
	Hosts              int `json:"hosts"`
	Addresses          int `json:"addresses"`
	Certificates       int `json:"certificates"`
	SharedCertificates int `json:"sharedCertificates"`
	RelatedNames       int `json:"relatedNames"`
	Aliases            int `json:"aliases"`
	Providers          int `json:"providers"`
	Technologies       int `json:"technologies"`
	ThirdPartyOrigins  int `json:"thirdPartyOrigins"`
	DanglingCandidates int `json:"danglingCandidates"`
}

var providerCategories = map[string]string{
	"cdn": "served-by", "waf": "protected-by", "paas": "hosted-on", "hosting": "hosted-on", "storage": "hosted-on",
	"load-balancer": "served-by", "saas": "hosted-on",
	"dns": "dns-by", "email-provider": "mail-by", "certificate-authority": "certificate-by",
}

// ProviderRelation names the link from a host to a provider in this category.
// ok is false when the category is software the host runs.
func ProviderRelation(category string) (relation string, ok bool) {
	relation, ok = providerCategories[category]
	return relation, ok
}

type surfaceBuilder struct {
	surface *Surface
	nodes   map[string]*SurfaceNode
	edges   map[string]bool
}

func (b *surfaceBuilder) node(kind, value, label string) *SurfaceNode {
	id := kind + ":" + value
	if existing := b.nodes[id]; existing != nil {
		return existing
	}
	if len(b.surface.Nodes) >= maxSurfaceNodes {
		b.surface.Truncated = true
		return nil
	}
	b.surface.Nodes = append(b.surface.Nodes, SurfaceNode{ID: id, Type: kind, Label: boundedPageText(label, 200)})
	created := &b.surface.Nodes[len(b.surface.Nodes)-1]
	b.nodes[id] = created
	return created
}

func (b *surfaceBuilder) edge(from, to *SurfaceNode, kind string) {
	if from == nil || to == nil || from.ID == to.ID {
		return
	}
	key := from.ID + "\x00" + to.ID + "\x00" + kind
	if b.edges[key] {
		return
	}
	if len(b.surface.Edges) >= maxSurfaceEdges {
		b.surface.Truncated = true
		return
	}
	b.edges[key] = true
	b.surface.Edges = append(b.surface.Edges, SurfaceEdge{From: from.ID, To: to.ID, Type: kind})
}

func setAttribute(node *SurfaceNode, key, value string) {
	if node == nil || value == "" {
		return
	}
	if node.Attributes == nil {
		node.Attributes = map[string]string{}
	}
	node.Attributes[key] = boundedPageText(value, 300)
}

// BuildSurface turns observations into a graph. dangling lists hostnames with
// dangling-DNS review candidates so the map can flag them.
func BuildSurface(observations []Observation, targets []string, dangling map[string]bool) *Surface {
	surface := &Surface{Nodes: []SurfaceNode{}, Edges: []SurfaceEdge{}, Highlights: []string{}}
	// Pre-size so node pointers stay valid while appending.
	surface.Nodes = make([]SurfaceNode, 0, maxSurfaceNodes)
	b := &surfaceBuilder{surface: surface, nodes: map[string]*SurfaceNode{}, edges: map[string]bool{}}
	inScope := map[string]bool{}
	for _, target := range targets {
		if parsed, err := url.Parse(target); err == nil && parsed.Hostname() != "" {
			host := strings.ToLower(parsed.Hostname())
			inScope[host] = true
			node := b.node("host", host, host)
			if node != nil {
				node.InScope = true
				previous := ""
				if node.Attributes != nil {
					previous = node.Attributes["endpoints"]
				}
				if previous != "" {
					previous += ", "
				}
				setAttribute(node, "endpoints", previous+target)
			}
		}
	}
	certificateHosts := map[string][]string{}
	certificateNames := map[string]int{}
	for _, observation := range observations {
		host := b.node("host", strings.ToLower(observation.Hostname), strings.ToLower(observation.Hostname))
		if host == nil {
			continue
		}
		host.InScope = true
		if dangling[strings.ToLower(observation.Hostname)] {
			setAttribute(host, "dangling", "review candidate")
		}
		if observation.HTTP != nil {
			setAttribute(host, "status", fmt.Sprintf("HTTP %d", observation.HTTP.Status))
		}
		for _, address := range observation.Addresses {
			b.edge(host, b.node("address", address, address), "resolves-to")
		}
		if dns := observation.DNS; dns != nil {
			if dns.CNAME != nil {
				for _, alias := range dns.CNAME.Records {
					name := strings.TrimSuffix(strings.ToLower(alias), ".")
					b.edge(host, b.node("alias", name, name), "aliases")
				}
			}
			if dns.NS != nil {
				for _, nameserver := range dns.NS.Records {
					name := strings.TrimSuffix(strings.ToLower(nameserver), ".")
					b.edge(host, b.node("nameserver", name, name), "delegated-to")
				}
			}
			for _, record := range dns.MX.Records {
				if _, exchanger, ok := strings.Cut(record, " "); ok {
					name := strings.TrimSuffix(strings.ToLower(exchanger), ".")
					b.edge(host, b.node("mailserver", name, name), "mail-via")
				}
			}
		}
		if tls := observation.TLS; tls != nil && tls.FingerprintSHA256 != "" {
			short := tls.FingerprintSHA256
			if len(short) > 16 {
				short = short[:16]
			}
			certificate := b.node("certificate", tls.FingerprintSHA256, "Certificate "+short)
			setAttribute(certificate, "subject", tls.Subject)
			setAttribute(certificate, "issuer", tls.Issuer)
			setAttribute(certificate, "validTo", tls.ValidTo)
			b.edge(host, certificate, "presents")
			if !containsString(certificateHosts[tls.FingerprintSHA256], host.ID) {
				certificateHosts[tls.FingerprintSHA256] = append(certificateHosts[tls.FingerprintSHA256], host.ID)
			}
			related := 0
			for _, name := range tls.DNSNames {
				name = strings.ToLower(name)
				if inScope[name] {
					b.edge(certificate, b.node("host", name, name), "covers")
					continue
				}
				related++
				b.edge(certificate, b.node("name", name, name), "covers")
			}
			certificateNames[tls.FingerprintSHA256] = related
			if tls.DNSNamesTruncated {
				setAttribute(certificate, "names", "truncated")
			}
		}
		for _, technology := range observation.Technologies {
			if technology.Category == "unclaimed-resource" {
				setAttribute(host, "unclaimed", technology.Name)
				continue
			}
			if relation, ok := providerCategories[technology.Category]; ok {
				provider := b.node("provider", technology.ID, technology.Name)
				if provider != nil {
					provider.Category = technology.Category
				}
				b.edge(host, provider, relation)
				continue
			}
			label := technology.Name
			if technology.Version != "" {
				label += " " + technology.Version
			}
			value := technology.ID
			if technology.Version != "" {
				value += "@" + technology.Version
			}
			node := b.node("technology", value, label)
			if node != nil {
				node.Category = technology.Category
				setAttribute(node, "confidence", technology.Confidence)
			}
			b.edge(host, node, "runs")
		}
		if page := observation.Page; page != nil {
			for _, origin := range page.ThirdPartyOrigins {
				node := b.node("origin", origin.Origin, strings.TrimPrefix(strings.TrimPrefix(origin.Origin, "https://"), "http://"))
				if node != nil && !strings.HasPrefix(origin.Origin, "https://") {
					setAttribute(node, "scheme", "http")
				}
				setAttribute(node, "loadedAs", strings.Join(origin.Kinds, ", "))
				b.edge(host, node, "loads-from")
			}
		}
		if observation.HTTP != nil && observation.HTTP.Redirect != nil && observation.HTTP.Redirect.Origin != "" && !observation.HTTP.Redirect.SameHost {
			origin := observation.HTTP.Redirect.Origin
			destination, _ := url.Parse(origin)
			if destination != nil && inScope[strings.ToLower(destination.Hostname())] {
				b.edge(host, b.node("host", strings.ToLower(destination.Hostname()), strings.ToLower(destination.Hostname())), "redirects-to")
			} else {
				b.edge(host, b.node("origin", origin, strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")), "redirects-to")
			}
		}
	}
	summarizeSurface(surface, certificateHosts, certificateNames)
	return surface
}

func summarizeSurface(surface *Surface, certificateHosts map[string][]string, certificateNames map[string]int) {
	summary := &surface.Summary
	for _, node := range surface.Nodes {
		switch node.Type {
		case "host":
			summary.Hosts++
			if node.Attributes["dangling"] != "" {
				summary.DanglingCandidates++
			}
		case "address":
			summary.Addresses++
		case "certificate":
			summary.Certificates++
		case "name":
			summary.RelatedNames++
		case "alias":
			summary.Aliases++
		case "provider":
			summary.Providers++
		case "technology":
			summary.Technologies++
		case "origin":
			summary.ThirdPartyOrigins++
		}
	}
	fingerprints := make([]string, 0, len(certificateHosts))
	for fingerprint := range certificateHosts {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)
	for _, fingerprint := range fingerprints {
		hosts := certificateHosts[fingerprint]
		if len(hosts) > 1 {
			summary.SharedCertificates++
			names := make([]string, len(hosts))
			for i, id := range hosts {
				names[i] = strings.TrimPrefix(id, "host:")
			}
			sort.Strings(names)
			surface.Highlights = append(surface.Highlights, fmt.Sprintf("%d hosts present the same certificate (%s); a key compromise or renewal failure affects all of them.", len(hosts), strings.Join(names, ", ")))
		}
		if related := certificateNames[fingerprint]; related >= 5 {
			host := strings.TrimPrefix(hosts[0], "host:")
			surface.Highlights = append(surface.Highlights, fmt.Sprintf("The certificate served by %s also names %d hosts outside this run. They are recorded as related assets, not scanned.", host, related))
		}
	}
	if summary.DanglingCandidates > 0 {
		surface.Highlights = append(surface.Highlights, fmt.Sprintf("%d host(s) have dangling-DNS review candidates; see the findings for evidence.", summary.DanglingCandidates))
	}
	if summary.ThirdPartyOrigins >= 10 {
		surface.Highlights = append(surface.Highlights, fmt.Sprintf("Pages reference %d third-party origins. Each one can change what visitors receive.", summary.ThirdPartyOrigins))
	}
}

// evaluateDangling emits at most one review candidate per observation. It
// relies on CNAME evidence (requested with DNS details), address absence,
// certificate mismatch, and provider "unclaimed" page fingerprints.
func evaluateDangling(observation Observation, failures []CheckError) (Finding, bool) {
	target := observationTarget(observation)
	var cnames []string
	if observation.DNS != nil && observation.DNS.CNAME != nil {
		cnames = observation.DNS.CNAME.Records
	}
	var prone []Technology
	var unclaimed *Technology
	for i, technology := range observation.Technologies {
		if technology.Category == "unclaimed-resource" {
			unclaimed = &observation.Technologies[i]
			continue
		}
		if technologyTakeoverProne(technology.ID) {
			for _, evidence := range technology.Evidence {
				if strings.HasPrefix(evidence, "canonical name ") {
					prone = append(prone, technology)
					break
				}
			}
		}
	}
	aliasText := ""
	if len(cnames) > 0 {
		aliasText = " The resolver's canonical name is " + strings.Join(cnames, ", ") + "."
	}
	remediation := "Confirm the resource exists and belongs to your organization. If it was deleted, remove or update the DNS record; if it is in use, claim the custom domain at the provider."
	if unclaimed != nil {
		provider := technologyProvider(unclaimed.ID)
		providerName := provider
		if entry := fingerprintIndex[provider]; entry != nil {
			providerName = entry.Name
		}
		evidence := "The response matches " + providerName + "'s page for an unclaimed or missing resource (" + strings.Join(unclaimed.Evidence, "; ") + ")." + aliasText + " Ownership of the provider resource was not verified."
		return Finding{RuleID: "INSPECTYN_DNS_DANGLING_CANDIDATE", Severity: "high", State: "Needs review", Target: target,
			Title: "Hostname may point at an unclaimed " + providerName + " resource", Evidence: evidence, Remediation: remediation}, true
	}
	if len(prone) == 0 {
		return Finding{}, false
	}
	provider := prone[0].Name
	if observation.DNS != nil && observation.DNS.A.Status == "absent" && observation.DNS.AAAA.Status == "absent" {
		return Finding{RuleID: "INSPECTYN_DNS_DANGLING_CANDIDATE", Severity: "high", State: "Needs review", Target: target,
			Title:       "Hostname aliases a " + provider + " name that returns no address",
			Evidence:    "The canonical name points at " + provider + ", where takeovers of unclaimed resources have been reported, and no A or AAAA address was returned." + aliasText + " The provider resource was not contacted or verified.",
			Remediation: remediation}, true
	}
	for _, failure := range failures {
		if failure.Code == "TLS_CERTIFICATE_INVALID" && failure.Message == tlsHostnameMismatch {
			return Finding{RuleID: "INSPECTYN_DNS_DANGLING_CANDIDATE", Severity: "medium", State: "Needs review", Target: target,
				Title:       "Hostname aliases " + provider + " but the provider presents another certificate",
				Evidence:    "The canonical name points at " + provider + ", where takeovers of unclaimed resources have been reported, and the TLS certificate does not cover this hostname. This is consistent with an unclaimed or misconfigured custom domain." + aliasText,
				Remediation: remediation}, true
		}
	}
	return Finding{}, false
}
