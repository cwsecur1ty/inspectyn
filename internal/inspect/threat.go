package inspect

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cwsecur1ty/inspectyn/internal/intel"
)

const threatStatement = "Candidates mean supplied intelligence names a product that was passively observed. They do not establish that an endpoint is vulnerable or compromised. Version strings can be absent, generic or inaccurate, and vendors backport fixes."

type ThreatContext struct {
	Statement  string             `json:"statement"`
	MaxAgeDays int                `json:"maxAgeDays"`
	Sources    []intel.Source     `json:"sources"`
	Summary    ThreatSummary      `json:"summary"`
	Candidates []ExploitCandidate `json:"candidates"`
}

type ThreatSummary struct {
	Technologies        int `json:"technologies"`
	MatchedTechnologies int `json:"matchedTechnologies"`
	Candidates          int `json:"candidates"`
	InRange             int `json:"inRange"`
	NotAssessable       int `json:"notAssessable"`
	OutsideRange        int `json:"outsideRange"`
	KEV                 int `json:"kev"`
	KnownRansomware     int `json:"knownRansomware"`
	StaleSources        int `json:"staleSources"`
}

type ExploitCandidate struct {
	Target       string `json:"target"`
	TechnologyID string `json:"technologyId"`
	Technology   string `json:"technology"`
	Version      string `json:"version,omitempty"`
	intel.Match
}

func intelPaths(config *IntelConfig) intel.Paths {
	if config == nil {
		return intel.Paths{}
	}
	return intel.Paths{KEV: config.KEV, EPSS: config.EPSS, Feed: config.Feed, MaxAgeDays: config.MaxAgeDays}
}

// buildThreatContext matches observed technologies against loaded intel and
// returns grouped findings: one per target and technology.
func buildThreatContext(set *intel.Set, observations []Observation) (*ThreatContext, []Finding) {
	context := &ThreatContext{Statement: threatStatement, MaxAgeDays: set.MaxAgeDays, Sources: set.Sources, Candidates: []ExploitCandidate{}}
	for _, source := range set.Sources {
		if source.Stale {
			context.Summary.StaleSources++
		}
	}
	findings := []Finding{}
	for _, observation := range observations {
		target := observationTarget(observation)
		for _, technology := range observation.Technologies {
			keys := TechnologyIntel(technology.ID)
			if keys == nil {
				continue
			}
			context.Summary.Technologies++
			matches := set.Match(intel.Product{Vendors: keys.Vendors, Products: keys.Products, CPEs: keys.CPEs, Version: technology.Version})
			if len(matches) == 0 {
				continue
			}
			context.Summary.MatchedTechnologies++
			for _, match := range matches {
				context.Candidates = append(context.Candidates, ExploitCandidate{Target: target, TechnologyID: technology.ID, Technology: technology.Name, Version: technology.Version, Match: match})
				context.Summary.Candidates++
				switch match.Assessment {
				case "in-range":
					context.Summary.InRange++
				case "outside-range":
					context.Summary.OutsideRange++
				default:
					context.Summary.NotAssessable++
				}
				if match.KEV != nil {
					context.Summary.KEV++
					if strings.EqualFold(match.KEV.KnownRansomwareUse, "Known") {
						context.Summary.KnownRansomware++
					}
				}
			}
			if finding, ok := threatFinding(target, technology, matches); ok {
				findings = append(findings, finding)
			}
		}
	}
	// Strongest candidates first across all targets: version matches, then
	// known ransomware use, then EPSS. Ties keep target order.
	rank := map[string]int{"in-range": 0, "not-assessable": 1, "outside-range": 2}
	sort.SliceStable(context.Candidates, func(a, b int) bool {
		left, right := context.Candidates[a], context.Candidates[b]
		if rank[left.Assessment] != rank[right.Assessment] {
			return rank[left.Assessment] < rank[right.Assessment]
		}
		if knownRansomware(left.Match) != knownRansomware(right.Match) {
			return knownRansomware(left.Match)
		}
		return epssScore(left.Match) > epssScore(right.Match)
	})
	return context, findings
}

func knownRansomware(match intel.Match) bool {
	return match.KEV != nil && strings.EqualFold(match.KEV.KnownRansomwareUse, "Known")
}

func epssScore(match intel.Match) float64 {
	if match.EPSS == nil {
		return -1
	}
	return match.EPSS.Score
}

func threatFinding(target string, technology Technology, matches []intel.Match) (Finding, bool) {
	var inRange, unassessed, outside []intel.Match
	for _, match := range matches {
		switch match.Assessment {
		case "in-range":
			inRange = append(inRange, match)
		case "outside-range":
			outside = append(outside, match)
		default:
			unassessed = append(unassessed, match)
		}
	}
	label := technology.Name
	if technology.Version != "" {
		label += " " + technology.Version
	}
	observed := label + " was observed passively"
	if len(technology.Evidence) > 0 {
		observed += " (" + technology.Evidence[0] + ")"
	}
	observed += ". "
	switch {
	case len(inRange) > 0:
		return Finding{RuleID: "INSPECTYN_EXPLOITED_TECH_VERSION_MATCH", Severity: "high", Target: target,
			Title:       "Observed version falls in a known-exploited range: " + label,
			Evidence:    observed + fmt.Sprintf("Supplied intelligence lists %d exploited CVE(s) whose affected range includes this version string: %s. ", len(inRange), candidateList(inRange)) + "Version strings can be inaccurate and fixes may be backported; exploitability was not tested.",
			Remediation: "Confirm the deployed build with the system owner, apply the vendor fixes or mitigations for the listed CVEs, and review the service for signs of compromise if it was exposed while exploitation was active."}, true
	case len(unassessed) > 0:
		reason := unassessed[0].AssessmentReason
		return Finding{RuleID: "INSPECTYN_EXPLOITED_TECH_EXPOSED", Severity: "medium", State: "Needs review", Target: target,
			Title:       "Product with known-exploited vulnerabilities is exposed: " + technology.Name,
			Evidence:    observed + fmt.Sprintf("Supplied intelligence lists %d exploited CVE(s) for this product: %s. %s", len(unassessed), candidateList(unassessed), reason),
			Remediation: "Establish the exact deployed version with the system owner and compare it with the vendor advisories for the listed CVEs. Restrict exposure of management and access interfaces where possible."}, true
	case len(outside) > 0:
		return Finding{RuleID: "INSPECTYN_EXPLOITED_TECH_OUTSIDE_RANGE", Severity: "info", State: "Observed", Target: target,
			Title:       "Observed version is outside known-exploited ranges: " + label,
			Evidence:    observed + fmt.Sprintf("The version string falls outside the supplied affected ranges for %d exploited CVE(s): %s. This does not establish that the product is patched.", len(outside), candidateList(outside)),
			Remediation: "Keep the product updated and re-run the check when new intelligence is published."}, true
	}
	return Finding{}, false
}

func candidateList(matches []intel.Match) string {
	limit := min(len(matches), 6)
	parts := make([]string, 0, limit+1)
	for _, match := range matches[:limit] {
		tags := []string{}
		if match.KEV != nil {
			tag := "KEV"
			if strings.EqualFold(match.KEV.KnownRansomwareUse, "Known") {
				tag += ", ransomware use known"
			}
			tags = append(tags, tag)
		}
		if match.EPSS != nil {
			tags = append(tags, fmt.Sprintf("EPSS %.2f", match.EPSS.Score))
		}
		if len(match.Actors) > 0 {
			tags = append(tags, "actor: "+match.Actors[0].Name)
		}
		part := match.CVE
		if len(tags) > 0 {
			part += " (" + strings.Join(tags, "; ") + ")"
		}
		parts = append(parts, part)
	}
	if len(matches) > limit {
		parts = append(parts, fmt.Sprintf("and %d more", len(matches)-limit))
	}
	return strings.Join(parts, ", ")
}

func loadIntel(config *IntelConfig, now time.Time) (*intel.Set, error) {
	paths := intelPaths(config)
	if paths.Empty() {
		if config != nil && config.MaxAgeDays != 0 {
			return nil, fmt.Errorf("intel maxAgeDays needs at least one intel file")
		}
		return nil, nil
	}
	return intel.Load(paths, now)
}
