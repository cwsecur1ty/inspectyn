package inspect

import (
	"fmt"
	"html"
	"html/template"
	"sort"
	"strings"
)

// Human-readable sections for technologies, threat context and the attack
// surface. Every value passes through the same cleaning as other report text.

const maxRenderedEdges = 300

type technologyGroup struct {
	Target       string
	Technologies []Technology
}

func technologyGroups(report Report) []technologyGroup {
	groups := []technologyGroup{}
	for _, observation := range report.Observations {
		if len(observation.Technologies) > 0 {
			groups = append(groups, technologyGroup{Target: observationTarget(observation), Technologies: observation.Technologies})
		}
	}
	return groups
}

func technologyLabel(technology Technology) string {
	label := technology.Name
	if technology.Version != "" {
		label += " " + technology.Version
	}
	return label
}

func sourceLine(source sourceView) string {
	parts := []string{source.Kind + " (" + source.File + ")"}
	if source.SnapshotDate != "" {
		parts = append(parts, "snapshot "+source.SnapshotDate)
	}
	parts = append(parts, fmt.Sprintf("%d entries", source.Entries), "sha256 "+source.SHA256)
	line := strings.Join(parts, ", ")
	if source.Stale {
		line += fmt.Sprintf(" [STALE: %d days old]", source.AgeDays)
	}
	if source.Undated {
		line += " [UNDATED]"
	}
	return line
}

type sourceView struct {
	Kind, File, SnapshotDate, SHA256 string
	Entries, AgeDays                 int
	Stale, Undated                   bool
}

func threatSources(context *ThreatContext) []sourceView {
	views := make([]sourceView, 0, len(context.Sources))
	for _, source := range context.Sources {
		view := sourceView{Kind: source.Kind, File: source.File, SnapshotDate: source.SnapshotDate, SHA256: source.SHA256, Entries: source.Entries, Stale: source.Stale, Undated: source.Undated}
		if source.AgeDays != nil {
			view.AgeDays = *source.AgeDays
		}
		views = append(views, view)
	}
	return views
}

func candidateTags(candidate ExploitCandidate) string {
	tags := []string{}
	if candidate.KEV != nil {
		tag := "KEV"
		if candidate.KEV.DateAdded != "" {
			tag += " " + candidate.KEV.DateAdded
		}
		if strings.EqualFold(candidate.KEV.KnownRansomwareUse, "Known") {
			tag += ", ransomware use known"
		}
		tags = append(tags, tag)
	}
	if candidate.EPSS != nil {
		tags = append(tags, fmt.Sprintf("EPSS %.3f (p%.0f)", candidate.EPSS.Score, candidate.EPSS.Percentile*100))
	}
	for i, actor := range candidate.Actors {
		if i == 2 {
			tags = append(tags, fmt.Sprintf("+%d actors", len(candidate.Actors)-2))
			break
		}
		tags = append(tags, "actor "+actor.Name)
	}
	if candidate.Method != "" {
		tags = append(tags, "match "+candidate.Method)
	}
	return strings.Join(tags, "; ")
}

func surfaceLabels(surface *Surface) map[string]string {
	labels := make(map[string]string, len(surface.Nodes))
	for _, node := range surface.Nodes {
		labels[node.ID] = node.Label
	}
	return labels
}

func surfaceSummaryLine(summary SurfaceSummary) string {
	return fmt.Sprintf("Hosts %d | Addresses %d | Certificates %d (%d shared) | Related names %d | Aliases %d | Providers %d | Technologies %d | Third-party origins %d | Dangling candidates %d",
		summary.Hosts, summary.Addresses, summary.Certificates, summary.SharedCertificates, summary.RelatedNames, summary.Aliases, summary.Providers, summary.Technologies, summary.ThirdPartyOrigins, summary.DanglingCandidates)
}

func writeTextSections(output *strings.Builder, report Report, line func(string) string) {
	if groups := technologyGroups(report); len(groups) > 0 {
		output.WriteString("\nTechnologies (passive observations, not vulnerability claims)\n")
		for _, group := range groups {
			fmt.Fprintf(output, "  %s\n", line(group.Target))
			for _, technology := range group.Technologies {
				evidence := ""
				if len(technology.Evidence) > 0 {
					evidence = " - " + technology.Evidence[0]
				}
				fmt.Fprintf(output, "    %s [%s, %s confidence]%s\n", line(technologyLabel(technology)), line(technology.Category), line(technology.Confidence), line(evidence))
			}
		}
	}
	if threat := report.ThreatContext; threat != nil {
		output.WriteString("\nThreat context\n  " + threat.Statement + "\n  Sources:\n")
		for _, source := range threatSources(threat) {
			fmt.Fprintf(output, "    %s\n", line(sourceLine(source)))
		}
		summary := threat.Summary
		fmt.Fprintf(output, "  Candidates: %d (%d in range, %d not assessable, %d outside range) | KEV %d | ransomware use known %d | stale sources %d\n",
			summary.Candidates, summary.InRange, summary.NotAssessable, summary.OutsideRange, summary.KEV, summary.KnownRansomware, summary.StaleSources)
		for _, candidate := range threat.Candidates {
			label := candidate.Technology
			if candidate.Version != "" {
				label += " " + candidate.Version
			}
			fmt.Fprintf(output, "  [%s] %s | %s | %s\n    %s\n", strings.ToUpper(candidate.Assessment), line(candidate.CVE), line(label), line(candidate.Target), line(candidateTags(candidate)))
		}
	}
	if surface := report.Surface; surface != nil {
		output.WriteString("\nAttack surface (related assets are recorded, not scanned)\n  " + surfaceSummaryLine(surface.Summary) + "\n")
		for _, highlight := range surface.Highlights {
			fmt.Fprintf(output, "  * %s\n", line(highlight))
		}
		labels := surfaceLabels(surface)
		for i, edge := range surface.Edges {
			if i == maxRenderedEdges {
				fmt.Fprintf(output, "  ... %d more relationships in the JSON report\n", len(surface.Edges)-maxRenderedEdges)
				break
			}
			fmt.Fprintf(output, "  %s -[%s]-> %s\n", line(labels[edge.From]), edge.Type, line(labels[edge.To]))
		}
	}
}

func writeMarkdownSections(output *strings.Builder, report Report) {
	if groups := technologyGroups(report); len(groups) > 0 {
		output.WriteString("\n## Technologies\n\nPassive observations from the existing response and DNS answers. They are not vulnerability claims.\n\n| Target | Technology | Category | Confidence | Evidence |\n| --- | --- | --- | --- | --- |\n")
		for _, group := range groups {
			for _, technology := range group.Technologies {
				evidence := ""
				if len(technology.Evidence) > 0 {
					evidence = technology.Evidence[0]
				}
				fmt.Fprintf(output, "| %s | %s | %s | %s | %s |\n", reportMarkdown(group.Target), reportMarkdown(technologyLabel(technology)), reportMarkdown(technology.Category), reportMarkdown(technology.Confidence), reportMarkdown(evidence))
			}
		}
	}
	if threat := report.ThreatContext; threat != nil {
		output.WriteString("\n## Threat context\n\n" + reportMarkdown(threat.Statement) + "\n\n**Sources**\n\n")
		for _, source := range threatSources(threat) {
			fmt.Fprintf(output, "- %s\n", reportMarkdown(sourceLine(source)))
		}
		summary := threat.Summary
		fmt.Fprintf(output, "\nCandidates: %d (%d in range, %d not assessable, %d outside range) | KEV %d | ransomware use known %d | stale sources %d\n\n",
			summary.Candidates, summary.InRange, summary.NotAssessable, summary.OutsideRange, summary.KEV, summary.KnownRansomware, summary.StaleSources)
		if len(threat.Candidates) > 0 {
			output.WriteString("| Assessment | CVE | Technology | Target | Context |\n| --- | --- | --- | --- | --- |\n")
			for _, candidate := range threat.Candidates {
				label := candidate.Technology
				if candidate.Version != "" {
					label += " " + candidate.Version
				}
				fmt.Fprintf(output, "| %s | %s | %s | %s | %s |\n", reportMarkdown(candidate.Assessment), reportMarkdown(candidate.CVE), reportMarkdown(label), reportMarkdown(candidate.Target), reportMarkdown(candidateTags(candidate)))
			}
		}
	}
	if surface := report.Surface; surface != nil {
		output.WriteString("\n## Attack surface\n\nRelated assets come from certificates, DNS answers, redirects and page references. They are recorded, not scanned.\n\n" + reportMarkdown(surfaceSummaryLine(surface.Summary)) + "\n\n")
		for _, highlight := range surface.Highlights {
			fmt.Fprintf(output, "- %s\n", reportMarkdown(highlight))
		}
		if len(surface.Edges) > 0 {
			output.WriteString("\n| From | Relationship | To |\n| --- | --- | --- |\n")
			labels := surfaceLabels(surface)
			for i, edge := range surface.Edges {
				if i == maxRenderedEdges {
					fmt.Fprintf(output, "\n%d more relationships are in the JSON report.\n", len(surface.Edges)-maxRenderedEdges)
					break
				}
				fmt.Fprintf(output, "| %s | %s | %s |\n", reportMarkdown(labels[edge.From]), reportMarkdown(edge.Type), reportMarkdown(labels[edge.To]))
			}
		}
	}
}

// Surface map rendering for self-contained HTML reports. All text is escaped
// here before being marked safe for the template.
var surfaceColumns = [][]string{{"provider", "nameserver", "mailserver"}, {"host"}, {"address", "alias", "certificate"}, {"technology", "origin", "name"}}

var surfaceColors = map[string]string{
	"host": "#1d5f8a", "address": "#5b6b7c", "alias": "#7a5c99", "certificate": "#2e7d5b", "name": "#8a9aab",
	"provider": "#b5651d", "nameserver": "#a0743b", "mailserver": "#a0743b", "technology": "#9c2f4a", "origin": "#6b7f2a",
}

const maxColumnNodes = 40

func surfaceSVG(surface *Surface) template.HTML {
	if surface == nil || len(surface.Nodes) == 0 {
		return ""
	}
	columnOf := map[string]int{}
	for index, types := range surfaceColumns {
		for _, kind := range types {
			columnOf[kind] = index
		}
	}
	columns := make([][]SurfaceNode, len(surfaceColumns))
	for _, node := range surface.Nodes {
		column, ok := columnOf[node.Type]
		if !ok {
			continue
		}
		columns[column] = append(columns[column], node)
	}
	hidden := make([]int, len(columns))
	for i := range columns {
		sort.SliceStable(columns[i], func(a, b int) bool {
			if columns[i][a].Type != columns[i][b].Type {
				return columns[i][a].Type < columns[i][b].Type
			}
			return columns[i][a].Label < columns[i][b].Label
		})
		if len(columns[i]) > maxColumnNodes {
			hidden[i] = len(columns[i]) - maxColumnNodes
			columns[i] = columns[i][:maxColumnNodes]
		}
	}
	const width, columnWidth, rowHeight, top = 960, 240, 24, 40
	position := map[string][2]int{}
	rows := 0
	for i, column := range columns {
		for j, node := range column {
			position[node.ID] = [2]int{i*columnWidth + 12, top + j*rowHeight}
		}
		rows = max(rows, len(column)+1)
	}
	height := top + rows*rowHeight + 16
	var svg strings.Builder
	fmt.Fprintf(&svg, `<svg role="img" aria-label="Attack surface map" viewBox="0 0 %d %d" width="100%%" style="max-width:%dpx;font:12px system-ui,sans-serif">`, width, height, width)
	for i, heading := range []string{"Providers and DNS", "Hosts in scope", "Addresses, aliases, certificates", "Technologies, origins, related names"} {
		fmt.Fprintf(&svg, `<text x="%d" y="20" font-weight="600" fill="#172638">%s</text>`, i*columnWidth+12, html.EscapeString(heading))
	}
	for _, edge := range surface.Edges {
		from, okFrom := position[edge.From]
		to, okTo := position[edge.To]
		if !okFrom || !okTo {
			continue
		}
		x1, y1, x2, y2 := from[0]+200, from[1]-4, to[0], to[1]-4
		if to[0] < from[0] {
			x1, x2 = from[0], to[0]+200
		}
		middle := (x1 + x2) / 2
		fmt.Fprintf(&svg, `<path d="M%d %d C%d %d %d %d %d %d" fill="none" stroke="#9fb0c2" stroke-width="1"><title>%s</title></path>`, x1, y1, middle, y1, middle, y2, x2, y2, html.EscapeString(edge.Type))
	}
	for i, column := range columns {
		for _, node := range column {
			point := position[node.ID]
			color := surfaceColors[node.Type]
			if node.Attributes["dangling"] != "" {
				color = "#c62828"
			}
			label := node.Label
			if len(label) > 32 {
				label = boundedPageText(label, 31) + "…"
			}
			fmt.Fprintf(&svg, `<g><title>%s: %s</title><circle cx="%d" cy="%d" r="5" fill="%s"/><text x="%d" y="%d" fill="#172638">%s</text></g>`,
				html.EscapeString(node.Type), html.EscapeString(cleanReportText(node.Label)), point[0]+5, point[1]-4, color, point[0]+15, point[1], html.EscapeString(cleanReportText(label)))
		}
		if hidden[i] > 0 {
			fmt.Fprintf(&svg, `<text x="%d" y="%d" fill="#5b6b7c">+%d more in JSON</text>`, i*columnWidth+12, top+len(column)*rowHeight, hidden[i])
		}
	}
	svg.WriteString(`</svg>`)
	return template.HTML(svg.String())
}

type htmlSections struct {
	Technologies []technologyGroup
	Threat       *ThreatContext
	Sources      []sourceView
	Surface      *Surface
	SurfaceMap   template.HTML
	Edges        []edgeView
	MoreEdges    int
}

type edgeView struct{ From, Type, To string }

func buildHTMLSections(report Report) htmlSections {
	sections := htmlSections{Technologies: technologyGroups(report), Threat: report.ThreatContext, Surface: report.Surface}
	if report.ThreatContext != nil {
		sections.Sources = threatSources(report.ThreatContext)
	}
	if report.Surface != nil {
		sections.SurfaceMap = surfaceSVG(report.Surface)
		labels := surfaceLabels(report.Surface)
		for i, edge := range report.Surface.Edges {
			if i == maxRenderedEdges {
				sections.MoreEdges = len(report.Surface.Edges) - maxRenderedEdges
				break
			}
			sections.Edges = append(sections.Edges, edgeView{From: labels[edge.From], Type: edge.Type, To: labels[edge.To]})
		}
	}
	return sections
}

const htmlSectionsTemplate = `{{define "sections"}}{{with .Sections}}{{if .Technologies}}<h2>Technologies</h2><p class="coverage">Passive observations from the existing response and DNS answers. They are not vulnerability claims.</p><table><tr><th>Target</th><th>Technology</th><th>Category</th><th>Confidence</th><th>Evidence</th></tr>{{range .Technologies}}{{$target := .Target}}{{range .Technologies}}<tr><td>{{clean $target}}</td><td>{{clean .Name}}{{if .Version}} {{clean .Version}}{{end}}</td><td>{{clean .Category}}</td><td>{{clean .Confidence}}</td><td>{{range $i, $e := .Evidence}}{{if $i}}; {{end}}{{clean $e}}{{end}}</td></tr>{{end}}{{end}}</table>{{end}}
{{with .Threat}}<h2>Threat context</h2><p class="coverage">{{.Statement}}</p><p>Candidates: {{.Summary.Candidates}} ({{.Summary.InRange}} in range, {{.Summary.NotAssessable}} not assessable, {{.Summary.OutsideRange}} outside range) | KEV {{.Summary.KEV}} | ransomware use known {{.Summary.KnownRansomware}} | stale sources {{.Summary.StaleSources}}</p>{{end}}{{if .Sources}}<h3>Sources</h3><ul>{{range .Sources}}<li>{{clean (sourceLine .)}}</li>{{end}}</ul>{{end}}
{{with .Threat}}{{if .Candidates}}<table><tr><th>Assessment</th><th>CVE</th><th>Technology</th><th>Target</th><th>Context</th></tr>{{range .Candidates}}<tr class="{{.Assessment}}"><td>{{.Assessment}}</td><td>{{clean .CVE}}{{if .Vulnerability}}<br><small>{{clean .Vulnerability}}</small>{{end}}</td><td>{{clean .Technology}}{{if .Version}} {{clean .Version}}{{end}}</td><td>{{clean .Target}}</td><td>{{clean (tags .)}}{{if .Briefing}}<br><small>{{clean .Briefing}}</small>{{end}}</td></tr>{{end}}</table>{{end}}{{end}}
{{with .Surface}}<h2>Attack surface</h2><p class="coverage">Related assets come from certificates, DNS answers, redirects and page references. They are recorded, not scanned.</p><p>{{summary .Summary}}</p>{{if .Highlights}}<ul>{{range .Highlights}}<li>{{clean .}}</li>{{end}}</ul>{{end}}{{end}}{{if .SurfaceMap}}<div class="map">{{.SurfaceMap}}</div>{{end}}{{if .Edges}}<details><summary>Relationships</summary><table><tr><th>From</th><th>Relationship</th><th>To</th></tr>{{range .Edges}}<tr><td>{{clean .From}}</td><td>{{.Type}}</td><td>{{clean .To}}</td></tr>{{end}}</table>{{if .MoreEdges}}<p>{{.MoreEdges}} more relationships are in the JSON report.</p>{{end}}</details>{{end}}{{end}}{{end}}`
