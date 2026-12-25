package composevet

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
)

// RenderText formats a Report for terminal output with optional ANSI colors.
func RenderText(rep Report, color bool) string {
	var b strings.Builder
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	fmt.Fprintf(&b, "%s  (%s: %s)\n", c("1", "composevet v"+rep.Version), rep.Mode, rep.Target)
	scoreStr := fmt.Sprintf("%d/100 (%s)", rep.Summary.Score, rep.Summary.Grade)
	if rep.Summary.Score >= 80 {
		scoreStr = c("32;1", scoreStr)
	} else if rep.Summary.Score >= 50 {
		scoreStr = c("33;1", scoreStr)
	} else {
		scoreStr = c("31;1", scoreStr)
	}
	fmt.Fprintf(&b, "Security Score: %s  |  Files: %d  |  Units: %d  |  Issues: %d error, %d warn, %d info  |  Suppressed: %d\n",
		scoreStr, rep.Summary.Files, rep.Summary.Units,
		rep.Summary.Errors, rep.Summary.Warnings, rep.Summary.Infos, rep.Summary.Suppressed)

	if len(rep.Files) == 0 {
		b.WriteString("\nNo Dockerfiles or Compose files found.\n")
		return b.String()
	}

	b.WriteString("\nFILES\n")
	for _, fr := range rep.Files {
		badge := c("32;1", "PASS")
		if fr.Errors > 0 {
			badge = c("31;1", "FAIL")
		} else if fr.Warnings > 0 {
			badge = c("33;1", "WARN")
		}
		unitLabel := "services"
		if fr.Kind == FileKindDockerfile {
			unitLabel = "stages"
		}
		fmt.Fprintf(&b, "  %s  %-34s  %-10s  (%d %s, %d err, %d warn, %d info)\n",
			badge, fr.Path, string(fr.Kind), fr.Units, unitLabel, fr.Errors, fr.Warnings, fr.Infos)
	}

	if len(rep.Findings) == 0 {
		b.WriteString("\nNo container security or reliability issues detected.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "\nFINDINGS (%d)\n", len(rep.Findings))
	for _, f := range rep.Findings {
		sev := strings.ToUpper(string(f.Severity))
		switch f.Severity {
		case SeverityError:
			sev = c("31;1", fmt.Sprintf("%-5s", sev))
		case SeverityWarn:
			sev = c("33;1", fmt.Sprintf("%-5s", sev))
		default:
			sev = c("36;1", fmt.Sprintf("%-5s", sev))
		}
		loc := fmt.Sprintf("%s:%d", f.File, f.Line)
		if f.Subject != "" {
			loc += " (" + f.Subject + ")"
		}
		fmt.Fprintf(&b, "\n  %s %s [%s] %s\n", sev, c("1", f.RuleID), string(f.Category), loc)
		fmt.Fprintf(&b, "    %s\n", f.Message)
		if f.Snippet != "" {
			fmt.Fprintf(&b, "    Line: %s\n", c("2", f.Snippet))
		}
		fmt.Fprintf(&b, "    Fix:  %s\n", f.Remediation)
	}
	return b.String()
}

// RenderJSON encodes a Report as indented JSON.
func RenderJSON(rep Report) (string, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderMarkdown formats a Report as a PR-friendly Markdown summary.
func RenderMarkdown(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## composevet v%s Report\n\n", rep.Version)
	fmt.Fprintf(&b, "- **Score**: `%d/100 (%s)`\n", rep.Summary.Score, rep.Summary.Grade)
	fmt.Fprintf(&b, "- **Files**: %d | **Errors**: %d | **Warnings**: %d | **Info**: %d | **Suppressed**: %d\n\n",
		rep.Summary.Files, rep.Summary.Errors, rep.Summary.Warnings, rep.Summary.Infos, rep.Summary.Suppressed)

	if len(rep.Findings) == 0 {
		b.WriteString("No container security or reliability issues found.\n")
		return b.String()
	}

	b.WriteString("| Severity | Rule | Category | Location | Message |\n")
	b.WriteString("| :---: | :--- | :--- | :--- | :--- |\n")
	for _, f := range rep.Findings {
		loc := fmt.Sprintf("`%s:%d`", f.File, f.Line)
		msg := strings.ReplaceAll(f.Message, "|", "\\|")
		fmt.Fprintf(&b, "| **%s** | `%s` | `%s` | %s | %s |\n",
			strings.ToUpper(string(f.Severity)), f.RuleID, f.Category, loc, msg)
	}
	return b.String()
}

// RenderSARIF encodes findings as SARIF 2.1.0 for GitHub Code Scanning.
func RenderSARIF(rep Report) (string, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		ShortDescription sarifMsg `json:"shortDescription"`
		Help             sarifMsg `json:"help"`
	}
	type sarifArtifact struct {
		URI string `json:"uri"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           sarifRegion   `json:"region"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMsg        `json:"message"`
		Locations []sarifLocation `json:"locations"`
	}

	rules := make([]sarifRule, 0, len(allRules))
	for _, r := range allRules {
		rules = append(rules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifMsg{Text: r.Description},
			Help:             sarifMsg{Text: r.Remediation},
		})
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		lvl := "note"
		if f.Severity == SeverityError {
			lvl = "error"
		} else if f.Severity == SeverityWarn {
			lvl = "warning"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   lvl,
			Message: sarifMsg{Text: f.Message + " Fix: " + f.Remediation},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysLoc{
						ArtifactLocation: sarifArtifact{URI: f.File},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "composevet",
						"version":        rep.Version,
						"informationUri": "https://github.com/zhaizhoux/composevet",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderHTML generates a standalone interactive dark-mode HTML audit report.
func RenderHTML(rep Report) string {
	var rows strings.Builder
	for _, f := range rep.Findings {
		fmt.Fprintf(&rows, `<tr data-sev="%s"><td><span class="badge %s">%s</span></td><td><code>%s</code></td><td>%s</td><td><code>%s:%d</code></td><td><div>%s</div><div class="fix">Fix: %s</div></td></tr>`,
			html.EscapeString(string(f.Severity)),
			html.EscapeString(string(f.Severity)),
			html.EscapeString(strings.ToUpper(string(f.Severity))),
			html.EscapeString(f.RuleID),
			html.EscapeString(string(f.Category)),
			html.EscapeString(f.File),
			f.Line,
			html.EscapeString(f.Message),
			html.EscapeString(f.Remediation),
		)
	}
	if rows.Len() == 0 {
		rows.WriteString(`<tr><td colspan="5" style="text-align:center;color:#4ade80;padding:24px;">No container security or reliability issues detected.</td></tr>`)
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>composevet v%s Audit Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  h1 { margin: 0 0 8px; font-size: 24px; }
  .sub { color: #94a3b8; margin-bottom: 24px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
  .card .k { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
  .card .v { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .filters { margin-bottom: 16px; display: flex; gap: 8px; }
  button { background: #1e293b; color: #e2e8f0; border: 1px solid #475569; border-radius: 6px; padding: 6px 12px; cursor: pointer; }
  button.active { background: #2563eb; border-color: #2563eb; }
  table { width: 100%%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 12px; border-bottom: 1px solid #334155; vertical-align: top; font-size: 14px; }
  th { background: #0b1220; color: #94a3b8; font-size: 12px; text-transform: uppercase; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge.error { background: #7f1d1d; color: #fecaca; }
  .badge.warn { background: #78350f; color: #fde68a; }
  .badge.info { background: #0c4a6e; color: #bae6fd; }
  .fix { color: #94a3b8; font-size: 12px; margin-top: 4px; }
  code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>composevet v%s — Container Security &amp; Reliability Report</h1>
  <div class="sub">Mode: %s &middot; Target: <code>%s</code></div>
  <div class="cards">
    <div class="card"><div class="k">Score</div><div class="v">%d/100 (%s)</div></div>
    <div class="card"><div class="k">Files</div><div class="v">%d</div></div>
    <div class="card"><div class="k">Errors</div><div class="v" style="color:#f87171">%d</div></div>
    <div class="card"><div class="k">Warnings</div><div class="v" style="color:#fbbf24">%d</div></div>
    <div class="card"><div class="k">Info</div><div class="v" style="color:#38bdf8">%d</div></div>
  </div>
  <div class="filters">
    <button class="active" onclick="filterSev('all', this)">All (%d)</button>
    <button onclick="filterSev('error', this)">Errors (%d)</button>
    <button onclick="filterSev('warn', this)">Warnings (%d)</button>
    <button onclick="filterSev('info', this)">Info (%d)</button>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Category</th><th>Location</th><th>Details</th></tr></thead>
    <tbody id="rows">%s</tbody>
  </table>
</div>
<script>
function filterSev(sev, btn) {
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#rows tr').forEach(tr => {
    const s = tr.getAttribute('data-sev');
    tr.style.display = (!s || sev === 'all' || s === sev) ? '' : 'none';
  });
}
</script>
</body>
</html>
`,
		html.EscapeString(rep.Version),
		html.EscapeString(rep.Version),
		html.EscapeString(rep.Mode),
		html.EscapeString(rep.Target),
		rep.Summary.Score,
		html.EscapeString(rep.Summary.Grade),
		rep.Summary.Files,
		rep.Summary.Errors,
		rep.Summary.Warnings,
		rep.Summary.Infos,
		len(rep.Findings),
		rep.Summary.Errors,
		rep.Summary.Warnings,
		rep.Summary.Infos,
		rows.String(),
	)
}
