package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// report is a semgrep JSON report (`--json`). Only mapped fields are declared.
type report struct {
	Results []result `json:"results"`
}

type position struct {
	Line int32 `json:"line"`
}

type result struct {
	CheckID string   `json:"check_id"`
	Path    string   `json:"path"`
	Start   position `json:"start"`
	End     position `json:"end"`
	Extra   struct {
		Message  string   `json:"message"`
		Severity string   `json:"severity"`
		Metadata metadata `json:"metadata"`
		Fix      string   `json:"fix"`
	} `json:"extra"`
}

// metadata fields come from the rule author; registry rules use strings or
// lists inconsistently, hence flexStrings.
type metadata struct {
	CWE        flexStrings `json:"cwe"`
	OWASP      flexStrings `json:"owasp"`
	References flexStrings `json:"references"`
	Category   string      `json:"category"`
	Confidence string      `json:"confidence"`
	Likelihood string      `json:"likelihood"`
	Impact     string      `json:"impact"`
	Technology flexStrings `json:"technology"`
	Source     string      `json:"source"`
	Shortlink  string      `json:"shortlink"`
}

// flexStrings decodes a JSON string or array of strings.
type flexStrings []string

func (f *flexStrings) UnmarshalJSON(b []byte) error {
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		*f = list
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		if one != "" {
			*f = []string{one}
		}
		return nil
	}
	// Anything else (numbers, objects) carries nothing we map.
	*f = nil
	return nil
}

// parseReport decodes a semgrep JSON report. An empty file means no results.
func parseReport(data []byte) (report, error) {
	var rep report
	if len(strings.TrimSpace(string(data))) == 0 {
		return rep, nil
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		return rep, fmt.Errorf("semgrep: invalid JSON report: %w", err)
	}
	return rep, nil
}

// severityFor maps semgrep severities onto platform severities. Semgrep uses
// ERROR/WARNING/INFO, and newer rules CRITICAL/HIGH/MEDIUM/LOW.
func severityFor(semgrepSeverity string) string {
	switch strings.ToUpper(strings.TrimSpace(semgrepSeverity)) {
	case "CRITICAL":
		return "critical"
	case "ERROR", "HIGH":
		return "high"
	case "WARNING", "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	default:
		return "info"
	}
}

// severityRank orders platform severities; -1 for unknown.
func severityRank(s string) int {
	for i, v := range connector.Severities {
		if v == strings.ToLower(strings.TrimSpace(s)) {
			return i
		}
	}
	return -1
}

// confidenceScore maps the rule's confidence label to 0-100.
func confidenceScore(label string) float64 {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "HIGH":
		return 90
	case "MEDIUM":
		return 60
	case "LOW":
		return 30
	default:
		return 0
	}
}

var cweID = regexp.MustCompile(`(?i)CWE-(\d+)`)

// cweIDs extracts "CWE-89" from labels like "CWE-89: Improper Neutralization...".
func cweIDs(labels []string) []string {
	var ids []string
	for _, l := range labels {
		if m := cweID.FindStringSubmatch(l); m != nil {
			ids = append(ids, "CWE-"+m[1])
		}
	}
	return uniqueSorted(ids)
}

// toFinding maps one semgrep result onto a Finding. `checkoutDir` is stripped
// from the path; `commit` is the scanned commit.
func toFinding(r result, checkoutDir, commit string) connector.Finding {
	file := relativePath(r.Path, checkoutDir)
	endLine := r.End.Line
	if endLine == 0 {
		endLine = r.Start.Line
	}
	location := file
	if r.Start.Line > 0 {
		location = fmt.Sprintf("%s:%d", file, r.Start.Line)
	}

	md := r.Extra.Metadata
	message := strings.TrimSpace(r.Extra.Message)
	if message == "" {
		message = "Semgrep rule " + r.CheckID + " matched."
	}

	solution := "Review the flagged code and apply the fix the rule describes; see the references for safe patterns."
	if fix := strings.TrimSpace(r.Extra.Fix); fix != "" {
		solution = "Suggested replacement: " + fix
	}

	refs := append([]string{}, md.References...)
	if md.Source != "" {
		refs = append(refs, md.Source)
	}

	tags := []string{"sast", "semgrep"}
	if md.Category != "" {
		tags = append(tags, md.Category)
	}
	tags = append(tags, md.Technology...)
	for _, o := range md.OWASP {
		tags = append(tags, "owasp:"+o)
	}

	return connector.Finding{
		Name:        ruleName(r.CheckID),
		Severity:    severityFor(r.Extra.Severity),
		Description: fmt.Sprintf("%s\n\nFound in %s (rule %s).", message, location, r.CheckID),
		Solution:    solution,
		Tags:        uniqueSorted(tags),
		References:  uniqueSorted(refs),
		CWEID:       cweIDs(md.CWE),
		Confidence:  confidenceScore(md.Confidence),
		FilePath:    file,
		LineStart:   r.Start.Line,
		LineEnd:     endLine,
		Commit:      commit,
		// Stable while the code stays put: same rule, same file, same line.
		Fingerprint: fmt.Sprintf("%s:%s:%d", r.CheckID, file, r.Start.Line),
	}
}

// ruleName turns "python.django.security.injection.sql.sql-injection" into
// "SAST: sql-injection (python.django.security.injection.sql)".
func ruleName(checkID string) string {
	i := strings.LastIndex(checkID, ".")
	if i < 0 {
		return "SAST: " + checkID
	}
	return fmt.Sprintf("SAST: %s (%s)", checkID[i+1:], checkID[:i])
}

// relativePath turns a reported path into a forward-slash path relative to
// the checkout root.
func relativePath(file, root string) string {
	cleaned := filepath.Clean(file)
	if root != "" && filepath.IsAbs(cleaned) {
		if rel, err := filepath.Rel(filepath.Clean(root), cleaned); err == nil && !strings.HasPrefix(rel, "..") {
			cleaned = rel
		}
	}
	return filepath.ToSlash(cleaned)
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
