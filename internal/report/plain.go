package report

import (
	"regexp"
	"strings"
)

const citation = `\[E(?:\d+\.)?\d{3,}(?:\s*[-–,;/]\s*E?(?:\d+\.)?\d{3,})*\]`

var (
	citationRe      = regexp.MustCompile(`\s*` + citation)
	citationParenRe = regexp.MustCompile(`\s*\(\s*(?:` + citation + `\s*[,;/]?\s*)+\)`)
	citationMoreRe  = regexp.MustCompile(citation + ` \+\d+\s*$`)
	proofLabel      = regexp.MustCompile(`(?i)^\s*(?:[-*]\s+)?\**(?:preuves?|evidence)\**\s*:?\s*\**$`)
	proofHeader     = regexp.MustCompile(`(?i)^\**(?:preuves?|evidence)\**$`)
	tableRule       = regexp.MustCompile(`^\s*\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*$`)
	headingLine     = regexp.MustCompile(`^#{1,6}\s+`)
)

func StripEvidence(md string) string {
	lines := strings.Split(md, "\n")
	out := make([]string, 0, len(lines))
	fence := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fence = !fence
		}
		if fence {
			out = append(out, l)
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(l), "|") && i+1 < len(lines) && tableRule.MatchString(lines[i+1]) {
			end := i
			for end < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[end]), "|") {
				end++
			}
			for _, row := range dropProofColumns(lines[i:end]) {
				out = append(out, stripLine(row))
			}
			i = end - 1
			continue
		}
		s := stripLine(l)
		if s != l && proofLabel.MatchString(s) {
			continue
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func stripLine(l string) string {
	if !citationRe.MatchString(l) {
		return l
	}
	l = citationMoreRe.ReplaceAllString(l, "")
	l = citationParenRe.ReplaceAllString(l, "")
	l = citationRe.ReplaceAllString(l, "")
	return strings.TrimRight(l, " ")
}

func dropProofColumns(rows []string) []string {
	var drop []int
	for i, c := range cells(rows[0]) {
		if proofHeader.MatchString(c) {
			drop = append(drop, i)
		}
	}
	if len(drop) == 0 {
		return rows
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		var kept []string
		for j, c := range cells(r) {
			skip := false
			for _, d := range drop {
				skip = skip || d == j
			}
			if !skip {
				kept = append(kept, c)
			}
		}
		out[i] = "| " + strings.Join(kept, " | ") + " |"
	}
	return out
}

func cells(row string) []string {
	row = strings.TrimSpace(row)
	row = strings.TrimPrefix(row, "|")
	if strings.HasSuffix(row, "|") && !strings.HasSuffix(row, `\|`) {
		row = strings.TrimSuffix(row, "|")
	}
	var out []string
	var cur strings.Builder
	for i := 0; i < len(row); i++ {
		switch {
		case row[i] == '\\' && i+1 < len(row):
			cur.WriteByte(row[i])
			i++
			cur.WriteByte(row[i])
		case row[i] == '|':
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(row[i])
		}
	}
	return append(out, strings.TrimSpace(cur.String()))
}

func Plain(md string) string {
	var out []string
	for _, l := range strings.Split(StripEvidence(md), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(l, "# ") || strings.HasPrefix(t, "```") {
			continue
		}
		l = headingLine.ReplaceAllString(l, "")
		out = append(out, strings.ReplaceAll(l, "**", ""))
	}
	return strings.TrimSpace(blankLines.ReplaceAllString(strings.Join(out, "\n"), "\n\n"))
}
