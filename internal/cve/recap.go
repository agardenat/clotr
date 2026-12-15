package cve

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/agardenat/clotr/internal/i18n"
	"golang.org/x/text/unicode/norm"
)

var (
	evidenceRef = regexp.MustCompile(`\s*(\[E\d+(?:\.\d+)?(?:\s*[-–,;/]\s*E?\d+(?:\.\d+)?)*\]|\(E\d+(?:\.\d+)?(?:\s*[-–,;/]\s*E?\d+(?:\.\d+)?)*\))+`)
	sectionHead = regexp.MustCompile(`^##\s+(\d+)\.`)
	planEntry   = regexp.MustCompile(`^\d+[.)]\s+\*\*(.+?)\*\*\s*:?\s*(.*)$`)
	planBullet  = regexp.MustCompile(`^\s*[-*]\s+(?:\*\*)?([^:*]{2,40}?)(?:\*\*)?\s*:\s*(?:\*\*)?\s*(.*)$`)
	assetHead   = regexp.MustCompile(`^\*\*(?:([^\p{L}\p{N}\s*]+)\s+)?(.+?)\*\*`)
	spaces      = regexp.MustCompile(`\s+`)
)

const (
	colWhy = iota
	colMitigation
	colFix
	colOther
)

type recapCard struct {
	asset, icon, found, exposure, traces, excerpt, missing string
}

type recapRow struct {
	asset, detail string
	cells         [3]string
}

type recapSubject struct {
	ids      []string
	positive []*recapCard
	unknown  []*recapCard
	rows     []*recapRow
	top      map[*recapCard]int
}

func Recap(md string) string {
	var subjects []*recapSubject
	var cur *recapSubject
	var row *recapRow
	var card *recapCard
	section, last := "", -1
	for _, l := range strings.Split(md, "\n") {
		t := strings.TrimSpace(l)
		if h, ok := strings.CutPrefix(t, "# "); ok && len(Extract(h)) > 0 {
			cur = &recapSubject{ids: Extract(h)}
			subjects = append(subjects, cur)
			section, row, card = "", nil, nil
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(t, "#") {
			section, row, card = "", nil, nil
			if m := sectionHead.FindStringSubmatch(t); m != nil {
				section = m[1]
			}
			continue
		}
		switch section {
		case "3", "4":
			if m := assetHead.FindStringSubmatch(t); m != nil && !strings.HasPrefix(t, "**"+i18n.R("cve.none_positive")) {
				card = &recapCard{asset: strings.TrimSpace(m[2]), icon: m[1]}
				if section == "3" {
					cur.positive = append(cur.positive, card)
				} else {
					cur.unknown = append(cur.unknown, card)
				}
				continue
			}
			m := planBullet.FindStringSubmatch(t)
			if m == nil || card == nil || !strings.HasPrefix(t, "-") {
				continue
			}
			switch strings.TrimSpace(m[1]) {
			case i18n.R("cve.col.found"):
				card.found = clean(m[2])
			case i18n.R("cve.col.exposure"):
				card.exposure = clean(m[2])
			case i18n.R("cve.col.traces"):
				card.traces = clean(m[2])
			case i18n.R("cve.col.excerpt"):
				card.excerpt = strings.TrimSpace(m[2])
			case i18n.R("cve.col.missing"):
				card.missing = clean(m[2])
			}
		case "6":
			if m := planEntry.FindStringSubmatch(t); m != nil {
				row = &recapRow{asset: clean(m[1]), detail: trimDetail(clean(m[2]))}
				cur.rows = append(cur.rows, row)
				last = -1
				continue
			}
			if row == nil || t == "" {
				continue
			}
			if m := planBullet.FindStringSubmatch(l); m != nil && (strings.HasPrefix(t, "-") || strings.HasPrefix(t, "* ")) {
				last = column(m[1])
				if last != colOther {
					row.cells[last] = join(row.cells[last], clean(m[2]))
				}
				continue
			}
			if last >= 0 && last < colOther {
				row.cells[last] = join(row.cells[last], clean(t))
			}
		}
	}
	if len(subjects) == 0 {
		return ""
	}
	var ids, none []string
	for _, s := range subjects {
		ids = append(ids, s.ids...)
	}
	var b strings.Builder
	b.WriteString("# " + i18n.R("cve.recap.title") + " " + strings.Join(ids, ", ") + "\n")
	var cards, unknown []string
	for _, s := range subjects {
		cve := strings.Join(s.ids, ", ")
		unknown = append(unknown, unknownLines(s.unknown, cve)...)
		before := len(cards)
		for _, r := range s.rows {
			if r.cells[colMitigation] == "" && r.cells[colFix] == "" {
				continue
			}
			matched := s.cardsFor(r.asset + " " + r.detail)
			why := r.cells[colWhy]
			if why == "" {
				why = r.detail
			}
			if why == "" && len(matched) > 0 {
				why = matched[0].found
			}
			state := stateOf(matched)
			if state == "" {
				state = stateIn(r.asset + " " + r.detail)
			}
			if alert := alertOf(matched); alert != "" {
				state = strings.TrimSuffix(alert+" · "+state, " · ")
			}
			icon, _, _ := strings.Cut(state, " ")
			var c strings.Builder
			c.WriteString("## " + strings.TrimSpace(icon+" "+cve) + " · " + r.asset + "\n\n")
			rows := [][2]string{{i18n.R("cve.recap.state"), state}}
			if tr := tracesOf(matched); tr != "" {
				rows = append(rows, [2]string{i18n.R("cve.col.traces"), tr})
			}
			for _, c := range matched {
				if c.excerpt != "" {
					rows = append(rows, [2]string{i18n.R("cve.col.excerpt"), c.asset + colon() + c.excerpt})
				}
			}
			rows = append(rows, [][2]string{
				{i18n.R("cve.recap.why"), why},
				{i18n.R("cve.recap.mitigation"), r.cells[colMitigation]},
				{i18n.R("cve.recap.fix"), r.cells[colFix]},
			}...)
			for _, kv := range rows {
				c.WriteString("- **" + kv[0] + "**" + colon() + orDash(kv[1]) + "\n")
			}
			cards = append(cards, c.String())
		}
		if len(cards) == before {
			none = append(none, s.ids...)
		}
	}
	for _, c := range cards {
		b.WriteString("\n" + c)
	}
	if len(none) > 0 {
		b.WriteString("\n" + i18n.R("cve.recap.none", strings.Join(none, ", ")) + "\n")
	}
	if len(unknown) > 0 {
		b.WriteString("\n## ❓ " + i18n.R("cve.recap.unknown") + "\n\n")
		b.WriteString(strings.Join(unknown, "\n") + "\n")
	}
	return b.String()
}

var legacyExposure = []struct{ label, level string }{
	{"neutralisée par la configuration", Neutralized}, {"neutralized by the configuration", Neutralized},
	{"limitée", Limited}, {"limited", Limited},
	{"non mesurée", Unmeasured}, {"not measured", Unmeasured},
	{"exposé", Exposed}, {"exposed", Exposed},
}

func (c *recapCard) level() string {
	e := strings.TrimPrefix(c.exposure, "**")
	for _, x := range []string{Neutralized, Limited, Exposed, Unmeasured} {
		if strings.HasPrefix(e, i18n.R("cve.exp1."+x)) {
			return x
		}
	}
	for _, l := range legacyExposure {
		if strings.HasPrefix(e, l.label) {
			return l.level
		}
	}
	return ""
}

func alertOf(cards []*recapCard) string {
	for _, x := range []struct{ icon, key string }{{Icon(Compromised), "cve.st.compromised"}, {SuspectIcon, "cve.st.suspected"}} {
		for _, c := range cards {
			if c.icon == x.icon {
				return x.icon + " " + i18n.R(x.key)
			}
		}
	}
	return ""
}

func tracesOf(cards []*recapCard) string {
	var out []string
	for _, x := range append([]string{TracesFound, TracesSuspect}, traceStates...) {
		label := i18n.R("cve.tr." + x)
		for _, c := range cards {
			if strings.HasPrefix(strings.TrimPrefix(c.traces, "**"), label) {
				out = append(out, label)
				break
			}
		}
	}
	return strings.Join(out, " · ")
}

func stateOf(cards []*recapCard) string {
	by := map[string][]string{}
	var levels []string
	for _, x := range exposures {
		for _, c := range cards {
			if c.level() == x {
				if len(by[x]) == 0 {
					levels = append(levels, x)
				}
				by[x] = append(by[x], c.asset)
			}
		}
	}
	var out []string
	for _, x := range levels {
		s := ExposureIcon(x) + " " + i18n.R("cve.exp1."+x)
		if len(levels) > 1 {
			s += " (" + strings.Join(by[x], ", ") + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, " · ")
}

func stateIn(text string) string {
	t := fold(text)
	for _, x := range []string{Neutralized, Limited, Exposed} {
		if strings.Contains(t, fold(i18n.R("cve.exp1."+x))) {
			return ExposureIcon(x) + " " + i18n.R("cve.exp1."+x)
		}
	}
	return ""
}

func rowText(text string) string {
	lower := strings.ToLower(text)
	return lower + " " + strings.Join(expandRanges(lower), " ")
}

func (s *recapSubject) score(c *recapCard, lower string) int {
	a := strings.ToLower(c.asset)
	if strings.Contains(lower, a) {
		return 10
	}
	leaf, parent := leafOf(a), parentOf(a)
	n := 0
	if len(leaf) > 3 && containsWord(lower, leaf) {
		n += 2
	}
	if parent != "" && len(parent) > 3 && containsWord(lower, parent) {
		n += 2
	}
	if n > 0 {
		if inst, _, ok := strings.Cut(a, "/"); ok && containsWord(lower, inst) {
			n++
		}
	}
	return n
}

func (s *recapSubject) best(c *recapCard) int {
	if s.top == nil {
		s.top = map[*recapCard]int{}
		for _, r := range s.rows {
			if r.cells[colMitigation] == "" && r.cells[colFix] == "" {
				continue
			}
			lower := rowText(r.asset + " " + r.detail)
			for _, x := range s.positive {
				s.top[x] = max(s.top[x], s.score(x, lower))
			}
		}
	}
	return s.top[c]
}

func (s *recapSubject) cardsFor(text string) []*recapCard {
	lower := rowText(text)
	var out []*recapCard
	for _, c := range s.positive {
		if n := s.score(c, lower); n > 0 && n >= s.best(c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		for _, c := range s.positive {
			if slices.ContainsFunc(assetTokens(c.asset), func(tok string) bool { return containsWord(lower, tok) }) {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 && len(s.positive) == 1 {
		return s.positive
	}
	return out
}

func leafOf(asset string) string {
	return strings.ToLower(asset[strings.LastIndex(asset, "/")+1:])
}

func parentOf(asset string) string {
	parts := strings.Split(strings.ToLower(asset), "/")
	if len(parts) < 3 {
		return ""
	}
	return parts[len(parts)-2]
}

var hostRange = regexp.MustCompile(`([\p{L}][\p{L}\d_-]*?[\p{L}_-])(\d+)((?:\s*[-/]\s*\d+)+)`)

func expandRanges(text string) []string {
	var out []string
	for _, m := range hostRange.FindAllStringSubmatch(text, -1) {
		prefix, first := m[1], m[2]
		prev := first
		out = append(out, prefix+first)
		rest := m[3]
		for rest != "" {
			rest = strings.TrimSpace(rest)
			sep := rest[0]
			rest = strings.TrimSpace(rest[1:])
			n := 0
			for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
				n++
			}
			num := rest[:n]
			rest = rest[n:]
			if sep == '-' && len(num) == len(prev) {
				a, _ := strconv.Atoi(prev)
				b, _ := strconv.Atoi(num)
				if b > a && b-a <= 500 {
					for i := a + 1; i < b; i++ {
						out = append(out, prefix+fmt.Sprintf("%0*d", len(num), i))
					}
				}
			}
			if len(num) == len(first) {
				out = append(out, prefix+num)
			}
			prev = num
		}
	}
	return out
}

func assetTokens(asset string) []string {
	parts := strings.Split(strings.ToLower(asset), "/")
	var out []string
	if len(parts) > 2 {
		out = append(out, parts[1:len(parts)-1]...)
	}
	if host, _, ok := strings.Cut(parts[len(parts)-1], "."); ok {
		out = append(out, host)
	}
	return slices.DeleteFunc(out, func(t string) bool { return len(t) <= 4 })
}

func containsWord(text, word string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], word)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(word)
		if (start == 0 || !wordRune(text[:start], true)) && (end == len(text) || !wordRune(text[end:], false)) {
			return true
		}
		i = start + 1
	}
}

func wordRune(s string, last bool) bool {
	var r rune
	if last {
		r, _ = utf8.DecodeLastRuneInString(s)
	} else {
		r, _ = utf8.DecodeRuneInString(s)
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_'
}

const groupFrom = 3

func trimDetail(s string) string {
	s = strings.TrimSpace(strings.TrimLeft(s, "—–-: "))
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		s = s[1 : len(s)-1]
	}
	if strings.Count(s, "(") > strings.Count(s, ")") {
		s += ")"
	}
	return strings.TrimSpace(s)
}

func unknownLines(cards []*recapCard, cve string) []string {
	var parents []string
	groups := map[string][]*recapCard{}
	for _, c := range cards {
		p, _ := path.Split(c.asset)
		if _, ok := groups[p]; !ok {
			parents = append(parents, p)
		}
		groups[p] = append(groups[p], c)
	}
	var out []string
	for _, p := range parents {
		g := groups[p]
		if p == "" || len(g) < groupFrom {
			for _, c := range g {
				out = append(out, "- **"+c.asset+"** ("+cve+")"+colon()+orDash(c.missing))
			}
			continue
		}
		var names []string
		for _, c := range g {
			names = append(names, path.Base(c.asset))
		}
		out = append(out, "- **"+strings.TrimSuffix(p, "/")+"** ("+cve+", "+i18n.R("cve.recap.n_assets", len(g))+" : "+strings.Join(names, ", ")+")"+colon()+orDash(g[0].missing))
	}
	return out
}

func column(label string) int {
	l := fold(label)
	switch {
	case strings.Contains(l, "pourquoi") || strings.Contains(l, "why") || strings.Contains(l, "constat") || strings.Contains(l, "trouve") || strings.Contains(l, "found"):
		return colWhy
	case strings.Contains(l, "mitigation") || strings.Contains(l, "contournement") || strings.Contains(l, "workaround") || strings.Contains(l, "palliati"):
		return colMitigation
	case strings.Contains(l, "correcti") || strings.Contains(l, "fix") || strings.Contains(l, "patch") || strings.Contains(l, "remediation"):
		return colFix
	}
	return colOther
}

func fold(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(strings.ToLower(s)) {
		if !unicode.Is(unicode.Mn, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func clean(s string) string {
	s = evidenceRef.ReplaceAllString(s, "")
	s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "**"), "**"))
	return strings.ReplaceAll(s, "**", "")
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + " " + b
}
