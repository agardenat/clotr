package voice

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

var DefaultPronounce = map[string]string{"clotr": "Clotair"}

var (
	verbAfter  = regexp.MustCompile(`^-(?:moi|toi|le|la|les|lui|nous|vous|leur|en|y)(?:$|[^\p{L}\p{N}])`)
	verbBefore = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(?:je|tu|me|te|ne)\s+$`)
)

type Words struct {
	rules []rule
}

type rule struct {
	re  *regexp.Regexp
	out string
}

func NewWords(m map[string]string) Words {
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b string) int {
		if d := len(b) - len(a); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var w Words
	for _, k := range keys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		re := regexp.MustCompile(`(?i)(^|[^\p{L}\p{N}])` + regexp.QuoteMeta(k) + `($|[^\p{L}\p{N}])`)
		w.rules = append(w.rules, rule{re, m[k]})
	}
	return w
}

func (w Words) Apply(s string) string {
	for _, r := range w.rules {
		s = r.apply(s)
	}
	return s
}

func (r rule) apply(s string) string {
	for range 8 {
		var b strings.Builder
		last, changed := 0, false
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			start, end := m[3], m[4]
			if verbAfter.MatchString(s[end:]) || verbBefore.MatchString(s[:start]) {
				continue
			}
			b.WriteString(s[last:start])
			b.WriteString(r.out)
			last, changed = end, true
		}
		if !changed {
			return s
		}
		b.WriteString(s[last:])
		s = b.String()
	}
	return s
}

func Pronounce(extra map[string]string) Words {
	m := maps.Clone(DefaultPronounce)
	maps.Copy(m, extra)
	return NewWords(m)
}

func PronounceFrench(extra map[string]string) Words {
	m := maps.Clone(DefaultFrench)
	maps.Copy(m, DefaultPronounce)
	maps.Copy(m, extra)
	return NewWords(m)
}
