package voice

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

var DefaultPronounce = map[string]string{"clotr": "Clotair"}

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
		w.rules = append(w.rules, rule{re, strings.ReplaceAll(m[k], "$", "$$")})
	}
	return w
}

func (w Words) Apply(s string) string {
	for _, r := range w.rules {
		for range 8 {
			next := r.re.ReplaceAllString(s, "${1}"+r.out+"${2}")
			if next == s {
				break
			}
			s = next
		}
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
