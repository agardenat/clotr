package voice

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	frUnits  = []string{"zéro", "un", "deux", "trois", "quatre", "cinq", "six", "sept", "huit", "neuf", "dix", "onze", "douze", "treize", "quatorze", "quinze", "seize"}
	frTens   = []string{"", "", "vingt", "trente", "quarante", "cinquante", "soixante"}
	numToken = regexp.MustCompile(`(\d{1,2}):(\d{2})|\d+(?:[.,]\d+)*(?:\s?%)?`)
)

func frBelow100(n int) string {
	switch {
	case n <= 16:
		return frUnits[n]
	case n < 20:
		return "dix-" + frUnits[n-10]
	case n < 70:
		t, u := n/10, n%10
		switch u {
		case 0:
			return frTens[t]
		case 1:
			return frTens[t] + " et un"
		}
		return frTens[t] + "-" + frUnits[u]
	case n < 80:
		if n == 71 {
			return "soixante et onze"
		}
		return "soixante-" + frBelow100(n-60)
	case n == 80:
		return "quatre-vingts"
	}
	return "quatre-vingt-" + frBelow100(n-80)
}

func frBelow1000(n int, final bool) string {
	h, r := n/100, n%100
	var s string
	switch {
	case h == 1:
		s = "cent"
	case h > 1:
		s = frUnits[h] + " cent"
		if r == 0 && final {
			s += "s"
		}
	}
	if r == 0 {
		if s == "" {
			return frUnits[0]
		}
		return s
	}
	tail := frBelow100(r)
	if r == 80 && !final {
		tail = "quatre-vingt"
	}
	if s == "" {
		return tail
	}
	return s + " " + tail
}

func FrenchNumber(n int64) string {
	if n < 0 {
		return "moins " + FrenchNumber(-n)
	}
	if n == 0 {
		return frUnits[0]
	}
	var parts []string
	for _, g := range []struct {
		size       int64
		one, many  string
		invariable bool
	}{{1_000_000_000, "un milliard", "milliards", false}, {1_000_000, "un million", "millions", false}, {1000, "mille", "mille", true}} {
		if q := n / g.size; q > 0 {
			switch {
			case q == 1:
				parts = append(parts, g.one)
			default:
				parts = append(parts, frBelow1000(int(q), false)+" "+g.many)
			}
			n %= g.size
		}
	}
	if n > 0 {
		parts = append(parts, frBelow1000(int(n), true))
	}
	return strings.Join(parts, " ")
}

func frDigits(s string) string {
	if len(s) > 1 && s[0] == '0' {
		var out []string
		for _, c := range s {
			out = append(out, frUnits[c-'0'])
		}
		return strings.Join(out, " ")
	}
	if len(s) > 12 {
		return s
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return s
	}
	return FrenchNumber(n)
}

func wordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func SpellNumbers(text string) string {
	var b strings.Builder
	last := 0
	for _, m := range numToken.FindAllStringIndex(text, -1) {
		before, _ := utf8.DecodeLastRuneInString(text[:m[0]])
		after, _ := utf8.DecodeRuneInString(text[m[1]:])
		if m[0] > 0 && wordRune(before) || m[1] < len(text) && wordRune(after) {
			continue
		}
		b.WriteString(text[last:m[0]])
		b.WriteString(spellToken(text[m[0]:m[1]]))
		last = m[1]
	}
	b.WriteString(text[last:])
	return b.String()
}

func spellToken(tok string) string {
	if m := numToken.FindStringSubmatch(tok); m[1] != "" {
		h, min := frDigits(m[1]), m[2]
		out := h + " heure"
		if h != "un" && h != "zéro" {
			out += "s"
		}
		if min != "00" {
			out += " " + frDigits(strings.TrimPrefix(min, "0"))
		}
		return out
	}
	pct := strings.HasSuffix(tok, "%")
	tok = strings.TrimSpace(strings.TrimSuffix(tok, "%"))
	var words []string
	start := 0
	for i := 0; i <= len(tok); i++ {
		if i == len(tok) || tok[i] == '.' || tok[i] == ',' {
			words = append(words, frDigits(tok[start:i]))
			if i < len(tok) {
				if tok[i] == '.' {
					words = append(words, "point")
				} else {
					words = append(words, "virgule")
				}
			}
			start = i + 1
		}
	}
	out := strings.Join(words, " ")
	if pct {
		out += " pour cent"
	}
	return out
}
