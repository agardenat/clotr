package voice

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	identToken    = regexp.MustCompile(`[\p{L}\p{N}]+(?:[-._][\p{L}\p{N}]+)*`)
	quantityToken = regexp.MustCompile(`^(?:(\d{1,2})h(\d{2})?|(\d+)(\p{L}+))$`)

	frUnitWords = map[string][2]string{
		"s": {"seconde", "secondes"}, "sec": {"seconde", "secondes"}, "ms": {"milliseconde", "millisecondes"},
		"min": {"minute", "minutes"}, "j": {"jour", "jours"}, "d": {"jour", "jours"},
		"Ko": {"kilooctet", "kilooctets"}, "Mo": {"mégaoctet", "mégaoctets"}, "Go": {"gigaoctet", "gigaoctets"}, "To": {"téraoctet", "téraoctets"},
		"KB": {"kilooctet", "kilooctets"}, "MB": {"mégaoctet", "mégaoctets"}, "GB": {"gigaoctet", "gigaoctets"}, "TB": {"téraoctet", "téraoctets"},
		"Ki": {"kibioctet", "kibioctets"}, "Mi": {"mébioctet", "mébioctets"}, "Gi": {"gibioctet", "gibioctets"}, "Ti": {"tébioctet", "tébioctets"},
		"KiB": {"kibioctet", "kibioctets"}, "MiB": {"mébioctet", "mébioctets"}, "GiB": {"gibioctet", "gibioctets"}, "TiB": {"tébioctet", "tébioctets"},
		"x": {"fois", "fois"},
	}

	frLetters = map[rune]string{
		'a': "a", 'b': "bé", 'c': "cé", 'd': "dé", 'e': "eu", 'f': "èf", 'g': "gé", 'h': "ache", 'i': "i",
		'j': "ji", 'k': "ka", 'l': "èl", 'm': "ème", 'n': "ènne", 'o': "o", 'p': "pé", 'q': "ku", 'r': "èr",
		's': "èsse", 't': "té", 'u': "u", 'v': "vé", 'w': "double vé", 'x': "ix", 'y': "i grec", 'z': "zèd",
	}

	wordAcronyms = map[string]bool{"YARN": true, "RAM": true, "NAT": true, "RAID": true, "JSON": true, "YAML": true, "SAML": true}

	shortWords = map[string]bool{"net": true, "com": true, "org": true, "web": true, "dev": true, "app": true, "log": true, "var": true, "run": true, "bin": true, "lib": true, "tmp": true, "opt": true}

	onsets = map[string]bool{
		"bl": true, "br": true, "ch": true, "chr": true, "cl": true, "cr": true, "dr": true, "fl": true, "fr": true,
		"gl": true, "gn": true, "gr": true, "kl": true, "kr": true, "ph": true, "phr": true, "pl": true, "pn": true,
		"pr": true, "ps": true, "qu": true, "sc": true, "sch": true, "scr": true, "sh": true, "sk": true, "sl": true,
		"sm": true, "sn": true, "sp": true, "spl": true, "spr": true, "st": true, "str": true, "sw": true, "th": true,
		"thr": true, "tr": true, "vr": true, "wh": true, "wr": true,
	}
)

const maxSpokenAcronym = 5

type segKind int

const (
	segLower segKind = iota
	segUpper
	segDigit
)

type segment struct {
	text  string
	kind  segKind
	glued bool
}

func isVowel(r rune) bool {
	return strings.ContainsRune("aeiouyàâäéèêëîïôöùûüœæ", unicode.ToLower(r))
}

func hasVowel(s string) bool {
	return strings.IndexFunc(s, isVowel) >= 0
}

func validOnset(c string) bool {
	return len([]rune(c)) <= 1 || onsets[c]
}

func validCoda(c string) bool {
	r := []rune(c)
	switch {
	case len(r) <= 1:
		return true
	case strings.ContainsRune("lmnrs", r[0]) && validCoda(string(r[1:])):
		return true
	case r[len(r)-1] == 's' && validCoda(string(r[:len(r)-1])):
		return true
	case len(r) == 2:
		return r[0] == r[1] || strings.ContainsRune("sthz", r[1]) || c == "ck" || c == "ct" || c == "ft" || c == "pt" || c == "xt"
	}
	return false
}

func validMedial(c string) bool {
	r := []rune(c)
	for i := 0; i <= len(r); i++ {
		if validCoda(string(r[:i])) && validOnset(string(r[i:])) {
			return true
		}
	}
	return false
}

func pronounceable(word string) bool {
	w := []rune(strings.ToLower(word))
	if !hasVowel(word) {
		return false
	}
	for i := 2; i < len(w); i++ {
		if w[i] == w[i-1] && w[i] == w[i-2] {
			return false
		}
	}
	var clusters []string
	start := 0
	first := true
	for i := 0; i <= len(w); i++ {
		if i < len(w) && !isVowel(w[i]) {
			continue
		}
		c := string(w[start:i])
		switch {
		case first:
			if !validOnset(c) {
				return false
			}
			first = false
		case i == len(w):
			if !validCoda(c) {
				return false
			}
		case c != "":
			clusters = append(clusters, c)
		}
		start = i + 1
	}
	for _, c := range clusters {
		if !validMedial(c) {
			return false
		}
	}
	return true
}

func splitSegments(part string) []segment {
	r := []rune(part)
	kind := func(c rune) segKind {
		switch {
		case unicode.IsDigit(c):
			return segDigit
		case unicode.IsUpper(c):
			return segUpper
		}
		return segLower
	}
	var raw []segment
	start := 0
	for i := 1; i <= len(r); i++ {
		cut := i == len(r)
		if !cut {
			a, b := kind(r[i-1]), kind(r[i])
			switch {
			case (a == segDigit) != (b == segDigit):
				cut = true
			case a == segLower && b == segUpper:
				cut = true
			case a == segUpper && b == segUpper && i+1 < len(r) && kind(r[i+1]) == segLower && i+2 != len(r):
				cut = true
			}
		}
		if cut {
			raw = append(raw, segment{text: string(r[start:i])})
			start = i
		}
	}
	letters, digits := false, false
	for i := range raw {
		s := &raw[i]
		first := []rune(s.text)[0]
		switch {
		case unicode.IsDigit(first):
			s.kind, digits = segDigit, true
		case unicode.IsUpper(first) && (len([]rune(s.text)) == 1 || unicode.IsUpper([]rune(s.text)[1])):
			s.kind, letters = segUpper, true
		default:
			s.kind, letters = segLower, true
		}
	}
	for i := range raw {
		raw[i].glued = letters && digits
	}
	return raw
}

func capsPlural(s string) (string, bool) {
	r := []rune(s)
	if len(r) >= 3 && r[len(r)-1] == 's' && strings.ToUpper(string(r[:len(r)-1])) == string(r[:len(r)-1]) {
		return string(r[:len(r)-1]), true
	}
	return s, false
}

type speller struct {
	fr    bool
	names map[string]bool
}

func (sp speller) letters(s string) string {
	var out []string
	for _, c := range s {
		switch {
		case unicode.IsDigit(c):
			if sp.fr {
				out = append(out, frUnits[c-'0'])
			} else {
				out = append(out, string(c))
			}
		case sp.fr:
			l, ok := frLetters[unicode.ToLower(foldAccent(c))]
			if !ok {
				l = string(c)
			}
			out = append(out, l)
		default:
			out = append(out, string(unicode.ToUpper(c)))
		}
	}
	return strings.Join(out, " ")
}

func foldAccent(c rune) rune {
	switch unicode.ToLower(c) {
	case 'à', 'â', 'ä':
		return 'a'
	case 'é', 'è', 'ê', 'ë':
		return 'e'
	case 'î', 'ï':
		return 'i'
	case 'ô', 'ö':
		return 'o'
	case 'ù', 'û', 'ü':
		return 'u'
	case 'ç':
		return 'c'
	}
	return c
}

func (sp speller) number(s string) string {
	if len(s) <= 6 {
		return sp.group(s)
	}
	var groups []string
	head := len(s) % 3
	if head > 0 {
		groups = append(groups, sp.group(s[:head]))
	}
	for i := head; i < len(s); i += 3 {
		groups = append(groups, sp.group(s[i:i+3]))
	}
	return strings.Join(groups, " ")
}

func (sp speller) group(s string) string {
	if !sp.fr {
		return s
	}
	rest := strings.TrimLeft(s, "0")
	var out []string
	for range len(s) - len(rest) {
		out = append(out, frUnits[0])
	}
	if rest != "" {
		n, _ := strconv.ParseInt(rest, 10, 64)
		out = append(out, FrenchNumber(n))
	}
	return strings.Join(out, " ")
}

func (sp speller) upperSpelled(s string) bool {
	return !wordAcronyms[s]
}

func (sp speller) nameSpelled(s string) bool {
	l := strings.ToLower(s)
	return sp.names[l] && (len([]rune(l)) <= 3 || !pronounceable(l))
}

func (sp speller) spokenName(s string) (string, bool) {
	l := strings.ToLower(s)
	if !sp.names[l] || sp.nameSpelled(l) {
		return "", false
	}
	r := []rune(l)
	return strings.ToUpper(string(r[:1])) + string(r[1:]), true
}

func (sp speller) segment(s segment) string {
	if w, ok := sp.spokenName(s.text); ok {
		return w
	}
	switch s.kind {
	case segDigit:
		return sp.number(s.text)
	case segUpper:
		if base, plural := capsPlural(s.text); plural {
			if sp.upperSpelled(base) {
				return sp.letters(base)
			}
			return s.text
		}
		if len([]rune(s.text)) == 1 || sp.upperSpelled(s.text) {
			return sp.letters(s.text)
		}
		return s.text
	}
	l := strings.ToLower(s.text)
	n := len([]rune(l))
	switch {
	case n == 1, n <= 3 && !shortWords[l], !pronounceable(l), sp.nameSpelled(l):
		return sp.letters(s.text)
	}
	return s.text
}

func (sp speller) suspicious(s segment) bool {
	n := len([]rune(s.text))
	switch s.kind {
	case segDigit:
		return true
	case segUpper:
		if _, ok := sp.spokenName(s.text); ok {
			return false
		}
		base, _ := capsPlural(s.text)
		return len([]rune(base)) >= 2 && sp.upperSpelled(base)
	}
	return n >= 2 && (!pronounceable(s.text) || sp.nameSpelled(s.text))
}

func (sp speller) quantity(tok string) (string, bool) {
	m := quantityToken.FindStringSubmatch(tok)
	if m == nil {
		return "", false
	}
	if m[1] != "" {
		if m[2] == "" {
			return m[1] + ":00", true
		}
		return m[1] + ":" + m[2], true
	}
	u, ok := frUnitWords[m[4]]
	if !ok {
		return "", false
	}
	if !sp.fr {
		return tok, true
	}
	if m[3] == "1" || m[3] == "0" {
		return m[3] + " " + u[0], true
	}
	return m[3] + " " + u[1], true
}

func (sp speller) token(tok string) string {
	if q, ok := sp.quantity(tok); ok {
		if !sp.fr {
			return tok
		}
		return q
	}
	var parts, seps []string
	start := 0
	for i, c := range tok {
		if c == '-' || c == '.' || c == '_' {
			parts = append(parts, tok[start:i])
			seps = append(seps, string(c))
			start = i + 1
		}
	}
	parts = append(parts, tok[start:])
	segs := make([][]segment, len(parts))
	technical := false
	for i, p := range parts {
		segs[i] = splitSegments(p)
		for _, s := range segs[i] {
			if s.kind == segDigit && len(segs[i]) > 1 {
				technical = true
			}
		}
	}
	for _, sep := range seps {
		if sep != "-" {
			technical = true
		}
	}
	if len(parts) == 1 {
		return sp.word(tok, segs[0])
	}
	letters := false
	for _, ss := range segs {
		for _, s := range ss {
			if s.kind != segDigit {
				letters = true
			}
			if s.kind != segDigit && sp.suspicious(s) {
				technical = true
			}
		}
	}
	if !letters || !technical {
		return tok
	}
	var b strings.Builder
	for i, ss := range segs {
		if i > 0 {
			switch {
			case seps[i-1] != ".":
				b.WriteString(" ")
			case sp.fr:
				b.WriteString(" point ")
			default:
				b.WriteString(" dot ")
			}
		}
		for j, s := range ss {
			if j > 0 {
				b.WriteString(" ")
			}
			b.WriteString(sp.segment(s))
		}
	}
	return b.String()
}

func (sp speller) word(tok string, segs []segment) string {
	letters, digits := false, false
	for _, s := range segs {
		if s.kind == segDigit {
			digits = true
		} else {
			letters = true
		}
	}
	switch {
	case !letters:
		return tok
	case digits:
		return sp.joined(segs)
	}
	if mixedAcronym(tok) {
		return sp.letters(tok)
	}
	if len(segs) == 1 {
		s := segs[0]
		if w, ok := sp.spokenName(s.text); ok {
			if s.kind == segUpper {
				return w
			}
			return tok
		}
		base, _ := capsPlural(s.text)
		switch {
		case s.kind == segUpper && len([]rune(base)) > maxSpokenAcronym:
			return tok
		case s.kind == segUpper:
			return sp.segment(s)
		case !hasVowel(s.text) && len([]rune(s.text)) >= 2 && len([]rune(s.text)) <= maxSpokenAcronym:
			return sp.letters(s.text)
		case sp.nameSpelled(s.text):
			return sp.letters(s.text)
		}
		return tok
	}
	caps := false
	for _, s := range segs {
		if s.kind == segUpper && len([]rune(s.text)) >= 2 {
			caps = true
		}
	}
	if !caps {
		return tok
	}
	var out []string
	for _, s := range segs {
		if s.kind == segUpper {
			out = append(out, sp.segment(s))
		} else {
			out = append(out, s.text)
		}
	}
	return strings.Join(out, " ")
}

func mixedAcronym(s string) bool {
	r := []rune(s)
	if len(r) < 3 || len(r) > 4 || !unicode.IsUpper(r[0]) {
		return false
	}
	if _, plural := capsPlural(s); plural {
		return false
	}
	up := 0
	for _, c := range r {
		if !unicode.IsLetter(c) {
			return false
		}
		if unicode.IsUpper(c) {
			up++
		}
	}
	return up >= 2 && up < len(r)
}

func (sp speller) joined(segs []segment) string {
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = sp.segment(s)
	}
	return strings.Join(out, " ")
}

func SpellIdentifiers(text, lang string, names map[string]bool) string {
	sp := speller{fr: lang == "fr", names: names}
	var b strings.Builder
	last := 0
	for _, m := range identToken.FindAllStringIndex(text, -1) {
		tok := text[m[0]:m[1]]
		b.WriteString(text[last:m[0]])
		last = m[1]
		if elided(tok, text[m[1]:]) {
			b.WriteString(tok)
			continue
		}
		b.WriteString(sp.token(tok))
	}
	b.WriteString(text[last:])
	return b.String()
}

func elided(tok, rest string) bool {
	if utf8.RuneCountInString(tok) != 1 || !unicode.IsLetter([]rune(tok)[0]) {
		return false
	}
	return strings.HasPrefix(rest, "'") || strings.HasPrefix(rest, "’")
}
