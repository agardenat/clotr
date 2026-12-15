package report

import (
	"regexp"
	"strings"
)

const (
	oralOpen  = "<oral>"
	oralClose = "</oral>"
)

var (
	oralBlock    = regexp.MustCompile(`(?is)\s*<oral>(.*?)</oral>\s*`)
	spokenURL    = regexp.MustCompile(`https?://\S+`)
	spokenLink   = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	spokenMarks  = regexp.MustCompile("[*_`#>|~]+")
	spokenBullet = regexp.MustCompile(`(?m)^\s*(?:[-+•]|\d+[.)])\s+`)
	spokenSpace  = regexp.MustCompile(`\s+`)
)

func SplitOral(md string) (string, string) {
	m := oralBlock.FindStringSubmatchIndex(md)
	if m == nil {
		return md, ""
	}
	oral := strings.TrimSpace(md[m[2]:m[3]])
	rest := md[:m[0]]
	if rest != "" {
		rest += "\n\n"
	}
	return strings.TrimSpace(rest + md[m[1]:]), oral
}

func LiveOral(text string) (oral string, done bool) {
	i := strings.Index(strings.ToLower(text), oralOpen)
	if i < 0 {
		return "", false
	}
	body := text[i+len(oralOpen):]
	j := strings.Index(strings.ToLower(body), oralClose)
	if j < 0 {
		return "", false
	}
	return strings.TrimSpace(body[:j]), true
}

func HideOral(text string) string {
	lower := strings.ToLower(text)
	i := strings.Index(lower, oralOpen)
	if i < 0 {
		if k := strings.LastIndex(text, "<"); k >= 0 && strings.HasPrefix(oralOpen, strings.ToLower(text[k:])) {
			return text[:k]
		}
		return text
	}
	j := strings.Index(lower[i:], oralClose)
	if j < 0 {
		return text[:i]
	}
	return strings.TrimSpace(text[:i] + "\n\n" + strings.TrimLeft(text[i+j+len(oralClose):], "\n "))
}

func Spoken(text string) string {
	text = StripEvidence(text)
	text = spokenLink.ReplaceAllString(text, "$1")
	text = spokenURL.ReplaceAllString(text, "")
	text = spokenBullet.ReplaceAllString(text, "")
	text = spokenMarks.ReplaceAllString(text, " ")
	return strings.TrimSpace(spokenSpace.ReplaceAllString(text, " "))
}

func FirstParagraph(md string) string {
	for _, block := range strings.Split(Plain(StripEvidence(md)), "\n\n") {
		block = strings.TrimSpace(block)
		if block == "" || len([]rune(block)) < 20 && !strings.ContainsAny(block, ".!?") {
			continue
		}
		return block
	}
	return ""
}
