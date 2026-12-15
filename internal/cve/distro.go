package cve

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/agardenat/clotr/internal/cve/sources"
)

var (
	mainRHEL = regexp.MustCompile(`^Red Hat Enterprise Linux \d+$`)
	archTail = regexp.MustCompile(`\.(x86_64|aarch64|noarch|i686|ppc64le|s390x|amd64|arm64|all)$`)
)

func distroFixLine(f *sources.Facts) string {
	if f == nil {
		return ""
	}
	var parts []string
	for _, x := range f.Fixes {
		if x.State != "fixed" || x.Version == "" || x.Distro == sources.MSRCKB {
			continue
		}
		if x.Distro == sources.RedHat && !mainRHEL.MatchString(x.Release) {
			continue
		}
		s := x.Release + " " + x.Package + " " + x.Version
		if x.Advisory != "" {
			s += " (" + x.Advisory + ")"
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return ""
	}
	return " ; paquets corrigés par distribution (un paquet de distribution se compare à la version-release corrigée de sa distribution, correctif rétroporté : la version amont ne compte pas) : " + strings.Join(parts, " ; ")
}

func rpmFamily(x sources.Fix) bool { return x.Distro == sources.RedHat }

func installedVersion(detail, pkg string) []string {
	if strings.ContainsAny(pkg, ":/") || pkg == "" {
		return nil
	}
	re := regexp.MustCompile(`(?i)(?:^|[\s(\[;,'"«])` + regexp.QuoteMeta(pkg) + `(?:-|\s+|\s*:\s*)((?:\d+:)?\d[0-9A-Za-z.+~^_]*(?:-[0-9A-Za-z.+~^_]+)?)\b`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(detail, -1) {
		v := strings.TrimRight(m[1], ".")
		v = archTail.ReplaceAllString(v, "")
		if strings.Contains(v, "-") {
			out = append(out, v)
		}
	}
	return out
}

func backportedFix(adv *Advisory, osName, detail string) string {
	if adv == nil || adv.Facts == nil || osName == "" {
		return ""
	}
	var notes []string
	for _, x := range adv.Facts.Fixes {
		if x.State != "fixed" || x.Version == "" || !osMatch(osName, x) {
			continue
		}
		for _, v := range installedVersion(detail, x.Package) {
			var cmp int
			if rpmFamily(x) {
				cmp = compareEVR(v, x.Version)
			} else {
				cmp = compareDeb(v, x.Version)
			}
			if cmp < 0 {
				return ""
			}
			n := fmt.Sprintf("%s %s ≥ %s, version corrigée pour %s", x.Package, v, x.Version, x.Release)
			if x.Advisory != "" {
				n += " (" + x.Advisory + ")"
			}
			notes = append(notes, n)
		}
	}
	if len(notes) == 0 {
		return ""
	}
	return "statut non enregistré : " + strings.Join(notes, " ; ") + ". Un paquet de distribution se compare à la version-release corrigée de sa distribution (correctif rétroporté), pas à la version amont : ce paquet n'est pas touché. Signale l'actif clean, ou vulnerable seulement pour une autre copie du composant, nommée dans detail avec sa version et sa preuve ; un nouvel envoi vulnerable est alors enregistré tel quel."
}

func splitEpoch(v string) (int, string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil {
			return n, v[i+1:]
		}
	}
	return 0, v
}

func compareEVR(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		return sign(ea - eb)
	}
	va, rela, oka := strings.Cut(ra, "-")
	vb, relb, okb := strings.Cut(rb, "-")
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	if oka && okb {
		return rpmvercmp(rela, relb)
	}
	return 0
}

func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	for len(a) > 0 || len(b) > 0 {
		for len(a) > 0 && !isAlnum(a[0]) && a[0] != '~' && a[0] != '^' {
			a = a[1:]
		}
		for len(b) > 0 && !isAlnum(b[0]) && b[0] != '~' && b[0] != '^' {
			b = b[1:]
		}
		if strings.HasPrefix(a, "~") || strings.HasPrefix(b, "~") {
			if !strings.HasPrefix(a, "~") {
				return 1
			}
			if !strings.HasPrefix(b, "~") {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if strings.HasPrefix(a, "^") || strings.HasPrefix(b, "^") {
			switch {
			case len(a) == 0:
				return -1
			case len(b) == 0:
				return 1
			case !strings.HasPrefix(a, "^"):
				return 1
			case !strings.HasPrefix(b, "^"):
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if len(a) == 0 || len(b) == 0 {
			break
		}
		numeric := isDigit(a[0])
		take := func(s string) (string, string) {
			i := 0
			for i < len(s) && (numeric && isDigit(s[i]) || !numeric && isAlpha(s[i])) {
				i++
			}
			return s[:i], s[i:]
		}
		var sa, sb string
		sa, a = take(a)
		sb, b = take(b)
		if sb == "" {
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			sa, sb = strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")
			if len(sa) != len(sb) {
				return sign(len(sa) - len(sb))
			}
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) > 0:
		return 1
	}
	return -1
}

func compareDeb(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		return sign(ea - eb)
	}
	ua, revA := ra, ""
	if i := strings.LastIndexByte(ra, '-'); i >= 0 {
		ua, revA = ra[:i], ra[i+1:]
	}
	ub, revB := rb, ""
	if i := strings.LastIndexByte(rb, '-'); i >= 0 {
		ub, revB = rb[:i], rb[i+1:]
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(revA, revB)
}

func debOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) || j < len(b) && !isDigit(b[j]) {
			ac, bc := debOrder(a, i), debOrder(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			return sign(first)
		}
	}
	return 0
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}
