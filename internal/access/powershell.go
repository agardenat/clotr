package access

import (
	"errors"
	"fmt"
	"strings"
)

var psAliases = map[string]string{
	"gci": "get-childitem", "ls": "get-childitem", "dir": "get-childitem",
	"gc": "get-content", "cat": "get-content", "type": "get-content",
	"gi": "get-item", "gp": "get-itemproperty", "gpv": "get-itempropertyvalue",
	"gsv": "get-service", "gps": "get-process", "ps": "get-process", "gcim": "get-ciminstance",
	"select": "select-object", "where": "where-object", "?": "where-object",
	"sort": "sort-object", "measure": "measure-object", "group": "group-object",
	"ft": "format-table", "fl": "format-list", "fw": "format-wide", "sls": "select-string",
	"rvpa": "resolve-path",
}

var psCmdlets = set("select-object", "sort-object", "measure-object", "group-object", "where-object",
	"format-table", "format-list", "format-wide", "out-string", "convertto-json", "convertto-csv",
	"select-string", "resolve-path", "split-path", "join-path", "test-path", "test-connection", "test-netconnection", "resolve-dnsname")

var psGetRefused = set("get-credential", "get-clipboard", "get-localuser", "get-localgroup", "get-localgroupmember",
	"get-windowsupdatelog", "get-bitlockervolume", "get-tpmendorsementkeyinfo", "get-secret", "get-secretinfo",
	"get-psreadlineoption", "get-history")

var psNative = map[string]func(args []string) error{
	"reg.exe": func(args []string) error {
		if len(args) == 0 || !strings.EqualFold(args[0], "query") {
			return errors.New("reg : seul reg query est une lecture")
		}
		return nil
	},
	"sc.exe": func(args []string) error {
		if len(args) == 0 {
			return errors.New("sc.exe : sous-commande requise")
		}
		switch strings.ToLower(args[0]) {
		case "query", "queryex", "qc", "qdescription", "qfailure", "qprivs", "qtriggerinfo", "enumdepend":
			return nil
		}
		return fmt.Errorf("sc.exe %s : seules les sous-commandes de consultation sont des lectures", args[0])
	},
}

var psParamsRefused = []string{"computername", "cimsession", "session", "credential", "wait", "continuous", "online", "asjob"}

var psProbes = set("test-connection", "test-netconnection", "resolve-dnsname")

var psWordsRefused = map[string]string{"win32_product": "Win32_Product : l'énumération lance la vérification, voire la réparation, de chaque paquet MSI"}

var psSensitive = []string{`\config\sam`, `\config\security`, `\config\system`, `ntds.dit`, `hklm:\sam`, `hklm:\security`,
	`hkey_local_machine\sam`, `hkey_local_machine\security`, `unattend.xml`, `sysprep.inf`, `\sysprep\`, `\.ssh\`, `id_rsa`, `id_ed25519`,
	`.pfx`, `.p12`, `.key`, `.kdbx`, `web.config`, `\credentials\`, `\protect\`, `consolehost_history`, `lsass`, `.dmp`}

var psDrivesRefused = []string{"env:", "variable:", "function:", "wsman:"}

type psWord struct {
	text   string
	quoted bool
}

func PowerShellReadOnly(script string, rules *Commands) error {
	segs, err := psSegments(script)
	if err != nil {
		return err
	}
	for _, seg := range segs {
		if rules.Check(psArgv(seg)) == Allowed {
			continue
		}
		if err := psCall(seg); err != nil {
			return err
		}
	}
	return nil
}

func CheckPowerShell(script string, rules *Commands) Decision {
	segs, err := psSegments(script)
	if err != nil {
		return Ask
	}
	allowed := true
	for _, seg := range segs {
		switch rules.Check(psArgv(seg)) {
		case Denied:
			return Denied
		case Ask:
			allowed = false
		}
	}
	if allowed {
		return Allowed
	}
	return Ask
}

func psArgv(seg []psWord) []string {
	out := make([]string, len(seg))
	for i, w := range seg {
		out[i] = w.text
	}
	return out
}

func psSegments(script string) ([][]psWord, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errors.New("script PowerShell vide")
	}
	for _, r := range script {
		switch {
		case r < 0x20 || r == 0x7f:
			return nil, errors.New("caractère de contrôle dans le script PowerShell")
		case r >= 0x2013 && r <= 0x2015, r >= 0x2018 && r <= 0x201e:
			return nil, fmt.Errorf("caractère %q interprété par PowerShell comme tiret ou guillemet", r)
		}
	}
	var segs [][]psWord
	var cur []psWord
	var b strings.Builder
	inWord, quoted := false, false
	flush := func() {
		if inWord {
			cur = append(cur, psWord{b.String(), quoted})
		}
		b.Reset()
		inWord, quoted = false, false
	}
	rs := []rune(script)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch r {
		case ' ', '\t':
			flush()
		case '|':
			flush()
			if len(cur) == 0 {
				return nil, errors.New("pipeline PowerShell incomplet")
			}
			segs, cur = append(segs, cur), nil
		case '\'':
			inWord, quoted = true, true
			closed := false
			for i++; i < len(rs); i++ {
				if rs[i] == '\'' {
					if i+1 < len(rs) && rs[i+1] == '\'' {
						b.WriteRune('\'')
						i++
						continue
					}
					closed = true
					break
				}
				b.WriteRune(rs[i])
			}
			if !closed {
				return nil, errors.New("guillemet simple non fermé")
			}
		case '"':
			inWord, quoted = true, true
			closed := false
			for i++; i < len(rs); i++ {
				if rs[i] == '"' {
					closed = true
					break
				}
				if rs[i] == '$' || rs[i] == '`' {
					return nil, errors.New("chaîne entre guillemets doubles avec $ ou ` : expansion PowerShell")
				}
				b.WriteRune(rs[i])
			}
			if !closed {
				return nil, errors.New("guillemet double non fermé")
			}
		case ';', '&', '{', '}', '(', ')', '@', '`', '>', '<', '[', ']', '#':
			return nil, fmt.Errorf("%q hors guillemets : construction PowerShell non analysée (bloc, sous-expression, appel, redirection)", r)
		case '$':
			j := i + 1
			for j < len(rs) && (rs[j] >= 'a' && rs[j] <= 'z' || rs[j] >= 'A' && rs[j] <= 'Z') {
				j++
			}
			switch strings.ToLower(string(rs[i+1 : j])) {
			case "null", "true", "false":
				b.WriteString(string(rs[i:j]))
				inWord = true
				i = j - 1
			default:
				return nil, errors.New("variable PowerShell hors $null, $true et $false")
			}
		default:
			b.WriteRune(r)
			inWord = true
		}
	}
	flush()
	if len(cur) == 0 {
		return nil, errors.New("pipeline PowerShell incomplet")
	}
	if strings.HasPrefix(cur[0].text, "--%") {
		return nil, errors.New("--% : arrêt de l'analyse PowerShell")
	}
	return append(segs, cur), nil
}

func psCall(seg []psWord) error {
	head := seg[0]
	if head.quoted {
		return fmt.Errorf("commande PowerShell entre guillemets : %q", head.text)
	}
	name := strings.ToLower(head.text)
	if a, ok := psAliases[name]; ok {
		name = a
	}
	if _, ok := psNative[name]; !ok && name != "sc" {
		if _, ok := psNative[name+".exe"]; ok {
			name += ".exe"
		}
	}
	args := seg[1:]
	for _, a := range args {
		for w, why := range psWordsRefused {
			if strings.Contains(strings.ToLower(a.text), w) {
				return errors.New(why)
			}
		}
		if a.quoted || !strings.HasPrefix(a.text, "-") {
			if err := psPath(a.text); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(a.text, "--") {
			return fmt.Errorf("%s : %q non analysé", head.text, a.text)
		}
		p, v, _ := strings.Cut(strings.ToLower(a.text[1:]), ":")
		if p == "cn" && !psProbes[name] {
			return fmt.Errorf("%s -%s : commande sur un autre ordinateur", head.text, p)
		}
		for _, r := range psParamsRefused {
			if p != "" && strings.HasPrefix(r, p) && !(r == "computername" && psProbes[name]) {
				return fmt.Errorf("%s -%s : paramètre %s refusé en lecture seule", head.text, p, r)
			}
		}
		if err := psPath(v); err != nil {
			return err
		}
	}
	if check, ok := psNative[name]; ok {
		words := make([]string, len(args))
		for i, a := range args {
			words[i] = a.text
		}
		return check(words)
	}
	if strings.HasSuffix(name, ".exe") {
		return fmt.Errorf("programme %s non reconnu en lecture seule", head.text)
	}
	switch {
	case psCmdlets[name]:
		return nil
	case psGetRefused[name], strings.HasPrefix(name, "get-ad"):
		return fmt.Errorf("%s : lecture de comptes, de secrets ou effet de bord, à confirmer", head.text)
	case strings.HasPrefix(name, "get-") && !strings.Contains(name[4:], "-") && name != "get-":
		return nil
	}
	return fmt.Errorf("commande PowerShell %s non reconnue en lecture seule", head.text)
}

func psPath(a string) error {
	if a == "" {
		return nil
	}
	l := strings.ToLower(strings.ReplaceAll(a, "/", `\`))
	if strings.HasPrefix(l, `\\`) {
		return fmt.Errorf("chemin réseau %q : accès à un autre ordinateur", a)
	}
	for _, d := range psDrivesRefused {
		if strings.HasPrefix(l, d) {
			return fmt.Errorf("lecteur %s : variables ou configuration de session", d)
		}
	}
	for _, s := range psSensitive {
		if strings.Contains(l, s) {
			return fmt.Errorf("chemin sensible %q (%s)", a, s)
		}
	}
	return nil
}
