package report

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestModel(t *testing.T) {
	def, err := Model(ModeDefault, nil)
	if err != nil || !strings.HasPrefix(def, "Sinon, format Markdown:") || !strings.HasSuffix(def, "« Vérification ».\n") {
		t.Fatalf("modèle par défaut: %v\n%s", err, def)
	}
	cve, err := Model(ModeCVE, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{"verdict", "fiche", "positives", "unknown", "negatives"} {
		if !strings.Contains(cve, "{{cve.<ID>."+block+"}}") {
			t.Fatalf("bloc %s absent du modèle CVE", block)
		}
	}
	for _, mode := range []string{ModeIncident, ModeChange} {
		m, err := Model(mode, nil)
		if err != nil || strings.Contains(m, "{{") || strings.Contains(m, "Exxx") {
			t.Fatalf("modèle %s: %v", mode, err)
		}
		if strings.Contains(m, "\n#") {
			t.Fatalf("modèle %s: titre présent", mode)
		}
	}
	up, err := Model(ModeUpgrade, nil)
	if err != nil || !strings.HasPrefix(up, "Sinon, rédige le mode opératoire") || strings.Contains(up, "{{") {
		t.Fatalf("modèle upgrade: %v", err)
	}
	if p := Split(up); len(p.Sections) != 11 || !strings.HasPrefix(p.Head, "# Mode opératoire") || Heading(p.Sections[5]) != "6. Mode opératoire" {
		t.Fatalf("sections du modèle upgrade: %d %q", len(p.Sections), p.Head)
	}
	w, err := Model(ModeWatch, nil)
	if err != nil || !strings.HasPrefix(w, "Sinon, rédige le rapport de suivi") || strings.Contains(w, "{{") {
		t.Fatalf("modèle watch: %v", err)
	}
	if p := Split(w); len(p.Sections) != 7 || Heading(p.Sections[2]) != "3. Chronologie de l'action" {
		t.Fatalf("sections du modèle watch: %d", len(p.Sections))
	}
	if _, err := Model("panne", nil); err == nil {
		t.Fatal("mode inconnu accepté")
	}
	path := filepath.Join(t.TempDir(), "cve.md")
	if err := os.WriteFile(path, []byte("modèle local\r\n{{cve.<ID>.verdict}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Model(ModeCVE, map[string]string{ModeCVE: path}); err != nil || got != "modèle local\n{{cve.<ID>.verdict}}" {
		t.Fatalf("surcharge: %q %v", got, err)
	}
	if _, err := Model(ModeCVE, map[string]string{ModeCVE: path + ".absent"}); err == nil {
		t.Fatal("modèle absent accepté")
	}
}

func TestFill(t *testing.T) {
	blocks := map[string]string{
		"cve.CVE-1.verdict":   "🚨 1",
		"cve.CVE-1.positives": "| a |",
		"cve.CVE-1.negatives": "neg",
		"cve.CVE-1.unknown":   "",
	}
	order := []string{"cve.CVE-1.verdict", "cve.CVE-1.positives", "cve.CVE-1.unknown", "cve.CVE-1.negatives"}
	md := "# CVE-1\n\n## 1. Verdict\n\n{{ cve.cve-1.verdict }}\n\n<!-- consigne\nsur deux lignes -->\n\n\n\n- **Touché**\n\n## 3\n\n{{cve.CVE-1.positives}}\n{{cve.CVE-1.positives}}\n{{cve.CVE-9.verdict}}\n"
	got, missing := Fill(md, blocks, order, "Données CVE")
	if !slices.Equal(missing, []string{"cve.CVE-1.negatives"}) {
		t.Fatalf("manquants: %v", missing)
	}
	for _, want := range []string{"## 1. Verdict\n\n🚨 1\n\n- **Touché**", "| a |\n", "---\n\n## Données CVE\n\nneg\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q absent de\n%s", want, got)
		}
	}
	if strings.Contains(got, "{{") || strings.Contains(got, "consigne") || strings.Count(got, "| a |") != 1 || strings.Contains(got, "\n\n\n") {
		t.Fatalf("rendu:\n%s", got)
	}
}

func TestForVariantRenumbers(t *testing.T) {
	p := Split("consigne\n\n# Titre\n\n## 1. A\n\na\n\n## 2. Écarts\n\n<!-- variant: drift -->\nx\n\n## 3. Limites\n\nl\n")
	got := ForVariant(p.Sections, "clean")
	if len(got) != 2 || got[1] != "## 2. Limites\n\nl" || p.Head != "# Titre" || p.Preamble != "consigne" {
		t.Fatalf("%q %q", got, p.Head)
	}
	if d := ForVariant(p.Sections, "drift"); len(d) != 3 || d[1] != "## 2. Écarts\n\nx" {
		t.Fatalf("%q", d)
	}
}

func TestForVariantList(t *testing.T) {
	secs := []string{"## A\n\na", "## B\n\n<!-- variant: clean -->\nb", "## C\n\n<!-- variant: iac, drift -->\nc"}
	for v, want := range map[string]string{"clean": "## A\n\na|## B\n\nb", "drift": "## A\n\na|## C\n\nc", "iac": "## A\n\na|## C\n\nc"} {
		if got := strings.Join(ForVariant(secs, v), "|"); got != want {
			t.Fatalf("%s : %q, attendu %q", v, got, want)
		}
	}
}
