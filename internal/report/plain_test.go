package report

import "testing"

func TestStripEvidence(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"citations", "- a [E001][E002], b [E2.005].", "- a, b."},
		{"plage et liste", "x [E045-E051] y [E001, E002]", "x y"},
		{"parenthèses", "voir ([E001] ; [E002]) ici", "voir ici"},
		{"reste compté", "- `web` (3) : a [E001][E002] +4", "- `web` (3) : a"},
		{"case à cocher et appel conservés", "- [ ] lancer f() [E001]", "- [ ] lancer f()"},
		{"code erreur conservé", "erreur E1001 (E1001)", "erreur E1001 (E1001)"},
		{"bloc de code conservé", "```\na [E001]\n```", "```\na [E001]\n```"},
		{"colonne", "| Heure | Preuve | Fait |\n|---|---|---|\n| 1 | E054 | a \\| b [E001] |", "| Heure | Fait |\n| --- | --- |\n| 1 | a \\| b |"},
		{"tableau sans colonne", "| A | B |\n|---|---|\n| x [E001] | y |", "| A | B |\n|---|---|\n| x | y |"},
		{"puce preuves", "- a\n- **Preuves** : [E001][E002]\n- b", "- a\n- b"},
		{"sans preuve", "- Preuves :\n  texte  ", "- Preuves :\n  texte  "},
	} {
		if got := StripEvidence(tc.in); got != tc.want {
			t.Errorf("%s : %q, attendu %q", tc.name, got, tc.want)
		}
	}
}

func TestPlain(t *testing.T) {
	in := "# Titre\n\nRéponse **nette** [E001].\n\n## Suite\n\n1. **Faire** :\n\n```\ncmd --x\n```\n"
	if got := Plain(in); got != "Réponse nette.\n\nSuite\n\n1. Faire :\n\ncmd --x" {
		t.Fatalf("%q", got)
	}
}
