package report

import "testing"

func TestSplitOral(t *testing.T) {
	for _, tc := range []struct{ name, in, md, oral string }{
		{"en tête", "<oral>\nTout va bien.\n</oral>\n\n## Conclusion\n\nRAS", "## Conclusion\n\nRAS", "Tout va bien."},
		{"majuscules", "<ORAL>Deux alertes.</ORAL>\n# Rapport", "# Rapport", "Deux alertes."},
		{"au milieu", "# Rapport\n<oral>Court.</oral>\nSuite", "# Rapport\n\nSuite", "Court."},
		{"absent", "## Conclusion", "## Conclusion", ""},
		{"non fermé", "<oral>Début", "<oral>Début", ""},
	} {
		md, oral := SplitOral(tc.in)
		if md != tc.md || oral != tc.oral {
			t.Errorf("%s : %q / %q", tc.name, md, oral)
		}
	}
}

func TestLiveOral(t *testing.T) {
	if _, done := LiveOral("<oral>Le clus"); done {
		t.Fatal("bloc non fermé")
	}
	if o, done := LiveOral("<oral> Le cluster est sain. </oral>\n## Con"); !done || o != "Le cluster est sain." {
		t.Fatalf("%q %v", o, done)
	}
}

func TestHideOral(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"<or", ""},
		{"## Titre\n<ora", "## Titre\n"},
		{"<oral>Le clus", ""},
		{"<oral>Bien.</oral>\n\n## Conclusion", "## Conclusion"},
		{"Texte < 5", "Texte < 5"},
	} {
		if got := HideOral(tc.in); got != tc.want {
			t.Errorf("%q : %q, attendu %q", tc.in, got, tc.want)
		}
	}
}

func TestSpoken(t *testing.T) {
	in := "**Verdict** : disque plein [E001].\n- voir [la doc](https://x.example/a) et https://y.example\n- `df -h`"
	if got := Spoken(in); got != "Verdict : disque plein. voir la doc et df -h" {
		t.Fatalf("%q", got)
	}
}

func TestFirstParagraph(t *testing.T) {
	md := "# Rapport\n\n## Conclusion\n\nLe disque de **web1** est plein [E001].\n\n## Constats\n\n- a"
	if got := FirstParagraph(md); got != "Le disque de web1 est plein." {
		t.Fatalf("%q", got)
	}
}
