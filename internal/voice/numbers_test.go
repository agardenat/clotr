package voice

import "testing"

func TestFrenchNumber(t *testing.T) {
	for n, want := range map[int64]string{
		0: "zéro", 1: "un", 16: "seize", 17: "dix-sept", 21: "vingt et un", 22: "vingt-deux", 70: "soixante-dix", 71: "soixante et onze",
		77: "soixante-dix-sept", 80: "quatre-vingts", 81: "quatre-vingt-un", 91: "quatre-vingt-onze", 98: "quatre-vingt-dix-huit",
		100: "cent", 101: "cent un", 200: "deux cents", 250: "deux cent cinquante", 280: "deux cent quatre-vingts", 1000: "mille",
		1001: "mille un", 2026: "deux mille vingt-six", 80000: "quatre-vingt mille", 200000: "deux cent mille", 1_000_000: "un million",
		2_500_000: "deux millions cinq cent mille", 142748: "cent quarante-deux mille sept cent quarante-huit", -3: "moins trois",
	} {
		if got := FrenchNumber(n); got != want {
			t.Errorf("%d : %q, attendu %q", n, got, want)
		}
	}
}

func TestSpellNumbers(t *testing.T) {
	for in, want := range map[string]string{
		"plein à 98 %":              "plein à quatre-vingt-dix-huit pour cent",
		"plein à 98%.":              "plein à quatre-vingt-dix-huit pour cent.",
		"version 1.35":              "version un point trente-cinq",
		"3,5 Go":                    "trois virgule cinq Go",
		"à 14:30 puis 9:05 et 8:00": "à quatorze heures trente puis neuf heures cinq et huit heures",
		"port 08":                   "port zéro huit",
		"RKE2 sur 12 nœuds":         "RKE2 sur douze nœuds",
	} {
		if got := SpellNumbers(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}
