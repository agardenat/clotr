package voice

import "testing"

func TestWordsVerb(t *testing.T) {
	w := PronounceFrench(nil)
	for in, want := range map[string]string{
		"redis-moi ça":      "redis-moi ça",
		"tu me redis ça":    "tu me redis ça",
		"je redis la suite": "je redis la suite",
		"le Redis de prod":  "le Rédisse de prod",
		"Redis-cluster":     "Rédisse-cleusteur",
		"le code IaC":       "le code i a cé",
		"l'agent Puppet":    "l'agent Peupaite",
	} {
		if got := w.Apply(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
	if got := SpellIdentifiers("le vpn et le VPN", "fr", nil); got != "le vé pé ènne et le vé pé ènne" {
		t.Errorf("vpn : %q", got)
	}
}
