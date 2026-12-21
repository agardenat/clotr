package voice

import "testing"

func TestSpellIdentifiers(t *testing.T) {
	names := map[string]bool{"acme": true, "zt": true, "kwx": true, "borealis": true}
	for in, want := range map[string]string{
		"Le client ABC sur srvbdgkt01.":                                                   "Le client a bé cé sur èsse èr vé bé dé gé ka té zéro un.",
		"Nœud web-k8s-worker-012c7a45 plein":                                              "Nœud web ka huit èsse worker zéro douze cé sept a quarante-cinq plein",
		"hôte vpc-zqxkwvb.lan":                                                            "hôte vé pé cé zèd ku ix ka double vé vé bé point èl a ènne",
		"ticket TKT-100090738, CVE-2025-12345":                                            "ticket té ka té cent zéro quatre-vingt-dix sept cent trente-huit, cé vé eu deux mille vingt-cinq douze mille trois cent quarante-cinq",
		"les VMs, l'API, NVMe, PostgreSQL, RKE2":                                          "les vé ème, l'a pé i, ènne vé ème eu, Postgre èsse ku èl, èr ka eu deux",
		"via ssh, client zt, client kwx, client acme":                                     "via èsse èsse ache, client zèd té, client ka double vé ix, client acme",
		"ACME, BOREALIS, Borealis, vm-ACME, k8s-borealis, ZT":                             "Acme, Borealis, Borealis, vé ème Acme, ka huit èsse Borealis, zèd té",
		"YARN, JSON, KERBEROS, OAuth, Kubernetes":                                         "YARN, JSON, KERBEROS, OAuth, Kubernetes",
		"peut-être, c'est-à-dire, sous-réseau, post-mortem, flux-system, worker-12, 1.32": "peut-être, c'est-à-dire, sous-réseau, post-mortem, flux-system, worker-12, 1.32",
		"30s, 200ms, 5Go, 2d, 1h, 14h30, 3x":                                              "30 secondes, 200 millisecondes, 5 gigaoctets, 2 jours, 1:00, 14:30, 3 fois",
	} {
		if got := SpellIdentifiers(in, "fr", names); got != want {
			t.Errorf("%q :\n%q\nattendu\n%q", in, got, want)
		}
	}
	if got := SpellIdentifiers("client ABC on srv01.lan, 30s, TKT-100090738", "en", names); got != "client A B C on S R V 01 dot L A N, 30s, T K T 100 090 738" {
		t.Errorf("en : %q", got)
	}
}

func TestPronounceable(t *testing.T) {
	for w, want := range map[string]bool{
		"worker": true, "master": true, "haproxyfront": true, "instruction": true, "kubeconfig": true, "conf": true, "temps": true,
		"abc": false, "srvbdgkt": false, "nvme": false, "ocp": false, "zqxkwvb": false, "webadm": false, "baaab": false,
	} {
		if got := pronounceable(w); got != want {
			t.Errorf("%s : %v", w, got)
		}
	}
}

func TestSpellElision(t *testing.T) {
	for in, want := range map[string]string{
		"J'en ai pour vingt secondes.":                                "J'en ai pour vingt secondes.",
		"C'est fait, D'accord, N'oublie pas, S'il, L'état, M'a, T'as": "C'est fait, D'accord, N'oublie pas, S'il, L'état, M'a, T'as",
		"J’en ai.":                            "J’en ai.",
		"L'API répond, le client A s'arrête.": "L'a pé i répond, le client a s'arrête.",
	} {
		if got := SpellIdentifiers(in, "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
	if got := SpellIdentifiers("I'm on node B.", "en", nil); got != "I'm on node B." {
		t.Errorf("en : %q", got)
	}
}

func TestSpellMixedAcronym(t *testing.T) {
	for in, want := range map[string]string{
		"le code IaC":      "le code i a cé",
		"les capteurs IoT": "les capteurs i o té",
		"la QoS":           "la ku o èsse",
		"le Data":          "le Data",
		"une PoC":          "une pé o cé",
		"les APIs":         "les a pé i",
	} {
		if got := SpellIdentifiers(in, "fr", nil); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}
