package main

import (
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/dat"
	"github.com/agardenat/clotr/internal/report"
	"github.com/agardenat/clotr/internal/session"
)

func TestWithRequest(t *testing.T) {
	one := []session.Turn{{N: 1, Request: "le cluster prod est-il sain ?\n\navec les nœuds"}}
	got := withRequest("## 1. Conclusion\n- ok", one)
	want := "> le cluster prod est-il sain ?\n>\n> avec les nœuds\n\n---\n\n## 1. Conclusion\n- ok"
	if got != want {
		t.Fatalf("un tour :\n%q\n%q", got, want)
	}
	if withRequest(got, one) != want {
		t.Fatal("le bloc ne doit pas être ajouté deux fois")
	}
	two := append(one, session.Turn{N: 2, Request: "ajoute les pods"})
	got = withRequest(got, two)
	want = "> **1.** le cluster prod est-il sain ?\n>\n> avec les nœuds\n>\n> **2.** ajoute les pods\n\n---\n\n## 1. Conclusion\n- ok"
	if got != want {
		t.Fatalf("affinage :\n%q\n%q", got, want)
	}
	if withRequest("", one) != "" {
		t.Fatal("rapport vide")
	}
	cve := "| CVE | statut |\n|---|---|\n\n---\n\n## 1. Conclusion"
	if stripRequest(cve) != cve {
		t.Fatal("un rapport sans bloc de demande ne doit pas être coupé")
	}
}

func TestWithRequestClientDocument(t *testing.T) {
	md := "# DAT\n\nTexte.\n"
	clean := []session.Turn{{N: 1, Request: "dat clean du client acme", DAT: dat.Clean}}
	if got := withRequest(md, clean); strings.Contains(got, "acme") {
		t.Fatalf("demande citée dans un DAT client : %q", got)
	}
	if got := withRequest("> dat clean du client acme\n\n---\n\n"+md, clean); strings.Contains(got, "acme") || !strings.Contains(got, "Texte.") {
		t.Fatalf("rapport existant : %q", got)
	}
	minutes := []session.Turn{{N: 1, Request: "compte rendu du comité acme", Mode: report.ModeMinutes}}
	if got := withRequest("> compte rendu du comité acme\n\n---\n\n# Compte rendu\n\nTexte.\n", minutes); strings.Contains(got, "acme") || !strings.Contains(got, "Texte.") {
		t.Fatalf("demande citée dans un compte rendu : %q", got)
	}
	drift := []session.Turn{{N: 1, Request: "dat drift du client acme", DAT: dat.Drift}}
	if got := withRequest(md, drift); !strings.HasPrefix(got, "> dat drift du client acme") {
		t.Fatalf("DAT interne sans la demande : %q", got)
	}
}
