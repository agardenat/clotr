package cve

import (
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/i18n"
)

const recapReport = `> CVE-2026-11111 et CVE-2026-22222 sur le client

# CVE-2026-11111 — openjdk

## 1. Verdict

- **Touchée** [E001]

## 3. Actifs positifs

| | Actif | Exposition | Corrigé dans |
|---|---|---|---|
| 🚨 | vm-a | internet | 17.0.9 |
| 🚨 | vm-d | limitée | 17.0.9 |

**🚨 vm-a** (hôte, RHEL 9)

- **Trouvé** : openjdk 17.0.1 [E010-E011][E012, E013]
- **Exposition** : **point d'entrée actif et joignable** : port 8443 publié [E012]
- **Test déterminant** : java -version

**🟡 vm-d** (hôte, RHEL 9)

- **Trouvé** : openjdk 17.0.2 [E014]
- **Exposition** : **point d'entrée inactif** : module jmx non chargé [E015]

## 4. Actifs indéterminés

**❓ vm-b** (hôte)

- **Ce qui manque** : accès SSH refusé [E020]

## 6. Plan d'action

1. **vm-a**
   - Pourquoi positif : openjdk 17.0.1, dans la plage touchée < 17.0.9 [E010]
   - Mitigation immédiate : filtrer le port 8443 | ou couper le service
   - Correctif : openjdk 17.0.9 [E013]
     par le dépôt RHEL
   - Vérification : java -version
2. **vm-d**
   - **Mitigation immédiate** : aucune, service interne
   - **Correctif définitif** : openjdk 17.0.9

## 7. Limites de l'analyse

- **vm-b** non inspecté

# CVE-2026-22222 — libfoo

## 3. Actifs positifs

Aucun actif positif.

## 6. Plan d'action

Aucune action : aucun actif positif.
`

func TestRecap(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	got := Recap(recapReport)
	want := `# Récapitulatif CVE-2026-11111, CVE-2026-22222

## 🚨 CVE-2026-11111 · vm-a

- **En l'état** : 🚨 point d'entrée actif et joignable
- **Pourquoi positif** : openjdk 17.0.1, dans la plage touchée < 17.0.9
- **Mitigation immédiate** : filtrer le port 8443 | ou couper le service
- **Correctif définitif (fix / patch)** : openjdk 17.0.9 par le dépôt RHEL

## 🟡 CVE-2026-11111 · vm-d

- **En l'état** : 🟡 point d'entrée inactif
- **Pourquoi positif** : openjdk 17.0.2
- **Mitigation immédiate** : aucune, service interne
- **Correctif définitif (fix / patch)** : openjdk 17.0.9

Sans actif positif : CVE-2026-22222.

## ❓ Indéterminés (non vérifiés)

- **vm-b** (CVE-2026-11111) : accès SSH refusé
`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRecapEnglishLabels(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("en")
	md := "# CVE-2026-33333 — foo\n\n## 6. Action plan\n\n1. **web-1**\n   - Why positive: foo 1.2 in the affected range\n   - Immediate mitigation: none\n   - Fix: upgrade to foo 1.3\n"
	got := Recap(md)
	if !strings.Contains(got, "## CVE-2026-33333 · web-1\n\n- **As is**: —\n- **Why positive**: foo 1.2 in the affected range\n- **Immediate mitigation**: none\n- **Permanent fix (fix / patch)**: upgrade to foo 1.3\n") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestRecapNone(t *testing.T) {
	if Recap("# Rapport\n\ntexte") != "" {
		t.Fatal("recap without CVE subject")
	}
}

func TestExposureIcons(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	finds := []Finding{
		{Status: Vulnerable, Exposure: Exposed},
		{Status: Vulnerable, Exposure: Limited},
		{Status: Vulnerable, Exposure: Neutralized},
		{Status: Vulnerable, Exposure: Unmeasured},
		{Status: Unknown},
	}
	var icons []string
	for _, f := range finds {
		icons = append(icons, f.Icon())
	}
	if got := strings.Join(icons, ""); got != "🚨🟠🟡🚨❓" {
		t.Fatalf("icons %q", got)
	}
	v := verdict(finds)
	for _, want := range []string{"🚨 1 à point d'entrée actif et joignable", "🚨 1 à point d'entrée non mesuré, traité comme exposé", "🟠 1 à point d'entrée actif, accès restreint", "🟡 1 à point d'entrée inactif"} {
		if !strings.Contains(v, want) {
			t.Errorf("verdict sans %q :\n%s", want, v)
		}
	}
}

func TestRecapGroupsUnknown(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	md := "# CVE-2026-44444 — bar\n\n## 4. Actifs indéterminés\n\n"
	for _, h := range []string{"w0", "w1", "w2"} {
		md += "**❓ k8s/prod/" + h + "** (hôte)\n\n- **Ce qui manque** : cluster arrêté [E001]\n\n"
	}
	md += "**❓ vm/solo** (hôte)\n\n- **Ce qui manque** : SSH refusé\n"
	got := Recap(md)
	for _, want := range []string{
		"- **k8s/prod** (CVE-2026-44444, 3 actifs : w0, w1, w2) : cluster arrêté\n",
		"- **vm/solo** (CVE-2026-44444) : SSH refusé\n",
		"Sans actif positif : CVE-2026-44444.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("absent : %q\n%s", want, got)
		}
	}
}

func TestCleanEvidenceRanges(t *testing.T) {
	for in, want := range map[string]string{
		"réuni [E024-E031][E065-E071].": "réuni.",
		"port publié [E012, E013] ici":  "port publié ici",
		"vu (E2.014) puis [E7]":         "vu puis",
		"CVE-2026-1 [ECMA] reste":       "CVE-2026-1 [ECMA] reste",
	} {
		if got := clean(in); got != want {
			t.Errorf("%q : %q", in, got)
		}
	}
}

const groupedPlanReport = `# CVE-2026-33333 — kernel

## 3. Actifs positifs

**🟠 dl-x/sales-prd/sales-prd-master0.cloud.example.test** (hôte, rhel 8.10)

- **Exposition** : **point d'entrée actif, accès restreint** : réseau interne [E001]

**🟠 dl-x/sales-prd/sales-prd-executor1.cloud.example.test** (hôte, rhel 8.10)

- **Exposition** : **point d'entrée actif, accès restreint** : réseau interne [E002]

**🟡 dl-x/freeipa/idmnode18.cloud.example.test** (hôte, rhel 9.6)

- **Exposition** : **point d'entrée inactif** : option absente [E003]

**🚨 dl-x/sales-prod/sales-prod-master0.cloud.example.test** (hôte, rhel 8.10)

- **Exposition** : **point d'entrée actif et joignable** : publié [E004]

## 6. Plan d'action

1. **sales-prd (2 hôtes : master0, executor1)**
   - Pourquoi positif : noyau ancien
   - Correctif définitif : image CDP
2. **FreeIPA idmnode18 (RHEL 9.6)**
   - Mitigation immédiate : aucune
   - Correctif définitif : image FreeIPA
3. **sales-prod master0**
   - Correctif définitif : image CDP
`

func TestRecapMatchesGroupedPlanEntries(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	got := Recap(groupedPlanReport)
	for _, want := range []string{
		"## 🟠 CVE-2026-33333 · sales-prd (2 hôtes : master0, executor1)\n\n- **En l'état** : 🟠 point d'entrée actif, accès restreint\n",
		"## 🟡 CVE-2026-33333 · FreeIPA idmnode18 (RHEL 9.6)\n\n- **En l'état** : 🟡 point d'entrée inactif\n",
		"## 🚨 CVE-2026-33333 · sales-prod master0\n\n- **En l'état** : 🚨 point d'entrée actif et joignable\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

func TestContainsWord(t *testing.T) {
	for _, c := range []struct {
		text, word string
		want       bool
	}{
		{"sales-prd (2 hôtes)", "sales-prd", true},
		{"sales-prod master0", "sales-prd", false},
		{"sales-prd-gateway", "sales-prd", false},
		{"freeipa idmnode18.", "idmnode18", true},
		{"idmnode180", "idmnode18", false},
		{"é-freeipa", "freeipa", false},
	} {
		if got := containsWord(c.text, c.word); got != c.want {
			t.Errorf("containsWord(%q, %q) = %v", c.text, c.word, got)
		}
	}
}

func TestRecapMixedStatesNameTheirAssets(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	md := "# CVE-2026-55555 — lib\n\n## 3. Actifs positifs\n\n" +
		"**🚨 k8s/prod/api** (charge de travail)\n\n- **Exposition** : **point d'entrée non mesuré, traité comme exposé** : code illisible [E001]\n\n" +
		"**🟠 k8s/preprod/api** (charge de travail)\n\n- **Exposition** : **point d'entrée actif, accès restreint** : réseau interne [E002]\n\n" +
		"**🟠 k8s/dev/api** (charge de travail)\n\n- **Exposition** : **point d'entrée actif, accès restreint** : réseau interne [E003]\n\n" +
		"## 6. Plan d'action\n\n1. **api (k8s/prod/api, k8s/preprod/api, k8s/dev/api)**\n   - Pourquoi positif : lib 1.0\n   - Correctif définitif : lib 1.1\n"
	got := Recap(md)
	want := "- **En l'état** : 🚨 point d'entrée non mesuré, traité comme exposé (k8s/prod/api) · 🟠 point d'entrée actif, accès restreint (k8s/preprod/api, k8s/dev/api)\n"
	if !strings.Contains(got, want) {
		t.Fatalf("absent : %q\n%s", want, got)
	}
}

func TestRecapReadsLegacyExposureLabels(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	md := "# CVE-2026-66666 — lib\n\n## 3. Actifs positifs\n\n**🟡 vm/a** (hôte)\n\n- **Exposition** : **neutralisée par la configuration** : module non chargé [E001]\n\n## 6. Plan d'action\n\n1. **vm/a**\n   - Correctif définitif : lib 2\n"
	if got := Recap(md); !strings.Contains(got, "- **En l'état** : 🟡 point d'entrée inactif\n") {
		t.Fatalf("%s", got)
	}
}

func TestRecapAssignsEachAssetToItsBestPlanEntry(t *testing.T) {
	defer i18n.SetReport(i18n.Report())
	i18n.SetReport("fr")
	card := func(icon, asset, label string) string {
		return "**" + icon + " " + asset + "** (hôte)\n\n- **Exposition** : **" + label + "** : c [E001]\n\n"
	}
	md := "# CVE-2026-77777 — lib\n\n## 3. Actifs positifs\n\n" +
		card("🟡", "vm-a/node3004", "point d'entrée inactif") +
		card("🟡", "cdp-a/cm/node3004/PARCEL-1.0-1", "point d'entrée inactif") +
		card("🟠", "cdp-a/cm/node3005/PARCEL-1.0-1", "point d'entrée actif, accès restreint") +
		card("🟡", "k8s-a/c/api-prod/api", "point d'entrée inactif") +
		card("🟠", "k8s-a/c/api-dev/api", "point d'entrée actif, accès restreint") +
		"## 6. Plan d'action\n\n" +
		"1. **node3004 (vm-a)**\n   - Correctif définitif : paquet\n" +
		"2. **Parcel PARCEL 1.0-1 : cdp-a (node3004/3005)**\n   - Correctif définitif : parcel\n" +
		"3. **api (k8s-a/c/api-prod/api)**\n   - Correctif définitif : image\n" +
		"4. **api (api-dev)**\n   - Correctif définitif : image\n"
	got := Recap(md)
	for _, want := range []string{
		"· node3004 (vm-a)\n\n- **En l'état** : 🟡 point d'entrée inactif\n",
		"- **En l'état** : 🟠 point d'entrée actif, accès restreint (cdp-a/cm/node3005/PARCEL-1.0-1) · 🟡 point d'entrée inactif (cdp-a/cm/node3004/PARCEL-1.0-1)\n",
		"· api (k8s-a/c/api-prod/api)\n\n- **En l'état** : 🟡 point d'entrée inactif\n",
		"· api (api-dev)\n\n- **En l'état** : 🟠 point d'entrée actif, accès restreint\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("absent : %q", want)
		}
	}
	if t.Failed() {
		t.Log(got)
	}
}
