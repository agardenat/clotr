package cve

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/audit"
	"github.com/agardenat/clotr/internal/cve/sources"
	"github.com/agardenat/clotr/internal/evidence"
	"github.com/agardenat/clotr/internal/memory"
	"github.com/agardenat/clotr/internal/tools"
)

func TestCompareEVR(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.6-5.el8_10", "0:1.0.6-5.el8_10", 0},
		{"1.0.6-4.el8_10", "0:1.0.6-5.el8_10", -1},
		{"1.0.6-3.el8", "0:1.0.6-5.el8_10", -1},
		{"1.0.6-10.el8_10", "0:1.0.6-5.el8_10", 1},
		{"1:1.0.0-1", "0:2.0.0-1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0^git1-1", "1.0-1", 1},
		{"1.0a-1", "1.0.1-1", -1},
		{"1.0.9-10.el9_8.1", "0:1.0.9-10.el9_8", 1},
	} {
		if got := compareEVR(c.a, c.b); got != c.want {
			t.Errorf("compareEVR(%s, %s) = %d, attendu %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCompareDeb(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.9-2ubuntu0.1", "1.0.9-2ubuntu0.1", 0},
		{"1.0.9-2", "1.0.9-2ubuntu0.1", -1},
		{"1.0.9-2+deb12u1", "1.0.9-2+deb12u1", 0},
		{"1.0.9-2+deb12u2", "1.0.9-2+deb12u1", 1},
		{"1.0.3-1ubuntu1~16.04.2+esm1", "1.0.3-1ubuntu1~16.04.2", 1},
		{"1.2.0~rc1-1", "1.2.0-1", -1},
		{"1:0.9-1", "2.0-1", 1},
	} {
		if got := compareDeb(c.a, c.b); got != c.want {
			t.Errorf("compareDeb(%s, %s) = %d, attendu %d", c.a, c.b, got, c.want)
		}
	}
}

func TestBackportedFix(t *testing.T) {
	adv := &Advisory{CVE: "CVE-2026-0001", Facts: &sources.Facts{Fixes: []sources.Fix{
		{Distro: sources.RedHat, Release: "Red Hat Enterprise Linux 8", Package: "lib", Version: "0:1.0.6-5.el8_10", State: "fixed", Advisory: "RHSA-2026:1"},
		{Distro: sources.RedHat, Release: "Red Hat Enterprise Linux 8.4 Extended Update Support", Package: "lib", Version: "0:1.0.6-4.el8_4.1", State: "fixed"},
		{Distro: sources.Ubuntu, Release: "jammy", Package: "lib", Version: "1.0.9-2ubuntu0.1", State: "fixed"},
		{Distro: sources.RedHat, Release: "Red Hat Enterprise Linux 8", Package: "mod:24-81/x", State: "fixed"},
	}}}
	if msg := backportedFix(adv, "rhel 8.10 ootpa", "RHEL 8.10 ; paquet système lib 1.0.6-5.el8_10 installé (version touchée >= 1.0.3 < 1.0.10)"); !strings.Contains(msg, "RHSA-2026:1") {
		t.Fatalf("paquet rétroporté non relevé : %q", msg)
	}
	if msg := backportedFix(adv, "rhel 8.10", "lib-1.0.6-5.el8_10.x86_64 installé"); msg == "" {
		t.Fatal("NEVRA non relevé")
	}
	if msg := backportedFix(adv, "rhel 8.10", "lib 0:1.0.6-4.el8_10 installé, version touchée"); msg != "" {
		t.Fatalf("version antérieure au correctif refusée : %q", msg)
	}
	if msg := backportedFix(adv, "rhel 8.10", "python-lib 9.9 ; libx 2.0 ; aucune version de lib"); msg != "" {
		t.Fatalf("autre paquet pris pour le composant : %q", msg)
	}
	if msg := backportedFix(adv, "ubuntu 22.04 jammy", "lib 1.0.9-2ubuntu0.1"); msg == "" {
		t.Fatal("paquet Ubuntu corrigé non relevé")
	}
	if msg := backportedFix(adv, "ubuntu 22.04 jammy", "pip lib 1.2.0 installé, version touchée"); msg != "" {
		t.Fatalf("paquet pip pris pour le paquet de la distribution : %q", msg)
	}
	if msg := backportedFix(adv, "debian 12", "lib 1.0.9-2ubuntu0.1"); msg != "" {
		t.Fatalf("distribution sans correctif connu : %q", msg)
	}
	line := distroFixLine(adv.Facts)
	if !strings.Contains(line, "Red Hat Enterprise Linux 8 lib 0:1.0.6-5.el8_10 (RHSA-2026:1)") || strings.Contains(line, "Extended Update") || strings.Contains(line, "mod:24") {
		t.Fatalf("ligne des distributions : %q", line)
	}
}

func TestReportRejectsBackportedPackageOnce(t *testing.T) {
	ev := evidence.Open(t.TempDir(), 1)
	e := ev.Add("t1", "x", "{}", "o", nil)
	s := New([]string{"CVE-2026-0031"}, memory.NewStore(), ev, audit.Nop())
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t1"})
	if _, err := s.Tools()[0].Call(ctx, json.RawMessage(`{"cve":"CVE-2026-0031","product":"lib","affected":"< 1.0.10","fixed":"1.0.10","score":"CVSS 3.1 9.8 CRITICAL","host_component":false,"platforms":["linux"],"detection":"rpm -q lib","summary":"s","mitigation":"m","remediation":"r","commands":["rpm -q lib"]}`)); err != nil {
		t.Fatal(err)
	}
	s.advisories[0].Facts = &sources.Facts{Fixes: []sources.Fix{{Distro: sources.RedHat, Release: "Red Hat Enterprise Linux 8", Package: "lib", Version: "0:1.0.6-5.el8_10", State: "fixed", Advisory: "RHSA-2026:1"}}}
	if !strings.Contains(s.advisories[0].Line(), "Red Hat Enterprise Linux 8 lib 0:1.0.6-5.el8_10") {
		t.Fatalf("fiche transmise sans les paquets corrigés : %s", s.advisories[0].Line())
	}
	call := `{"cve":"CVE-2026-0031","asset":"vm/h1","asset_type":"host","status":"vulnerable","os":"rhel 8.10 ootpa","entry_point":"inactive","conditions":"c","detail":"lib 1.0.6-5.el8_10 installé, version touchée < 1.0.10","evidence":["` + e + `"]}`
	if _, err := s.Tools()[1].Call(ctx, json.RawMessage(call)); err == nil || !strings.Contains(err.Error(), "RHSA-2026:1") {
		t.Fatalf("paquet rétroporté accepté comme touché : %v", err)
	}
	if len(s.Findings()) != 0 {
		t.Fatal("statut enregistré malgré le refus")
	}
	if _, err := s.Tools()[1].Call(ctx, json.RawMessage(call)); err != nil {
		t.Fatalf("second envoi refusé : %v", err)
	}
	if len(s.Findings()) != 1 {
		t.Fatal("second envoi non enregistré")
	}
}

func TestReportDerivesExposureFromEntryPoint(t *testing.T) {
	ev := evidence.Open(t.TempDir(), 1)
	e := ev.Add("t1", "x", "{}", "o", nil)
	s := New([]string{"CVE-2026-0032"}, memory.NewStore(), ev, audit.Nop())
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t1"})
	if _, err := s.Tools()[0].Call(ctx, json.RawMessage(`{"cve":"CVE-2026-0032","product":"lib","affected":"< 2","fixed":"2","score":"CVSS 3.1 7.5 HIGH","host_component":false,"platforms":["linux"],"detection":"d","summary":"s","mitigation":"m","remediation":"r","commands":["ls"]}`)); err != nil {
		t.Fatal(err)
	}
	report := func(asset, facts string) error {
		_, err := s.Tools()[1].Call(ctx, json.RawMessage(`{"cve":"CVE-2026-0032","asset":"`+asset+`","asset_type":"workload","status":"vulnerable",`+facts+`"conditions":"c","detail":"lib 1","evidence":["`+e+`"]}`))
		return err
	}
	for asset, facts := range map[string]string{
		"k/a": `"entry_point":"inactive",`,
		"k/b": `"entry_point":"inactive","access":"public",`,
		"k/c": `"entry_point":"unmeasured",`,
		"k/d": `"entry_point":"active","access":"restricted",`,
		"k/e": `"entry_point":"active","access":"public",`,
	} {
		if err := report(asset, facts); err != nil {
			t.Fatalf("%s : %v", asset, err)
		}
	}
	want := map[string]string{"k/a": Neutralized, "k/b": Neutralized, "k/c": Unmeasured, "k/d": Limited, "k/e": Exposed}
	for _, f := range s.Findings() {
		if f.Exposure != want[f.Asset] {
			t.Errorf("%s : %s, attendu %s", f.Asset, f.Exposure, want[f.Asset])
		}
	}
	for _, facts := range []string{``, `"entry_point":"active",`, `"exposure":"limited",`} {
		if err := report("k/z", facts); err == nil || !strings.Contains(err.Error(), "entry_point") {
			t.Errorf("%q accepté : %v", facts, err)
		}
	}
}
