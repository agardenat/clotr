package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/template"
)

func TestWriteClients(t *testing.T) {
	cfg := &config.Config{Clients: []config.Client{
		{Name: "acme", Label: "Acme", Projects: []config.Project{{Name: "data-platform", Label: "Data"}, {Name: "web"}}},
		{Name: "solo"},
	}}
	var buf bytes.Buffer
	if err := writeClients(&buf, cfg, nil, true); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Clients []clientEntry `json:"clients"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Clients) != 2 || doc.Clients[0].Label != "Acme" || len(doc.Clients[0].Projects) != 2 || doc.Clients[0].Projects[0].Label != "Data" {
		t.Fatalf("clients : %+v", doc.Clients)
	}
	if doc.Clients[1].Projects == nil || len(doc.Clients[1].Projects) != 0 {
		t.Fatalf("projets vides attendus en liste : %+v", doc.Clients[1])
	}
	buf.Reset()
	if err := writeClients(&buf, cfg, nil, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "data-platform (Data), web") {
		t.Fatalf("texte : %q", buf.String())
	}
}

func TestClientPlatforms(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("win.yaml", "name: win\nplatforms: [windows]\ntargets: [{name: a, kind: hosts}]\n")
	write("lin.yaml", "name: lin\nplatforms: [linux]\ntargets: [{name: a, kind: hosts}]\n")
	write("api.yaml", "name: api\ntargets: [{name: a, kind: hosts}]\n")
	set, err := template.Load(dir)
	if err != nil || len(set.Warnings) > 0 {
		t.Fatal(err, set.Warnings)
	}
	off := false
	cfg := &config.Config{Clients: []config.Client{{Name: "acme"}, {Name: "solo"}}, Instances: []config.Instance{
		{Name: "w", Template: "win", Client: "acme"},
		{Name: "l", Template: "lin", Client: "acme", Project: "p"},
		{Name: "x", Template: "api", Client: "solo"},
		{Name: "w2", Template: "win", Client: "solo", Enabled: &off},
	}}
	var buf bytes.Buffer
	if err := writeClients(&buf, cfg, set, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"platforms": [
        "linux",
        "windows"
      ]`) || strings.Count(buf.String(), `"platforms"`) != 1 {
		t.Fatalf("plateformes : %s", buf.String())
	}
	write("bad.yaml", "name: bad\nplatforms: [solaris]\ntargets: [{name: a, kind: hosts}]\n")
	if s, err := template.Load(dir); err == nil && len(s.Warnings) == 0 {
		t.Fatal("plateforme inconnue acceptée")
	}
}

func TestClientPlatformsInstanceOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "k.yaml"), []byte("name: k\nplatforms: [linux, windows]\ntargets: [{name: a, kind: hosts}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := template.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Instances: []config.Instance{
		{Name: "k1", Template: "k", Client: "acme", Platforms: config.StringList{"linux"}},
		{Name: "k2", Template: "k", Client: "beta"},
	}}
	if got := clientPlatforms(cfg, set, "acme"); !slices.Equal(got, []string{"linux"}) {
		t.Fatalf("surcharge ignorée : %v", got)
	}
	if got := clientPlatforms(cfg, set, "beta"); !slices.Equal(got, []string{"linux", "windows"}) {
		t.Fatalf("plateformes du template : %v", got)
	}
}
