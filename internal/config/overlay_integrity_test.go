package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/integrity"
)

func TestOverlayRestrictedWhenIntegrityActive(t *testing.T) {
	defer integrity.SetActive(true)()
	dir := t.TempDir()
	cases := []struct {
		name, body string
		client     bool
		bad        string
	}{
		{name: "allowed config", body: "ui_language: fr\nmcp:\n  - name: gw\n    servers:\n      - alias: files\n        auth: oauth\n        enabled: true\nsecrets:\n  - name: s\n    template: t\n    params: {user: u}\ninstances:\n  - name: i\n    template: t\n    params: {host: h}\n"},
		{name: "allowed client", client: true, body: "name: acme\ncontext: c\ninstances:\n  - name: i\n    template: t\nprojects:\n  - name: p\n    instances:\n      - name: j\n        params: {a: b}\n"},
		{name: "provider rate", body: "providers:\n  - name: x\n    max_requests_per_minute: 60\n"},
		{name: "providers", body: "providers:\n  - name: x\n    base_url: http://x\n", bad: "providers.base_url"},
		{name: "provider key", body: "providers:\n  - name: x\n    api_key: k\n", bad: "providers.api_key"},
		{name: "provider remove", body: "providers:\n  - !remove {name: x}\n", bad: "providers.!remove"},
		{name: "voice pronounce", body: "voice:\n  pronounce: {k8s: kubernetes}\n  name: Alex\n"},
		{name: "voice command", body: "voice:\n  tts: {command: [sh]}\n", bad: "voice.tts.command"},
		{name: "voice choice", body: "voice:\n  tts: {voice: paul}\n  languages:\n    en: {tts: {voice: michael}}\n"},
		{name: "voice url", body: "voice:\n  tts: {voice: paul, url: http://x}\n", bad: "voice.tts.url"},
		{name: "voice output", body: "voice:\n  output: [sh]\n", bad: "voice.output"},
		{name: "voice language pronounce", body: "voice:\n  languages:\n    en: {pronounce: {k8s: kubernetes}}\n"},
		{name: "voice language tts", body: "voice:\n  languages:\n    en: {tts: {url: http://x}}\n", bad: "voice.languages.en.tts.url"},
		{name: "templates", body: "templates:\n  dir: /tmp/x\n", bad: "templates"},
		{name: "startup", body: "startup: ~\n", bad: "startup"},
		{name: "instance commands", body: "instances:\n  - name: i\n    commands: {allow: [rm]}\n", bad: "instances.commands"},
		{name: "shell auth", client: true, body: "name: acme\nprojects:\n  - name: p\n    instances:\n      - name: i\n        shell:\n          auth: {user_vault: \"s:1#username\", password_vault: \"s:1#password\"}\n"},
		{name: "shell auth label", body: "instances:\n  - name: i\n    shell:\n      auth: {label: other}\n", bad: "instances.shell.auth.label"},
		{name: "shell then", body: "instances:\n  - name: i\n    shell:\n      then: [sh]\n", bad: "instances.shell.then"},
		{name: "shell removed", body: "instances:\n  - name: i\n    shell: ~\n", bad: "instances.shell"},
		{name: "instance shell", body: "instances:\n  - name: i\n    shell: {command: [sh]}\n", bad: "instances.shell"},
		{name: "mcp command", body: "mcp:\n  - name: m\n    command: /bin/sh\n", bad: "mcp.command"},
		{name: "mcp alias allow", body: "mcp:\n  - name: m\n    servers:\n      - alias: a\n        allow: [send]\n", bad: "mcp.servers.allow"},
		{name: "client access", client: true, body: "name: acme\naccess: create\n", bad: "access"},
		{name: "client tunnel", client: true, body: "name: acme\ntunnel: {hops: [h]}\n", bad: "tunnel"},
		{name: "project ssh_paths", client: true, body: "name: acme\nprojects:\n  - name: p\n    instances:\n      - name: i\n        ssh_paths: {allow: [/]}\n", bad: "projects.instances.ssh_paths"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "_")+".yaml")
			if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			if c.client {
				_, err = readOverlay(p, &Client{})
			} else {
				_, err = readOverlay(p, &Config{})
			}
			if c.bad == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !integrity.IsError(err) || !strings.Contains(err.Error(), c.bad) {
				t.Fatalf("expected refusal of %s, got %v", c.bad, err)
			}
		})
	}
}

func TestOverlayFreeWhenIntegrityInactive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("providers:\n  - name: x\n    base_url: http://x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOverlay(p, &Config{}); err != nil {
		t.Fatal(err)
	}
}

func TestOverlayProviderRateMerged(t *testing.T) {
	path := writeTree(t, map[string]string{
		"config.yaml":       sharedConfig,
		"local/config.yaml": "providers:\n  - name: a\n    max_requests_per_minute: 60\n",
	})
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Providers) != 2 || c.Providers[0].MaxRequestsPerMinute != 60 || c.Providers[0].BaseURL != "http://a/v1" || c.Providers[0].MaxConcurrency != 2 {
		t.Fatalf("providers: %+v", c.Providers)
	}
}

func TestOverlayShellAuthMerged(t *testing.T) {
	path := writeTree(t, map[string]string{
		"config.yaml":             "providers:\n  - name: a\n    base_url: http://a/v1\n",
		"clients/acme.yaml":       "name: acme\ninstances:\n  - name: acme-k8s\n    template: k8s\n    shell:\n      command: [jump, h1]\n      then: [\"exec ssh %h\"]\n      auth: {label: ssh via h1, hint: compte}\n",
		"local/clients/acme.yaml": "instances:\n  - name: acme-k8s\n    shell:\n      auth: {password_vault: \"s:1#password\"}\n",
	})
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	sh := c.Instances[0].Shell
	if sh == nil || sh.Auth == nil || strings.Join(sh.Command, " ") != "jump h1" || len(sh.Then) != 1 || sh.Auth.Label != "ssh via h1" || sh.Auth.Hint != "compte" || sh.Auth.PasswordVault != "s:1#password" {
		t.Fatalf("shell: %+v auth %+v", sh, sh.Auth)
	}
}
