package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseExample(t *testing.T) {
	data, err := os.ReadFile("../../clotr.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Providers) != 4 || c.Providers[0].MaxConcurrency != 4 {
		t.Fatalf("providers: %+v", c.Providers)
	}
	if c.Limits.AgentTimeout.Duration != 0 || *c.Limits.StallSteps != 3 {
		t.Fatalf("agent_timeout / stall_steps: %v %d", c.Limits.AgentTimeout, *c.Limits.StallSteps)
	}
	if len(c.MCP) == 0 || c.MCP[0].Transport == "" {
		t.Fatalf("mcp: %+v", c.MCP)
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte("providers:\n  - name: a\n    base_url: http://x/v1/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Providers[0].BaseURL != "http://x/v1" {
		t.Fatalf("base_url non normalisée: %s", c.Providers[0].BaseURL)
	}
	if _, ok := c.Roles[RolePlanner]; !ok || len(c.WorkerRoles()) == 0 {
		t.Fatal("rôles par défaut absents")
	}
	if c.Limits.MaxSteps != 100 || *c.Limits.StallSteps != 3 || c.Limits.AgentTimeout.Duration != 0 || c.Catalog.CacheTTL.Duration != time.Hour {
		t.Fatalf("limits: %+v", c.Limits)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		"providers: []\n": "at least one provider",
		"providers:\n  - name: a\n    base_url: http://x\nprofiles:\n  - {match: m, reasoning_effort: {absent: max}}\n":                   "unknown role",
		"providers:\n  - name: a\n    base_url: http://x\nprofiles:\n  - {match: m, reasoning_effort: {planner: \"\"}}\n":                 "value required",
		"providers:\n  - name: a\n    base_url: nope\n":                                                                                   "invalid URL",
		"providers:\n  - name: a\n    base_url: http://x\nroles:\n  planner: {tier: huge}\n":                                              "tier",
		"providers:\n  - name: a\n    base_url: http://x\nunknown: 1\n":                                                                   "unknown",
		"providers:\n  - name: a\n    base_url: http://x\nmcp:\n  - name: m\n":                                                            "command or url",
		"providers:\n  - name: a\n    base_url: http://x\nlimits:\n  agent_timeout: 5 minutes\n":                                          "invalid duration",
		"providers:\n  - name: a\n    base_url: http://x\nweb_search: {policy: maybe}\n":                                                  "web_search.policy",
		"providers:\n  - name: a\n    base_url: http://x\nweb_search: {mcp: absent}\n":                                                    "web_search.mcp",
		"providers:\n  - name: a\n    base_url: http://x\nweb_search: {model: b/m, api: messages}\n":                                      "web_search.model",
		"providers:\n  - name: a\n    base_url: http://x\nweb_search: {model: a/, api: messages}\n":                                       "web_search.model",
		"providers:\n  - name: a\n    base_url: http://x\nweb_search: {model: a/m}\n":                                                     "web_search.api",
		"providers:\n  - name: a\n    base_url: http://x\nweb_search: {api: responses}\n":                                                 "web_search.api",
		"providers:\n  - name: a\n    base_url: http://x\ninstances:\n  - {name: web, template: t}\n":                                     "is reserved",
		"providers:\n  - name: a\n    base_url: http://x\nmcp:\n  - {name: m, url: http://m, auth: basic}\n":                              "invalid (oauth)",
		"providers:\n  - name: a\n    base_url: http://x\nmcp:\n  - {name: m, url: http://m, transport: sse, auth: oauth}\n":              "oauth requires",
		"providers:\n  - name: a\n    base_url: http://x\nmcp:\n  - {name: m, command: /bin/m, auth: oauth}\n":                            "oauth requires",
		"providers:\n  - name: a\n    base_url: http://x\nmcp:\n  - {name: m, url: http://m, auth: oauth, headers: {authorization: x}}\n": "Authorization header",
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: erreur %v, attendu %q", in, err, want)
		}
	}
}

func TestAPIKey(t *testing.T) {
	t.Setenv("CLOTR_T_KEY", "sk-env")
	c, err := Parse([]byte("providers:\n  - {name: a, base_url: http://x, api_key: sk-lit}\n  - {name: b, base_url: http://x, api_key: \"${CLOTR_T_KEY}\"}\n  - {name: c, base_url: http://x, api_key_env: CLOTR_T_KEY}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"sk-lit", "sk-env", "sk-env"} {
		if got := c.Providers[i].APIKey(); got != want {
			t.Errorf("%s: %q, attendu %q", c.Providers[i].Name, got, want)
		}
	}
	_, err = Parse([]byte("providers:\n  - {name: a, base_url: http://x, api_key_env: sk-1234-abcd}\n"))
	if err == nil || strings.Contains(err.Error(), "sk-1234") || !strings.Contains(err.Error(), "environment variable name") {
		t.Errorf("clé dans api_key_env: %v", err)
	}
}

func TestInstances(t *testing.T) {
	base := "providers:\n  - name: a\n    base_url: http://x/v1\n"
	c, err := Parse([]byte(base + "instances:\n  - name: prod\n    template: fixture\n    params: {api_url: https://x}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Instances[0].Params["api_url"] != "https://x" || !c.Instances[0].IsEnabled() || c.Templates.CacheTTL.Duration != 15*time.Minute || c.Templates.Dir == "" {
		t.Fatalf("instances: %+v %+v", c.Instances, c.Templates)
	}
	for _, bad := range []string{
		"instances:\n  - name: Bad\n    template: x\n",
		"instances:\n  - name: fs\n    template: x\n",
		"instances:\n  - name: a\n    template: x\n  - name: a\n    template: x\n",
		"instances:\n  - name: a\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil {
			t.Errorf("accepté:\n%s", bad)
		}
	}
}

func TestClientCompliance(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "clients"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "clients", "acme.yaml"), []byte("name: acme\ncompliance: regulated\ninstances:\n  - {name: acme-lake, template: x}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	base := "providers:\n  - name: a\n    base_url: http://x/v1\n"
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "regulated") {
		t.Fatalf("compliance inconnue acceptée : %v", err)
	}
	if err := os.WriteFile(path, []byte(base+"compliance:\n  regulated: {confidential: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Confidential("acme") || c.Confidential("other") {
		t.Fatal("Confidential")
	}
}

func TestClients(t *testing.T) {
	base := "providers:\n  - name: a\n    base_url: http://x/v1\ninstances:\n  - {name: solo, template: x}\n"
	load := func(clients map[string]string) (*Config, error) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "clients"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range clients {
			if err := os.WriteFile(filepath.Join(dir, "clients", name+".yaml"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	c, err := load(map[string]string{
		"acme": "name: acme\naliases: [acmecorp]\ncontext: client fictif\nvars: {code: C-0000, project_code: P-0000}\nparams: {proxy_url: socks5h://localhost:1080}\ninstances:\n  - {name: acme-lake, template: x}\n",
		"beta": "name: beta\ninstances:\n  - {name: beta-lake, template: x}\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Instances) != 3 || c.Instances[0].Client != "" || c.Instances[1].Client != "acme" || c.Instances[2].Client != "beta" {
		t.Fatalf("instances: %+v", c.Instances)
	}
	if cl, ok := c.Client("acme"); !ok || cl.Params["proxy_url"] != "socks5h://localhost:1080" || cl.Aliases[0] != "acmecorp" || cl.Instances != nil || cl.Vars["project_code"] != "P-0000" {
		t.Fatalf("client: %+v", cl)
	}
	c, err = load(map[string]string{"acme": "name: acme\nprojects:\n  - name: P-0001\n    aliases: [lake]\n    vars: {site: s1}\n    params: {zone: z1}\n    instances:\n      - {name: acme-lake, template: x}\n  - name: P-0002\n    instances:\n      - {name: acme-pra, template: x}\ninstances:\n  - {name: acme-shared, template: x}\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Instances) != 4 || c.Instances[1].Name != "acme-shared" || c.Instances[1].Project != "" || c.Instances[2].Project != "P-0001" || c.Instances[2].Client != "acme" || c.Instances[3].Project != "P-0002" {
		t.Fatalf("instances des projets: %+v", c.Instances)
	}
	if p, ok := c.Clients[0].Project("P-0001"); !ok || p.Instances != nil || p.Vars["site"] != "s1" || p.Params["zone"] != "z1" || p.Aliases[0] != "lake" {
		t.Fatalf("projet: %+v", p)
	}
	if c, err := load(map[string]string{"acme": "name: acme\naccess: exec\ninstances:\n  - {name: acme-lake, template: x}\n"}); err != nil || c.Clients[0].Access != "exec" {
		t.Fatalf("access: %v", err)
	}
	if _, err := load(map[string]string{"acme": "name: acme\naccess: root\ninstances:\n  - {name: acme-lake, template: x}\n"}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("access invalide accepté: %v", err)
	}
	for name, bad := range map[string]map[string]string{
		"nom différent du fichier":     {"acme": "name: other\n"},
		"nom d'instance":               {"solo": "name: solo\n"},
		"nom réservé":                  {"fs": "name: fs\n"},
		"alias en double":              {"acme": "name: acme\naliases: [shared]\n", "beta": "name: beta\naliases: [Shared]\n"},
		"alias vide":                   {"acme": "name: acme\naliases: [\"\"]\n"},
		"champ inconnu":                {"acme": "name: acme\nproxy: x\n"},
		"instance en double":           {"acme": "name: acme\ninstances:\n  - {name: solo, template: x}\n"},
		"variable invalide":            {"acme": "name: acme\nvars: {Code: x}\n"},
		"variable vide":                {"acme": "name: acme\nvars: {code: \" \"}\n"},
		"projet sans nom":              {"acme": "name: acme\nprojects:\n  - {aliases: [x]}\n"},
		"projet en double":             {"acme": "name: acme\nprojects:\n  - {name: P-1}\n  - {name: p-1}\n"},
		"projet = alias client":        {"acme": "name: acme\naliases: [lake]\nprojects:\n  - {name: P-1, aliases: [Lake]}\n"},
		"projet d'un autre client":     {"acme": "name: acme\nprojects:\n  - {name: P-1}\n", "beta": "name: beta\nprojects:\n  - {name: P-1}\n"},
		"variable de projet":           {"acme": "name: acme\nprojects:\n  - {name: P-1, vars: {Site: x}}\n"},
		"champ de projet inconnu":      {"acme": "name: acme\nprojects:\n  - {name: P-1, hosts: []}\n"},
		"instance de projet en double": {"acme": "name: acme\nprojects:\n  - name: P-1\n    instances:\n      - {name: solo, template: x}\n"},
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("%s: accepté", name)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(path); err != nil || len(c.Clients) != 0 {
		t.Fatalf("sans répertoire clients: %v %+v", err, c)
	}
}

func TestVaultConf(t *testing.T) {
	base := "providers:\n  - name: a\n    base_url: http://x/v1\n"
	c, err := Parse([]byte(base + "vault: {addr: https://vault.example.com, namespace: team}\n"))
	if err != nil || c.Vault.Addr != "https://vault.example.com" || c.Vault.Namespace != "team" {
		t.Fatalf("vault: %v %+v", err, c)
	}
	if _, err := Parse([]byte(base + "vault: {addr: vault.example.com}\n")); err == nil {
		t.Error("vault.addr sans schéma accepté")
	}
	if c, err := Parse([]byte(base + "vault: {credentials_cache: cubbyhole/clotr}\n")); err != nil || c.Vault.CredentialsCache != "cubbyhole/clotr" {
		t.Fatalf("credentials_cache: %v %+v", err, c)
	}
	for _, bad := range []string{"secret/team/clotr", "cubbyhole/../secret", "cubbyhole"} {
		if _, err := Parse([]byte(base + "vault: {credentials_cache: " + bad + "}\n")); err == nil {
			t.Errorf("credentials_cache %s accepté", bad)
		}
	}
}

func TestReportExport(t *testing.T) {
	c, err := Parse([]byte("providers:\n  - name: a\n    base_url: http://x\nreport_export: {template: doc-std, params: {banner: x}, mcp: docs, role: analyst}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Export.Template != "doc-std" || c.Export.Params["banner"] != "x" {
		t.Fatalf("%+v", c.Export)
	}
}

func TestVaultLogin(t *testing.T) {
	c, err := Parse([]byte("providers:\n  - name: a\n    base_url: http://x\nvault:\n  addr: https://vault.example\n  login: {method: oidc, path: auth0-oidc}\n"))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Vault.Login
	if l == nil || l.Path != "auth0-oidc" || l.Port != 8250 || l.MinTTL.Duration != 4*time.Hour {
		t.Fatalf("défauts: %+v", l)
	}
	for in, want := range map[string]string{
		"vault:\n  login: {method: userpass}\n":            "invalid (oidc)",
		"vault:\n  login: {method: oidc, port: 0x1ffff}\n": "1-65535",
	} {
		if _, err := Parse([]byte("providers:\n  - name: a\n    base_url: http://x\n" + in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestClientTunnel(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "clients"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("providers:\n  - name: a\n    base_url: http://x/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, "clients", "acme.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("name: acme\ntunnel: {hops: [10.0.0.1, \"jump.example:2222\"], port: 3128, password_vault: kv/acme}\nprojects:\n  - name: P-0000\n    instances: [{name: acme-lake, template: x}]\n  - name: P-0001\n    tunnel: {hops: [10.1.0.1], port: 3129}\n    instances: [{name: acme-pra, template: x}]\n")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cl, _ := c.Client("acme")
	if tc, key := cl.TunnelFor("P-0000"); tc == nil || key != "acme" || tc.Port != 3128 {
		t.Fatalf("tunnel du client: %+v %s", tc, key)
	}
	if tc, key := cl.TunnelFor("P-0001"); tc == nil || key != "acme/P-0001" || tc.Hops[0] != "10.1.0.1" {
		t.Fatalf("tunnel du projet: %+v %s", tc, key)
	}
	if h, p, err := SplitHop("jump.example:2222"); err != nil || h != "jump.example" || p != 2222 {
		t.Fatalf("SplitHop: %s %d %v", h, p, err)
	}
	if h, p, err := SplitHop("fd00::1"); err != nil || h != "fd00::1" || p != 22 {
		t.Fatalf("SplitHop IPv6: %s %d %v", h, p, err)
	}
	for body, want := range map[string]string{
		"name: acme\ntunnel: {port: 3128}\n":                                                                         "at least one hop",
		"name: acme\ntunnel: {hops: [\"x:0\"]}\n":                                                                    "x:0",
		"name: acme\ntunnel: {hops: [x], port: 70000}\n":                                                             "70000",
		"name: acme\ntunnel: {hops: [x], host_key: maybe}\n":                                                         "maybe",
		"name: acme\ntunnel: {hops: [x], port: 3128}\nprojects:\n  - name: P\n    tunnel: {hops: [y], port: 3128}\n": "already used by acme",
	} {
		write(body)
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q : erreur contenant %q attendue, obtenu %v", body, want, err)
		}
	}
}

func TestInstanceDescribes(t *testing.T) {
	base := "providers:\n  - {name: p, base_url: http://x}\ninstances:\n  - {name: k8s-a, template: cluster}\n"
	c, err := Parse([]byte(base + "  - {name: flux-a, template: gitops, describes: k8s-a/prod}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Instances[1].Describes; len(d) != 1 || d[0] != "k8s-a/prod" || c.Instances[1].DescribedInstances()[0] != "k8s-a" {
		t.Fatalf("describes : %v", d)
	}
	for _, bad := range []string{"inconnue", "flux-a", "k8s-a/a/b"} {
		if _, err := Parse([]byte(base + "  - {name: flux-a, template: gitops, describes: [\"" + bad + "\"]}\n")); err == nil || !strings.Contains(err.Error(), "describes") {
			t.Fatalf("%s : erreur attendue, obtenu %v", bad, err)
		}
	}
}

func TestSecretSources(t *testing.T) {
	base := "providers:\n  - name: a\n    base_url: http://x/v1\n"
	c, err := Parse([]byte(base + "secrets:\n  - name: store\n    template: secret-store\n    enabled: false\n    params: {url: https://x}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Secrets) != 1 || c.Secrets[0].IsEnabled() || c.Secrets[0].Params["url"] != "https://x" {
		t.Fatalf("secrets: %+v", c.Secrets)
	}
	for _, bad := range []string{
		"secrets:\n  - name: vault\n    template: x\n",
		"secrets:\n  - name: Store\n    template: x\n",
		"secrets:\n  - name: a\n    template: x\n  - name: a\n    template: x\n",
		"secrets:\n  - name: a\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil {
			t.Errorf("accepté:\n%s", bad)
		}
	}
}

func TestInstancePlatforms(t *testing.T) {
	base := "providers:\n  - {name: p, base_url: http://x}\ninstances:\n"
	c, err := Parse([]byte(base + "  - {name: k8s-a, template: cluster, platforms: [linux]}\n"))
	if err != nil || len(c.Instances[0].Platforms) != 1 || c.Instances[0].Platforms[0] != "linux" {
		t.Fatalf("platforms : %v %v", c, err)
	}
	if _, err := Parse([]byte(base + "  - {name: k8s-a, template: cluster, platforms: [solaris]}\n")); err == nil || !strings.Contains(err.Error(), "platforms") {
		t.Fatalf("plateforme inconnue acceptée : %v", err)
	}
}

func TestVoiceConfig(t *testing.T) {
	base := "providers:\n  - name: p\n    base_url: http://x/v1\n"
	c, err := Parse([]byte(base + "voice:\n  tts:\n    url: http://127.0.0.1:8765/tts\n    command: [pocket-tts, serve]\n  pronounce: {k8s: kubernetes}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Voice.TTS.API != VoicePocket || !c.Voice.TTS.Local() || c.Voice.Pronounce["k8s"] != "kubernetes" {
		t.Fatalf("%+v", c.Voice)
	}
	for _, bad := range []string{
		"voice:\n  tts: {url: http://127.0.0.1/tts, api: other}\n",
		"voice:\n  tts: {url: ws://127.0.0.1:1}\n",
		"voice:\n  tts: {}\n",
		"voice:\n  tts: {url: http://127.0.0.1/tts, ready_timeout: -1s}\n",
		"voice:\n  tts: {url: http://127.0.0.1/tts, command: [\"\"]}\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil || !strings.Contains(err.Error(), "voice.tts") {
			t.Errorf("%q : %v", bad, err)
		}
	}
	c, err = Parse([]byte(base + "voice:\n  tts: {url: http://127.0.0.1:8765/tts}\n  languages:\n    en:\n      tts: {url: https://speech.example.test/tts}\n      pronounce: {a: b}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if svc, pron := c.Voice.For("en"); svc.API != VoicePocket || pron["a"] != "b" || c.Voice.Local() {
		t.Fatalf("voix anglaise : %+v %v", svc, pron)
	}
	if svc, _ := c.Voice.For("fr"); svc.URL != "http://127.0.0.1:8765/tts" {
		t.Fatal("voix par défaut")
	}
	if _, err := Parse([]byte(base + "voice:\n  tts: {url: http://127.0.0.1/tts}\n  languages:\n    de:\n      tts: {url: http://127.0.0.1/de}\n")); err == nil || !strings.Contains(err.Error(), "voice.languages") {
		t.Fatalf("langue inconnue : %v", err)
	}
	if _, err := Parse([]byte(base + "voice:\n  tts: {url: http://127.0.0.1/tts}\n  languages:\n    en:\n      tts: {}\n")); err == nil || !strings.Contains(err.Error(), "voice.languages.en.tts.url") {
		t.Fatalf("voix anglaise sans adresse : %v", err)
	}
	remote := VoiceService{URL: "https://speech.example.test/tts"}
	if remote.Local() {
		t.Fatal("serveur distant")
	}
}
