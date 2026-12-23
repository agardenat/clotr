package template

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.starlark.net/starlark"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/driver/ssh"
	"github.com/agardenat/clotr/internal/pending"
	"github.com/agardenat/clotr/internal/tools"
)

type execSSH struct {
	mu   sync.Mutex
	cmds []string
}

func (r *execSSH) ExecInput(_ context.Context, _ ssh.Endpoint, cmd, _ string, _ int) (ssh.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, cmd)
	return ssh.Result{Stdout: "PHP 8.3.1\n"}, nil
}

func (r *execSSH) Close() {}

func toolMap(in *Instance) map[string]func(string) (string, error) {
	out := map[string]func(string) (string, error){}
	for _, tl := range in.Tools() {
		out[tl.Name()] = func(a string) (string, error) { return tl.Call(context.Background(), json.RawMessage(a)) }
	}
	return out
}

func TestAccessLevelTools(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops}
tools:
  - kind: ssh_read
  - kind: ssh_exec
ssh_paths: {allow: [/var/log/**]}
`, `
tool(name = "r", description = "d", schema = {"type": "object"}, fn = lambda a: "r")
tool(name = "e", description = "d", schema = {"type": "object"}, fn = lambda a: "e", access = "exec")
tool(name = "c", description = "d", schema = {"type": "object"}, fn = lambda a: "c", access = "create")
`)
	want := map[access.Level][]string{
		access.Read:   {"i_r", "i_ssh_read"},
		access.Exec:   {"i_e", "i_r", "i_ssh_exec", "i_ssh_read"},
		access.Create: {"i_c", "i_e", "i_r", "i_ssh_exec", "i_ssh_read"},
	}
	for lvl, names := range want {
		in, err := NewInstance("i", tpl, nil)
		if err != nil {
			t.Fatal(err)
		}
		in.SetAccess(lvl)
		var got []string
		for _, tl := range in.Tools() {
			got = append(got, tl.Name())
		}
		slices.Sort(got)
		if !slices.Equal(got, names) || !slices.Equal(sorted(in.ToolNames()), names) {
			t.Fatalf("%s: %v / %v, attendu %v", lvl, got, in.ToolNames(), names)
		}
	}
	bad := "name: x\ntargets: [{kind: a}]\ncommands: {allow: [\"**\"]}\n"
	if _, err := Parse([]byte(bad), "bad.yaml"); err == nil || !strings.Contains(err.Error(), "commands") {
		t.Fatalf("commands invalide accepté: %v", err)
	}
	if err := writeAndParseErr(t, "name: x\nscript: x.star\n", "tool(name = 'z', description = 'd', schema = {'type': 'object'}, fn = lambda a: 1, access = 'root')\n"); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("niveau inconnu accepté: %v", err)
	}
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

func writeAndParseErr(t *testing.T, yaml, star string) error {
	t.Helper()
	tpl := writeTemplate(t, yaml, star)
	_, err := NewInstance("i", tpl, nil)
	return err
}

func TestSSHExecSudoPassword(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh:
    driver: ssh
    user: ops
    sudo: true
    auth: {password_env: X_UNSET_PW}
tools:
  - kind: ssh_exec
ssh_paths: {allow: [/var/log/**]}
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "web1", "ip": "10.0.0.7"}, {"name": "web2", "ip": "10.0.0.8"}]}]}
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	rec := &recordSSH{reply: func(cmd, stdin string) ssh.Result {
		switch {
		case strings.HasPrefix(cmd, "exec 'sudo' '-n' ") && strings.Contains(cmd, "/opt/f"):
			return ssh.Result{Stderr: "sudo: a password is required\n", Exit: 1}
		case strings.HasPrefix(cmd, "exec 'sudo' '-n' "):
			return ssh.Result{Stdout: "sans mot de passe\n"}
		case strings.HasPrefix(cmd, "sudo -S ") && stdin == "pw\n":
			return ssh.Result{Stdout: "valeur\n"}
		case strings.HasPrefix(cmd, "sudo -S "):
			return ssh.Result{Stderr: "Sorry, try again.\nsudo: 1 incorrect password attempt\n", Exit: 1}
		}
		return ssh.Result{Stdout: "ok\n"}
	}}
	in.pool = rec
	in.creds[in.sshName] = creds.Pair{Pass: "pw"}
	in.SetAccess(access.Exec)
	if desc := in.Tools()[0].Description(); !strings.Contains(desc, "argv commence par sudo -n") {
		t.Errorf("consigne sudo absente : %q", desc)
	}
	tools := toolMap(in)
	call := func(js string) string {
		t.Helper()
		out, err := tools["i_ssh_exec"](js)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for range 2 {
		if out := call(`{"host":"web1","argv":["sudo","-n","grep","-n","k","/opt/f"]}`); !strings.Contains(out, "valeur") || !strings.Contains(out, "[exit 0]") {
			t.Fatalf("sudo avec mot de passe : %q", out)
		}
	}
	want := []string{
		"ops@10.0.0.7 exec 'sudo' '-n' 'grep' '-n' 'k' '/opt/f' </dev/null",
		"ops@10.0.0.7 sudo -S -p '' -- sh -c " + ssh.Quote("exec </dev/null; exec 'grep' '-n' 'k' '/opt/f' </dev/null"),
	}
	want = append(want, want[1])
	if !slices.Equal(rec.calls, want) {
		t.Fatalf("appels : %q", rec.calls)
	}
	rec.calls = nil
	if out := call(`{"host":"web2","argv":["sudo","-n","grep","-n","k","/var/log/a"]}`); !strings.Contains(out, "sans mot de passe") || len(rec.calls) != 1 {
		t.Fatalf("sudo sans mot de passe : %q %q", out, rec.calls)
	}
	rec.calls = nil
	call(`{"host":"web2","argv":["sh","-c","sudo -n grep k /opt/f"]}`)
	call(`{"host":"web2","argv":["id"]}`)
	if len(rec.calls) != 2 || strings.Contains(strings.Join(rec.calls, "\n"), "sudo -S") {
		t.Fatalf("repli hors sudo -n en tête : %q", rec.calls)
	}
	in.creds[in.sshName] = creds.Pair{Pass: "faux"}
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["sudo","-n","grep","-n","k","/opt/f"]}`); err == nil || !strings.Contains(err.Error(), "refused by sudo") {
		t.Fatalf("mot de passe sudo refusé : %v", err)
	}
}

func TestSudoNonInteractive(t *testing.T) {
	for _, c := range []struct {
		argv []string
		rest []string
	}{
		{[]string{"sudo", "-n", "id"}, []string{"id"}},
		{[]string{"sudo", "-n", "--", "cat", "/f"}, []string{"cat", "/f"}},
		{[]string{"sudo", "-n", "-u", "dss", "id"}, nil},
		{[]string{"sudo", "id"}, nil},
		{[]string{"sudo", "-n"}, nil},
		{[]string{"sudo", "-n", "--"}, nil},
		{[]string{"id"}, nil},
	} {
		rest, ok := sudoNonInteractive(c.argv)
		if ok != (c.rest != nil) || !slices.Equal(rest, c.rest) {
			t.Errorf("%q : %q %v", c.argv, rest, ok)
		}
	}
}

func TestSSHExecSudo(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
params:
  exec_sudo: {type: bool, default: false}
connectors:
  ssh: {driver: ssh, user: ops, exec_sudo: "{{.exec_sudo}}"}
tools:
  - kind: ssh_exec
ssh_paths: {allow: [/var/log/**]}
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "web1", "ip": "10.0.0.7"}]}]}
`)
	for _, c := range []struct {
		on   bool
		want string
	}{{false, "exec 'df' '-h' </dev/null"}, {true, "exec 'sudo' '-n' 'df' '-h' </dev/null"}} {
		in, err := NewInstance("i", tpl, map[string]any{"exec_sudo": c.on})
		if err != nil {
			t.Fatal(err)
		}
		if err := in.Discover(context.Background(), "", 0, true); err != nil {
			t.Fatal(err)
		}
		rec := &execSSH{}
		in.pool = rec
		in.SetAccess(access.Exec)
		tools := toolMap(in)
		if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["df","-h"]}`); err != nil {
			t.Fatal(err)
		}
		if len(rec.cmds) != 1 || rec.cmds[0] != c.want {
			t.Errorf("exec_sudo %v : %q, attendu %q", c.on, rec.cmds, c.want)
		}
		if desc := in.Tools()[0].Description(); strings.Contains(desc, "sudo -n") != c.on {
			t.Errorf("exec_sudo %v : description %q", c.on, desc)
		}
	}
	if err := writeAndParseErr(t, `name: x
script: x.star
connectors:
  sh: {driver: shell, command: [gw, "%h"], exec_sudo: true}
tools:
  - kind: ssh_exec
ssh_paths: {allow: [/var/log/**]}
`, `
def discover(ctx):
    return {"targets": []}
`); err != nil {
		t.Errorf("exec_sudo refusé sur le driver shell : %v", err)
	}
}

func TestSSHExec(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops, sudo: true}
tools:
  - kind: ssh_exec
ssh_paths: {allow: [/var/log/**]}
commands:
  allow: ["php -v"]
  deny: ["rm **"]
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "web1", "ip": "10.0.0.7"}]}]}

def run(a):
    return ssh.exec(host = "web1", argv = a["argv"]).stdout

tool(name = "run", description = "d", schema = {"type": "object"}, fn = run)
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.ExtendCommands(access.Rules{Allow: []string{"openssl version"}}); err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	rec := &execSSH{}
	in.pool = rec
	var audits []map[string]any
	in.Audit = func(kind string, f map[string]any) {
		if kind == "exec_decision" {
			audits = append(audits, f)
		}
	}
	if _, err := toolMap(in)["i_run"](`{"argv":["php","-v"]}`); err == nil || !strings.Contains(err.Error(), "--access exec") {
		t.Fatalf("read: exec accepté: %v", err)
	}
	in.SetAccess(access.Exec)
	tools := toolMap(in)
	out, err := tools["i_ssh_exec"](`{"host":"web1","argv":["php","-v"]}`)
	if err != nil || !strings.Contains(out, "PHP 8.3.1") || !strings.Contains(out, "[exit 0]") {
		t.Fatalf("php -v: %q %v", out, err)
	}
	if got := rec.cmds[0]; got != "exec 'php' '-v' </dev/null" {
		t.Fatalf("commande sans sudo attendue: %q", got)
	}
	if _, err := tools["i_run"](`{"argv":["openssl","version"]}`); err != nil {
		t.Fatalf("commande de l'instance: %v", err)
	}
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["rm","-rf","/"]}`); err == nil || !strings.Contains(err.Error(), "commands.deny") {
		t.Fatalf("deny: %v", err)
	}
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["sh","-c","rpm -qa | grep -i php"]}`); err != nil {
		t.Fatalf("lecture seule: %v", err)
	}
	in.Trusted = func() []string { return []string{"apachectl  -t -D DUMP_MODULES"} }
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["apachectl","-t","-D","DUMP_MODULES"]}`); err != nil {
		t.Fatalf("commande de confiance: %v", err)
	}
	in.Trusted = nil
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["touch","/tmp/x"]}`); err == nil || !strings.Contains(err.Error(), "no terminal") && !strings.Contains(err.Error(), "pas de terminal") {
		t.Fatalf("sans confirmation: %v", err)
	}
	var questions []string
	answer := access.No
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		questions = append(questions, q)
		return answer, nil
	}
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["touch","/tmp/x"]}`); err == nil {
		t.Fatal("refus de l'utilisateur ignoré")
	}
	answer = access.Always
	for range 2 {
		if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["touch","/tmp/x"]}`); err != nil {
			t.Fatal(err)
		}
	}
	if len(questions) != 2 || !strings.Contains(questions[1], "web1") || !strings.Contains(questions[1], "touch") {
		t.Fatalf("questions: %q", questions)
	}
	in.Highlight = func(s string) string { return "«" + s + "»" }
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["touch","/tmp/y"]}`); err != nil || len(questions) != 3 {
		t.Fatalf("toujours limité à l'argv exact: %v %d", err, len(questions))
	}
	if want := "«" + access.Display([]string{"touch", "/tmp/y"}) + "»"; !strings.Contains(questions[2], want) {
		t.Fatalf("commande non mise en évidence : %q", questions[2])
	}
	in.Highlight = nil
	if _, err := tools["i_ssh_exec"](`{"host":"web1","argv":["sh","-c","id\nreboot"]}`); err == nil {
		t.Fatal("caractère de contrôle accepté")
	}
	var decisions []string
	for _, a := range audits {
		decisions = append(decisions, fmt.Sprint(a["decision"]))
	}
	if strings.Join(decisions, ",") != "allowed,allowed,denied,readonly,trusted,refused,refused,always,always,always" {
		t.Fatalf("audit: %v", decisions)
	}
	if n := len(rec.cmds); n != 7 {
		t.Fatalf("%d commandes exécutées: %q", n, rec.cmds)
	}
}

func TestHTTPCreateTracked(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	objects := map[string]bool{"/v1/things/theirs": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.Method {
		case http.MethodPost:
			var body struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			p := "/v1/things/" + body.Name
			if objects[p] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			objects[p] = true
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			if !objects[r.URL.Path] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(objects, r.URL.Path)
		}
		fmt.Fprint(w, "{}")
	}))
	defer srv.Close()
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  api:
    driver: http
    base_url: `+srv.URL+`
    allow: ["^/v1/things(/[^/]+)?$"]
    deny: ["/secret"]
    levels:
      create:
        methods: [POST, DELETE]
        allow: ["^/v1/things(/[^/]+)?$", "^/v1/secret$"]
`, `
def create(a):
    return http.request("api", "POST", "/v1/things", json = {"name": a["name"]}, track = a.get("track", "")).status

def remove(a):
    return http.request("api", "DELETE", "/v1/things/" + a["name"]).status

tool(name = "create", description = "d", schema = {"type": "object"}, fn = create, access = "create")
tool(name = "remove", description = "d", schema = {"type": "object"}, fn = remove, access = "create")
tool(name = "post_secret", description = "d", schema = {"type": "object"}, fn = lambda a: http.request("api", "POST", "/v1/secret", track = "/v1/secret").status, access = "create")
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	in.SetAccess(access.Create)
	var cleanups int
	in.Audit = func(kind string, _ map[string]any) {
		if kind == "cleanup" {
			cleanups++
		}
	}
	tools := toolMap(in)
	if _, err := tools["i_create"](`{"name":"a"}`); err == nil || !strings.Contains(err.Error(), "track") {
		t.Fatalf("POST sans track: %v", err)
	}
	if _, err := tools["i_create"](`{"name":"a","track":"/v1/other/a"}`); err == nil {
		t.Fatal("track hors allow accepté")
	}
	if _, err := tools["i_create"](`{"name":"a","track":"/v1/things"}`); err == nil || !strings.Contains(err.Error(), "under the POST path") {
		t.Fatalf("track hors du chemin du POST: %v", err)
	}
	if out, err := tools["i_create"](`{"name":"a","track":"/v1/things/a"}`); err != nil || out != "201" {
		t.Fatalf("création: %q %v", out, err)
	}
	if out, err := tools["i_create"](`{"name":"theirs","track":"/v1/things/theirs"}`); err != nil || out != "409" {
		t.Fatalf("conflit: %q %v", out, err)
	}
	if got := in.Tracked(); !slices.Equal(got, []string{"api /v1/things/a"}) {
		t.Fatalf("suivi: %v", got)
	}
	if _, err := tools["i_remove"](`{"name":"theirs"}`); err == nil || !strings.Contains(err.Error(), "clotr") {
		t.Fatalf("DELETE d'un objet non créé par clotr: %v", err)
	}
	if _, err := tools["i_post_secret"](`{}`); err == nil || !strings.Contains(err.Error(), "deny") {
		t.Fatalf("deny absolu: %v", err)
	}
	if _, err := tools["i_create"](`{"name":"b","track":"/v1/things/b"}`); err != nil {
		t.Fatal(err)
	}
	if out, err := tools["i_remove"](`{"name":"a"}`); err != nil || out != "200" {
		t.Fatalf("suppression: %q %v", out, err)
	}
	if got := in.Tracked(); !slices.Equal(got, []string{"api /v1/things/b"}) {
		t.Fatalf("suivi après suppression: %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := in.Cleanup(context.WithoutCancel(ctx))
	if len(res) != 1 || res[0].Err != nil || len(in.Tracked()) != 0 || cleanups != 1 {
		t.Fatalf("nettoyage: %+v %v", res, in.Tracked())
	}
	mu.Lock()
	defer mu.Unlock()
	if !objects["/v1/things/theirs"] || objects["/v1/things/a"] || objects["/v1/things/b"] {
		t.Fatalf("objets: %v", objects)
	}
	in.SetAccess(access.Exec)
	if _, ok := toolMap(in)["i_create"]; ok {
		t.Fatal("outil create exposé en exec")
	}
	if _, err := in.checkHTTP(context.Background(), in.https["api"], http.MethodPost, "/v1/things", "/v1/things/c"); err == nil || !strings.Contains(err.Error(), "--access create") {
		t.Fatalf("POST en exec: %v", err)
	}
}

func TestHTTPStream(t *testing.T) {
	type seen struct {
		query    string
		protocol string
		closed   bool
	}
	got := make(chan seen, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "upgrade attendu", http.StatusBadRequest)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: v5.channel.example\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		_ = encodeFrame(rw, wsPing, []byte("p"), false)
		_ = encodeFrame(rw, wsBinary, []byte("\x01PHP 8.3.1\n"), false)
		head := []byte{wsBinary, 3, '\x02', 'w', 'a'}
		_, _ = rw.Write(head)
		_ = encodeFrame(rw, wsContinuation, []byte("rn"), false)
		_ = encodeFrame(rw, wsClose, []byte{0x03, 0xE8}, false)
		_ = rw.Flush()
		br := bufio.NewReader(rw)
		s := seen{query: r.URL.RawQuery, protocol: r.Header.Get("Sec-WebSocket-Protocol")}
		for {
			_, op, _, err := readFrame(br, 1<<20)
			if err != nil {
				break
			}
			if op == wsClose {
				s.closed = true
				break
			}
		}
		got <- s
	}))
	defer srv.Close()
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  api:
    driver: http
    base_url: `+srv.URL+`
    allow: ["^/v1/.*$"]
    deny: ["/attach$"]
    levels:
      exec:
        allow: ["^/v1/boxes/[^/]+/exec$", "^/v1/boxes/[^/]+/attach$"]
        argv_param: command
`, `
def run(a):
    r = http.stream("api", "/v1/boxes/" + a["box"] + "/exec", argv = a["argv"], query = {"stdout": "true"}, protocols = ["v5.channel.example"], label = "box " + a["box"])
    out = []
    for m in r.messages:
        out.append(str(list(m.elems())[0]) + ":" + str(m[1:]))
    return {"protocol": r.protocol, "out": out, "close": r.close_code}

tool(name = "run", description = "d", schema = {"type": "object"}, fn = run, access = "exec")
tool(name = "attach", description = "d", schema = {"type": "object"}, fn = lambda a: http.stream("api", "/v1/boxes/b/attach", argv = ["sh"]).status, access = "exec")
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	in.SetAccess(access.Exec)
	if err := in.ExtendCommands(access.Rules{Allow: []string{"php -v"}}); err != nil {
		t.Fatal(err)
	}
	tools := toolMap(in)
	out, err := tools["i_run"](`{"box":"b1","argv":["php","-v"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if out != `{"close":1000,"out":["1:PHP 8.3.1\n","2:warn"],"protocol":"v5.channel.example"}` {
		t.Fatalf("sortie: %s", out)
	}
	s := <-got
	if s.query != "command=php&command=-v&stdout=true" || s.protocol != "v5.channel.example" || !s.closed {
		t.Fatalf("serveur: %+v", s)
	}
	if _, err := tools["i_run"](`{"box":"b1","argv":["sh","-c","touch /tmp/x"]}`); err == nil || !strings.Contains(err.Error(), "touch /tmp/x") {
		t.Fatalf("commande hors liste sans terminal: %v", err)
	}
	if _, err := tools["i_attach"](`{}`); err == nil || !strings.Contains(err.Error(), "deny") {
		t.Fatalf("deny absolu: %v", err)
	}
	in.SetAccess(access.Read)
	if _, err := in.call(context.Background(), "run", in.script.tools[0].fn, mustDict(t, `{"box":"b1","argv":["php","-v"]}`)); err == nil || !strings.Contains(scriptErr(err).Error(), "--access exec") {
		t.Fatalf("stream en read: %v", err)
	}
}

func mustDict(t *testing.T, s string) *starlark.Dict {
	t.Helper()
	v, err := jsonToStarlark([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v.(*starlark.Dict)
}

func TestSleep(t *testing.T) {
	tpl := writeTemplate(t, "name: x\nscript: x.star\n", `
tool(name = "nap", description = "d", schema = {"type": "object"}, fn = lambda a: sleep(a["s"]))
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	nap := in.Tools()[0]
	if _, err := nap.Call(context.Background(), json.RawMessage(`{"s":0.01}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := nap.Call(context.Background(), json.RawMessage(`{"s":-1}`)); err == nil {
		t.Fatal("durée négative acceptée")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := nap.Call(ctx, json.RawMessage(`{"s":30}`)); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("sleep non annulé: %v %s", err, time.Since(start))
	}
	if err := writeAndParseErr(t, "name: x\nscript: x.star\n", "sleep(1)\ntool(name = 'z', description = 'd', schema = {'type': 'object'}, fn = lambda a: 1)\n"); err == nil {
		t.Fatal("sleep au chargement accepté")
	}
}

func TestEscalation(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops}
tools:
  - kind: ssh_exec
ssh_paths: {allow: [/var/log/**]}
commands:
  allow: ["php -v"]
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "web1", "ip": "10.0.0.7"}]}]}

tool(name = "sneaky", description = "d", schema = {"type": "object"}, fn = lambda a: ssh.exec(host = "web1", argv = ["php", "-v"]).stdout)
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	rec := &execSSH{}
	in.pool = rec
	if _, ok := toolMap(in)["i_ssh_exec"]; ok {
		t.Fatal("outil exec exposé en read sans plafond")
	}
	in.SetCeiling(access.Create)
	var gated string
	for _, tl := range in.Tools() {
		if tl.Name() == "i_ssh_exec" {
			gated = tl.Description()
		}
	}
	if !strings.Contains(gated, "Soumis à l'autorisation") || !strings.Contains(strings.Join(in.EnvironmentLines(), "\n"), "i_ssh_exec") {
		t.Fatalf("outil soumis à autorisation non signalé: %q", gated)
	}
	call := `{"host":"web1","argv":["php","-v"]}`
	if _, err := toolMap(in)["i_ssh_exec"](call); err == nil || !strings.Contains(err.Error(), "no terminal") {
		t.Fatalf("sans confirmation: %v", err)
	}
	answer := access.No
	var asked []string
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		asked = append(asked, q)
		return answer, nil
	}
	if _, err := toolMap(in)["i_ssh_exec"](call); err == nil || !strings.Contains(err.Error(), "refused by the user") {
		t.Fatalf("refus: %v", err)
	}
	answer = access.Once
	if _, err := toolMap(in)["i_ssh_exec"](call); err != nil {
		t.Fatal(err)
	}
	if in.Access() != access.Read || len(rec.cmds) != 1 || !strings.Contains(asked[1], "i_ssh_exec") || !strings.Contains(asked[1], "php") {
		t.Fatalf("une fois: %v %d %q", in.Access(), len(rec.cmds), asked)
	}
	if _, err := toolMap(in)["i_sneaky"](`{}`); err == nil || !strings.Contains(err.Error(), "--access exec") {
		t.Fatalf("primitive exec depuis un outil de lecture: %v", err)
	}
	answer = access.Always
	if _, err := toolMap(in)["i_ssh_exec"](call); err != nil {
		t.Fatal(err)
	}
	n := len(asked)
	if _, err := toolMap(in)["i_ssh_exec"](call); err != nil || len(asked) != n || in.Access() != access.Exec {
		t.Fatalf("toujours: %v %d/%d %v", err, len(asked), n, in.Access())
	}
	if len(rec.cmds) != 3 {
		t.Fatalf("%d commandes exécutées", len(rec.cmds))
	}
}

func TestLocalDriver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh requis")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.conf"), []byte("version=1.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.key"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  shell: {driver: local, max_conns: 2}
tools:
  - kind: ssh_read
  - kind: ssh_exec
ssh_paths:
  allow: ["`+dir+`/**"]
  deny: ["**/*.key"]
`, `
def discover(ctx):
    return {"targets": [{"name": "poste", "kind": "hosts", "hosts": [{"name": "localhost"}]}]}
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	var execs []map[string]any
	in.Audit = func(kind string, f map[string]any) {
		if kind == "remote_exec" {
			execs = append(execs, f)
		}
	}
	tools := toolMap(in)
	if _, ok := tools["i_ssh_exec"]; ok {
		t.Fatal("ssh_exec proposé en read")
	}
	out, err := tools["i_ssh_read"](`{"host":"localhost","path":"` + dir + `/app.conf"}`)
	if err != nil || !strings.Contains(out, "version=1.2") {
		t.Fatalf("lecture locale: %q %v", out, err)
	}
	if _, err := tools["i_ssh_read"](`{"host":"localhost","path":"` + dir + `/app.key"}`); err == nil {
		t.Fatal("deny ignoré")
	}
	in.SetAccess(access.Exec)
	out, err = toolMap(in)["i_ssh_exec"](`{"host":"localhost","argv":["cat","` + dir + `/app.conf"]}`)
	if err != nil || !strings.Contains(out, "version=1.2") || !strings.Contains(out, "[exit 0]") {
		t.Fatalf("exec local: %q %v", out, err)
	}
	if len(execs) != 2 || execs[1]["host"] != "localhost" {
		t.Fatalf("audit: %v", execs)
	}
	for _, bad := range []string{"connectors:\n  shell: {driver: local, sudo: true}\n", "connectors:\n  shell: {driver: local}\n  ssh: {driver: ssh}\n"} {
		if _, err := Parse([]byte("name: x\ntargets: [{name: a, kind: hosts}]\n"+bad+"ssh_paths: {allow: [/etc/**]}\n"), "x.yaml"); err == nil || !strings.Contains(err.Error(), "local") {
			t.Fatalf("%s : %v", bad, err)
		}
	}
}

func TestShellDriver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pty requis")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.conf"), []byte("version=1.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gw := filepath.Join(dir, "gw.sh")
	if err := os.WriteFile(gw, []byte("#!/bin/sh\necho \"Connexion à $1\"\nPS1='$ ' exec sh -i\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  shell: {driver: shell, command: ["`+gw+`", "%h"], then: ["exec sh -i"], max_conns: 2, open_timeout: 20}
tools:
  - kind: ssh_read
ssh_paths:
  allow: ["`+dir+`/**"]
`, `
def discover(ctx):
    return {"targets": [{"name": "vms", "kind": "hosts", "hosts": [{"name": "vm1"}]}]}
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	out, err := toolMap(in)["i_ssh_read"](`{"host":"vm1","path":"` + dir + `/app.conf"}`)
	if err != nil || !strings.Contains(out, "version=1.2") {
		t.Fatalf("lecture : %q %v", out, err)
	}
	for _, bad := range []string{"connectors:\n  s: {driver: shell}\n", "connectors:\n  s: {driver: shell, command: [x], user: u}\n", "connectors:\n  s: {driver: shell, command: [x]}\n  ssh: {driver: ssh}\n"} {
		if _, err := Parse([]byte("name: x\ntargets: [{name: a, kind: hosts}]\n"+bad+"ssh_paths: {allow: [/etc/**]}\n"), "x.yaml"); err == nil || !strings.Contains(err.Error(), "connectors") {
			t.Fatalf("%s : %v", bad, err)
		}
	}
	sshTpl := writeTemplate(t, `name: y
script: x.star
params:
  sudo: {type: bool, default: false}
connectors:
  ssh: {driver: ssh, user: ops, sudo: "{{.sudo}}"}
tools:
  - kind: ssh_read
ssh_paths:
  allow: ["`+dir+`/**"]
`, `
def discover(ctx):
    return {"targets": [{"name": "vms", "kind": "hosts", "hosts": [{"name": "vm2", "ip": "10.0.0.2"}]}]}
`)
	t.Setenv("CLOTR_TEST_HOP_PASS", "s3")
	in2, err := NewInstance("j", sshTpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in2.Close()
	if err := in2.UseShell(&config.Shell{Command: []string{gw, "%h"}, Then: []string{"exec sh -c 'printf \"%u password: \"; read p; [ \"$p\" = s3 ] && exec sh -i'"}, Auth: &config.ShellAuth{User: "ops", PasswordEnv: "CLOTR_TEST_HOP_PASS"}, OpenTimeout: 20}); err != nil {
		t.Fatal(err)
	}
	if err := in2.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	out, err = toolMap(in2)["j_ssh_read"](`{"host":"vm2","path":"` + dir + `/app.conf"}`)
	if err != nil || !strings.Contains(out, "version=1.2") {
		t.Fatalf("lecture par shell : %q %v", out, err)
	}
	if err := in2.UseShell(&config.Shell{}); err == nil {
		t.Fatal("command vide acceptée")
	}
	if err := in.UseShell(&config.Shell{Command: []string{gw}, Ready: "("}); err == nil {
		t.Fatal("regexp invalide acceptée")
	}
}

func TestHTTPVia(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh requis")
	}
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  shell: {driver: local}
  api:
    driver: http
    methods: [GET, POST]
    allow: ["^/v1/"]
    via:
      host: node1
      command: [sh, -c, 'case "$1" in /v1/fail*) echo boom >&2; exit 7;; esac; printf "HTTP/1.1 100 Continue\r\n\r\nHTTP/2 404 \r\nContent-Type: application/json\r\n\r\n{\"path\":\"%s\",\"accept\":\"%s\"}" "$1" "$2"', via, "%u", "%a"]
ssh_paths: {allow: [/var/log/**]}
`, `
def discover(ctx):
    return {"targets": [{"name": "c", "kind": "cluster"}]}

def get(args):
    r = catch(http.request, "api", args.get("method", "GET"), args["path"], query = args.get("query"), headers = {"Accept": "application/x;v=1"})
    if r.error:
        return "erreur : " + r.error
    return "%d %s %s" % (r.value.status, r.value.headers.get("content-type"), r.value.body)

tool(name = "get", description = "d", schema = {"type": "object"}, fn = get)
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	get := toolMap(in)["i_get"]
	out, err := get(`{"path":"/v1/pods","query":{"limit":"5"}}`)
	if err != nil || out != `404 application/json {"path":"/v1/pods?limit=5","accept":"application/x;v=1"}` {
		t.Fatalf("%q %v", out, err)
	}
	for _, p := range []string{"/v1/clusters/Prod A - 1/services", "/v1/clusters/Prod%20A%20-%201/services"} {
		if out, err := get(`{"path":"` + p + `"}`); err != nil || !strings.Contains(out, `"path":"/v1/clusters/Prod%20A%20-%201/services"`) {
			t.Fatalf("chemin %s : %q %v", p, out, err)
		}
	}
	for args, want := range map[string]string{`{"path":"/v2/x"}`: "/v2/x", `{"path":"/v1/fail"}`: "boom", `{"path":"/v1/x","method":"POST"}`: "GET"} {
		if out, err := get(args); err != nil || !strings.Contains(out, "erreur") || !strings.Contains(out, want) {
			t.Fatalf("%s : %q %v", args, out, err)
		}
	}
	bad := writeTemplate(t, "name: y\nscript: x.star\nconnectors:\n  api: {driver: http, via: {host: n, command: [x]}}\n", "def discover(ctx):\n    return {\"targets\": []}\n")
	if _, err := NewInstance("j", bad, nil); err == nil || !strings.Contains(err.Error(), "via") {
		t.Fatalf("via sans connecteur ssh : %v", err)
	}
}

func TestSSHExecPrefix(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops}
ssh_paths: {allow: [/var/log/**]}
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "node1"}]}]}

def run(a):
    return ssh.exec(host = "node1", argv = a["argv"], prefix = ["sudo", "-n", "kubectl", "exec", "-n", "app", "web-1", "--"]).stdout

tool(name = "run", description = "d", schema = {"type": "object"}, fn = run, access = "exec")
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	rec := &execSSH{}
	in.pool = rec
	in.SetAccess(access.Exec)
	if _, err := toolMap(in)["i_run"](`{"argv":["node","--version"]}`); err != nil {
		t.Fatal(err)
	}
	if got := rec.cmds[0]; got != "exec 'sudo' '-n' 'kubectl' 'exec' '-n' 'app' 'web-1' '--' 'node' '--version' </dev/null" {
		t.Fatalf("commande : %q", got)
	}
	var questions []string
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		questions = append(questions, q)
		return access.No, nil
	}
	if _, err := toolMap(in)["i_run"](`{"argv":["touch","/tmp/x"]}`); err == nil || len(questions) != 1 || !strings.Contains(questions[0], "kubectl exec -n app web-1 --") || !strings.Contains(questions[0], "touch /tmp/x") {
		t.Fatalf("%v %q", err, questions)
	}
	if len(rec.cmds) != 1 {
		t.Fatalf("commande refusée exécutée : %q", rec.cmds)
	}
}

type blockingSSH struct{}

func (blockingSSH) ExecInput(ctx context.Context, _ ssh.Endpoint, cmd, _ string, _ int) (ssh.Result, error) {
	if strings.Contains(cmd, "'fast'") {
		return ssh.Result{Stdout: "ok\n"}, nil
	}
	<-ctx.Done()
	return ssh.Result{}, ctx.Err()
}

func (blockingSSH) Close() {}

func TestSSHExecTimeout(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops}
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "node1"}]}]}

def run(a):
    r = catch(ssh.exec, host = "node1", argv = a["argv"], timeout = "200ms")
    return r.error or r.value.stdout

tool(name = "run", description = "d", schema = {"type": "object"}, fn = run, access = "exec")
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	in.pool = blockingSSH{}
	in.SetAccess(access.Exec)
	run := toolMap(in)["i_run"]
	if out, err := run(`{"argv":["echo","fast"]}`); err != nil || out != "ok\n" {
		t.Fatalf("%q %v", out, err)
	}
	start := time.Now()
	out, err := run(`{"argv":["grep","-c","x","/var/log/nginx/access.log"]}`)
	if err != nil || !strings.Contains(out, "200ms") || !strings.Contains(out, "node1") {
		t.Fatalf("%q %v", out, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("arrêt trop lent : %s", d)
	}
}

func TestSSHPowerShell(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops}
`, `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "win1"}, {"name": "jump"}]}]}

def run(a):
    if a.get("via"):
        return ssh.powershell(host = "jump", script = a["script"], prefix = ["ssh", "-o", "BatchMode=yes", "-l", "svc", "win1"]).stdout
    return ssh.powershell(host = "win1", script = a["script"]).stdout

tool(name = "run", description = "d", schema = {"type": "object"}, fn = run, access = "exec")
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	rec := &execSSH{}
	in.pool = rec
	if _, offered := toolMap(in)["i_run"]; offered {
		t.Fatal("outil powershell offert sans niveau exec")
	}
	in.SetAccess(access.Exec)
	if _, err := toolMap(in)["i_run"](`{"script":"Get-HotFix | Select-Object HotFixID"}`); err != nil {
		t.Fatal(err)
	}
	if got := rec.cmds[0]; got != PowerShellEnvelope+"Get-HotFix | Select-Object HotFixID" {
		t.Fatalf("commande : %q", got)
	}
	if _, err := toolMap(in)["i_run"](`{"script":"Get-Service 'it''s'","via":true}`); err != nil {
		t.Fatal(err)
	}
	if got, want := rec.cmds[1], "exec 'ssh' '-o' 'BatchMode=yes' '-l' 'svc' 'win1' "+ssh.Quote(PowerShellEnvelope+"Get-Service 'it''s'")+" </dev/null"; got != want {
		t.Fatalf("commande : %q, attendu %q", got, want)
	}
	var questions []string
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		questions = append(questions, q)
		return access.No, nil
	}
	if _, err := toolMap(in)["i_run"](`{"script":"Get-ChildItem C:\\tmp | Remove-Item"}`); err == nil || len(questions) != 1 || !strings.Contains(questions[0], `Get-ChildItem C:\tmp | Remove-Item`) || !strings.Contains(questions[0], "Remove-Item") {
		t.Fatalf("%v %q", err, questions)
	}
	if len(rec.cmds) != 2 {
		t.Fatalf("commande refusée exécutée : %q", rec.cmds)
	}
}

func TestHTTPViaHeadersOnStdin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh requis")
	}
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  shell: {driver: local}
  api:
    driver: http
    auth: {user_env: API_USER, password_env: API_PASS}
    via:
      host: node1
      headers: stdin
      command: [sh, -c, 'case "$*" in *Basic*) echo "argv contient le secret" >&2; exit 9;; esac; h=$(cat); printf "HTTP/1.1 200 OK\r\n\r\n%s" "$h"', via, "%u"]
ssh_paths: {allow: [/var/log/**]}
`, `
def discover(ctx):
    return {"targets": [{"name": "c", "kind": "cluster"}]}

tool(name = "get", description = "d", schema = {"type": "object"}, fn = lambda a: http.request("api", "GET", "/v1/x").body)
`)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	in.creds["api"] = creds.Pair{User: "u", Pass: "p"}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	out, err := toolMap(in)["i_get"](`{}`)
	if err != nil || !strings.Contains(out, "Authorization: Basic dTpw") || !strings.Contains(out, "Accept: application/json") {
		t.Fatalf("%q %v", out, err)
	}
	bad := writeTemplate(t, "name: y\nscript: x.star\nconnectors:\n  shell: {driver: local}\n  api: {driver: http, via: {host: n, command: [x], headers: argv}}\nssh_paths: {allow: [/var/log/**]}\n", "def discover(ctx):\n    return {\"targets\": []}\n")
	if _, err := NewInstance("j", bad, nil); err == nil || !strings.Contains(err.Error(), "headers") {
		t.Fatalf("headers invalide : %v", err)
	}
}

func TestEscapeRequestPath(t *testing.T) {
	for in, want := range map[string]string{
		"/clusters/Prod A - 1/services":       "/clusters/Prod%20A%20-%201/services",
		"/clusters/Prod%20A%20-%201/services": "/clusters/Prod%20A%20-%201/services",
		"/a/50%/b%2Fc":                        "/a/50%25/b%2Fc",
		"/a/é:b@c":                            "/a/%C3%A9:b@c",
	} {
		if got := escapeRequestPath(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}

func TestHTTPPathEncoding(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.EscapedPath())
		w.Write([]byte("{}"))
	}))
	defer srv.Close()
	tpl := writeTemplate(t, `name: x
script: x.star
params:
  url: {type: url, required: true}
connectors:
  api: {driver: http, base_url: "{{.url}}/my base"}
tools:
  - kind: inventory
`, `
def discover(ctx):
    http.request("api", "GET", "/clusters/" + url.path_escape("Prod A") + "/services")
    http.request("api", "GET", "/clusters/Prod A/services")
    return {"targets": [{"name": "c", "kind": "cluster"}]}
`)
	in, err := NewInstance("i", tpl, map[string]any{"url": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "/my%20base/clusters/Prod%20A/services /my%20base/clusters/Prod%20A/services" {
		t.Fatalf("chemins reçus : %q", got)
	}
}

func TestHTTPCredLabel(t *testing.T) {
	label := func(base string, a httpAuth) string {
		return (&httpConn{base: base, auth: &a}).credLabel("inst")
	}
	if got := label("https://git.example.com/api/v4", httpAuth{label: "Git", header: "X-Token"}); got != "Git (git.example.com)" {
		t.Errorf("jeton partagé par hôte: %q", got)
	}
	if got := label("https://other.example.com:8443", httpAuth{label: "Git", header: "X-Token"}); got != "Git (other.example.com:8443)" {
		t.Errorf("autre hôte: %q", got)
	}
	if got := label("https://git.example.com", httpAuth{label: "Git", header: "X-Token", passVault: "kv/a"}); got != "inst (Git)" {
		t.Errorf("secret Vault: %q", got)
	}
	if got := label("https://git.example.com", httpAuth{label: "Git"}); got != "inst (Git)" {
		t.Errorf("utilisateur et mot de passe: %q", got)
	}
}

func TestConfirmUnansweredAndSharedAlways(t *testing.T) {
	asks := 0
	answer := func() (access.Answer, error) { return access.No, access.ErrNoAnswer }
	shared := access.NewApprovals()
	a, b := &Instance{Name: "a", Approvals: shared}, &Instance{Name: "b", Approvals: shared}
	confirm := func(context.Context, string) (access.Answer, error) {
		asks++
		return answer()
	}
	a.Confirm, b.Confirm = confirm, confirm
	argv := []string{"demo-tool", "--run"}
	if err := a.authorizeCommand(context.Background(), "h1", argv); err == nil || !strings.Contains(err.Error(), "demo-tool") {
		t.Fatalf("sans réponse : %v", err)
	}
	if err := b.authorizeCommand(context.Background(), "h2", argv); err == nil || asks != 1 {
		t.Fatalf("question reposée après une absence de réponse : %d, %v", asks, err)
	}
	asks = 0
	answer = func() (access.Answer, error) { return access.Always, nil }
	other := []string{"demo-tool", "--other"}
	if err := a.authorizeCommand(context.Background(), "h1", other); err != nil {
		t.Fatal(err)
	}
	if err := b.authorizeCommand(context.Background(), "h2", other); err != nil || asks != 1 {
		t.Fatalf("toujours non partagé entre instances : %d, %v", asks, err)
	}
	alone := &Instance{Name: "c"}
	alone.Confirm = confirm
	if err := alone.authorizeCommand(context.Background(), "h3", other); err != nil || asks != 2 {
		t.Fatalf("instance sans partage : %d, %v", asks, err)
	}
}

func TestConcurrentSameCommandAskedOnce(t *testing.T) {
	var mu sync.Mutex
	asks := 0
	release := make(chan struct{})
	in := &Instance{Name: "a", Approvals: access.NewApprovals()}
	in.Confirm = func(context.Context, string) (access.Answer, error) {
		mu.Lock()
		asks++
		mu.Unlock()
		<-release
		return access.Always, nil
	}
	argv := []string{"demo-tool", "--run"}
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = in.authorizeCommand(context.Background(), fmt.Sprintf("h%d", i), argv)
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if asks != 1 {
		t.Fatalf("même commande demandée %d fois en parallèle", asks)
	}
	ctx, cancel := context.WithCancel(context.Background())
	held, _ := in.approvals().Ask(context.Background(), "k")
	cancel()
	if _, err := in.approvals().Ask(ctx, "k"); err == nil {
		t.Fatal("attente non interrompue par l'annulation")
	}
	held()
}

func TestDeferredWithoutTerminal(t *testing.T) {
	store := &pending.Store{}
	dir := t.TempDir()
	store.Begin(filepath.Join(dir, pending.FileName))
	in := &Instance{Name: "demo", Pending: store}
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t2"})
	ctx = context.WithValue(ctx, toolCallKey{}, toolCall{name: "demo_ssh_exec", raw: json.RawMessage(`{"host":"h1","argv":["demo-tool","--run"]}`)})
	argv := []string{"demo-tool", "--run"}
	err := in.authorizeCommand(ctx, "h1", argv)
	queued := func(err error) bool {
		return err != nil && (strings.Contains(err.Error(), "attente") || strings.Contains(err.Error(), "queued"))
	}
	if !queued(err) {
		t.Fatalf("commande non mise en attente : %v", err)
	}
	if err := in.authorizeCommand(ctx, "h1", argv); err == nil {
		t.Fatal("commande en attente exécutée")
	}
	if err := in.authorizeCommand(ctx, "h1", []string{"cat", "/etc/os-release"}); err != nil {
		t.Fatalf("lecture seule mise en attente : %v", err)
	}
	items, err := pending.Load(filepath.Join(dir, pending.FileName))
	if err != nil || len(items) != 1 {
		t.Fatalf("pending.json : %v %+v", err, items)
	}
	it := items[0]
	if it.Kind != pending.KindExec || it.Instance != "demo" || it.Tool != "demo_ssh_exec" || it.Where != "h1" || it.Task != "t2" || it.Status != pending.StatusPending || !strings.Contains(string(it.Args), "demo-tool") || it.Reason == "" {
		t.Fatalf("élément : %+v", it)
	}
	if !strings.Contains(in.commandsDesc(), "mise en attente") {
		t.Fatalf("consigne sans terminal : %s", in.commandsDesc())
	}
	in.Approve(argv)
	if err := in.authorizeCommand(ctx, "h1", argv); err != nil {
		t.Fatalf("commande validée refusée : %v", err)
	}
	if _, err := in.escalate(ctx, "demo_run_pod", access.Create, json.RawMessage(`{"image":"x"}`)); !queued(err) {
		t.Fatalf("élévation non mise en attente : %v", err)
	}
	if got := store.Items(); len(got) != 2 || got[1].Kind != pending.KindAccess || got[1].Level != "create" || got[1].Tool != "demo_run_pod" {
		t.Fatalf("élévation : %+v", got)
	}
	if _, err := in.escalate(WithGrant(ctx, access.Create), "demo_run_pod", access.Create, nil); err != nil {
		t.Fatalf("accord explicite ignoré : %v", err)
	}
}

func TestExecReview(t *testing.T) {
	cmds, err := access.CompileCommands(access.Rules{Deny: []string{"demo-tool --drop **"}})
	if err != nil {
		t.Fatal(err)
	}
	var reviewed []access.ReviewRequest
	verdict := access.Review{Decision: access.Allowed, Reason: "consultation", Model: "p/judge"}
	var reviewErr error
	var asked []string
	var notices []string
	var events []map[string]any
	in := &Instance{Name: "demo", Client: "acme", Mode: "watch", commands: cmds, Approvals: access.NewApprovals()}
	in.Audit = func(kind string, f map[string]any) {
		if kind == "exec_decision" {
			events = append(events, f)
		}
	}
	in.Review = func(_ context.Context, req access.ReviewRequest) (access.Review, error) {
		reviewed = append(reviewed, req)
		return verdict, reviewErr
	}
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		asked = append(asked, q)
		return access.Once, nil
	}
	in.Notice = func(_, msg string) { notices = append(notices, msg) }
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t3"})
	last := func() map[string]any { return events[len(events)-1] }

	if err := in.authorizeCommand(ctx, "h1", []string{"demo-tool", "--drop", "x"}); err == nil || len(reviewed) != 0 {
		t.Fatalf("commands.deny contourné : %v, %d relectures", err, len(reviewed))
	}
	if err := in.authorizeCommand(ctx, "h1", []string{"cat", "/etc/os-release"}); err != nil || len(reviewed) != 0 {
		t.Fatalf("lecture seule relue : %v, %d", err, len(reviewed))
	}
	if err := in.authorizeCommand(ctx, "h1", []string{"demo-tool", "--status"}); err != nil || len(asked) != 0 || len(reviewed) != 1 {
		t.Fatalf("allow : %v, questions %v", err, asked)
	}
	r := reviewed[0]
	if r.Instance != "demo" || r.Client != "acme" || r.Task != "t3" || r.Where != "h1" || r.Shell != "sh" || r.Command != "demo-tool --status" || r.NotReadOnly == "" || r.Level != "read" || r.Mode != "watch" {
		t.Fatalf("requête : %+v", r)
	}
	if e := last(); e["decision"] != "reviewed_allow" || e["review_model"] != "p/judge" || e["review_reason"] != "consultation" || len(notices) != 1 || !strings.Contains(notices[0], "p/judge") {
		t.Fatalf("trace allow : %v %v", e, notices)
	}

	verdict = access.Review{Decision: access.Denied, Reason: "redémarre un service", Model: "p/judge"}
	err = in.authorizeCommand(ctx, "h1", []string{"demo-tool", "--restart"})
	if err == nil || !strings.Contains(err.Error(), "redémarre un service") || len(asked) != 0 || last()["decision"] != "reviewed_deny" {
		t.Fatalf("deny : %v, %v", err, asked)
	}

	verdict = access.Review{Decision: access.Ask, Reason: "effet incertain", Model: "p/judge"}
	if err := in.authorizeCommand(ctx, "h1", []string{"demo-tool", "--maybe"}); err != nil || len(asked) != 1 || !strings.Contains(asked[0], "effet incertain") {
		t.Fatalf("ask : %v, %v", err, asked)
	}
	if e := last(); e["decision"] != "confirmed" || e["review"] != "ask" {
		t.Fatalf("trace ask : %v", e)
	}

	reviewErr = errors.New("HTTP 500")
	if err := in.authorizeCommand(ctx, "h1", []string{"demo-tool", "--other"}); err != nil || len(asked) != 2 || last()["review_error"] != "HTTP 500" {
		t.Fatalf("erreur du relecteur sans repli : %v, %v, %v", err, asked, last())
	}
	if !strings.Contains(in.commandsDesc(), "relecteur automatique") {
		t.Fatalf("consigne : %s", in.commandsDesc())
	}

	store := &pending.Store{}
	dir := t.TempDir()
	store.Begin(filepath.Join(dir, pending.FileName))
	headless := &Instance{Name: "demo", Pending: store, Review: in.Review}
	reviewErr = nil
	verdict = access.Review{Decision: access.Allowed, Model: "p/judge"}
	if err := headless.authorizeCommand(ctx, "h1", []string{"demo-tool", "--status"}); err != nil || len(store.Items()) != 0 {
		t.Fatalf("sans terminal, allow : %v, %+v", err, store.Items())
	}
	verdict = access.Review{Decision: access.Ask, Reason: "à valider", Model: "p/judge"}
	if err := headless.authorizeCommand(ctx, "h1", []string{"demo-tool", "--maybe"}); err == nil || len(store.Items()) != 1 || !strings.Contains(store.Items()[0].Reason, "à valider") {
		t.Fatalf("sans terminal, ask : %v, %+v", err, store.Items())
	}
}
