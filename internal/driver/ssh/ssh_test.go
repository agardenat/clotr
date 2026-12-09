package ssh

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/agardenat/clotr/internal/testutil"
)

func testRules(t *testing.T) *Rules {
	r, err := CompileRules(PathRules{
		Allow: []string{"/var/log/**", "/etc/*/conf/**", "/var/run/agent/process/**"},
		Deny:  []string{"**/*.keytab", "**/creds.localjceks", "**/*password*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRules(t *testing.T) {
	r := testRules(t)
	ok := []string{"/var/log/app/server.log", "/var/log/app", "/etc/app/conf/app-site.xml", "/var/run/agent/process/123-app-SERVER/app-site.xml", "/var/log//app/./x.log"}
	for _, p := range ok {
		if _, err := r.Check(p); err != nil {
			t.Errorf("%s refusé: %v", p, err)
		}
	}
	ko := []string{"/etc/shadow", "/var/log/../../etc/shadow", "var/log/x", "/var/run/agent/process/1-app-SERVER/app.keytab", "/var/run/agent/process/1-x/creds.localjceks", "/etc/app/conf/password.txt", "/etc/app/conf2/x", "/var/log/x\n/etc/shadow", "/var/log"}
	for _, p := range ko {
		if _, err := r.Check(p); err == nil {
			t.Errorf("%q accepté", p)
		}
	}
	if got := strings.Join(r.ExcludeGlobs(), ","); got != "*.keytab,creds.localjceks,*password*" {
		t.Errorf("excludes: %s", got)
	}
}

func TestQuoteAndBuilders(t *testing.T) {
	if q := Quote(`a'b; rm -rf / $(id)`); q != `'a'"'"'b; rm -rf / $(id)'` {
		t.Fatalf("quote: %s", q)
	}
	b := Builder{Sudo: true}
	cases := map[string]string{
		b.Tail("/var/log/x.log", 50):                                                   `sudo -n tail -n 50 -- '/var/log/x.log'`,
		b.Read("/etc/app/conf/a", 0, 0, 100):                                           `sudo -n head -c 100 -- '/etc/app/conf/a'`,
		b.Read("/etc/app/conf/a", 10, 20, 100):                                         `sudo -n sed -n '10,20p' -- '/etc/app/conf/a' | head -c 100`,
		b.Grep("/var/log", "ERROR|$(reboot)", true, true, 5, []string{"*.keytab"}, 10): `sudo -n grep -n -E -I -m 5 -i -r --exclude='*.keytab' -e 'ERROR|$(reboot)' -- '/var/log' | head -c 10`,
		b.GrepCount("/var/log/a.log", "PREAUTH", false, false, nil, 10):                `sudo -n test -d '/var/log/a.log' 2>/dev/null; if [ $? -eq 0 ]; then echo '/var/log/a.log: is a directory, pass recursive or target a file' >&2; (exit 2); else sudo -n grep -c -E -I -e 'PREAUTH' -- '/var/log/a.log' | head -c 10; fi`,
		b.GrepCount("/var/log", "x'y", true, true, []string{"*.keytab"}, 10):           `sudo -n grep -c -E -I -i -r --exclude='*.keytab' -e 'x'"'"'y' -- '/var/log' | grep -v ':0$' | head -c 10`,
		Builder{}.Tail("/var/log/x", 1):                                                `tail -n 1 -- '/var/log/x'`,
		b.Tail("/var/log/x.log.gz", 5):                                                 `sudo -n gzip -t -- '/var/log/x.log.gz' && sudo -n gzip -cd -- '/var/log/x.log.gz' | tail -n 5`,
		b.GrepCount("/var/log/a.gz", "E", false, false, nil, 10):                       `sudo -n gzip -t -- '/var/log/a.gz' && sudo -n gzip -cd -- '/var/log/a.gz' | grep -c -E -I -e 'E' | head -c 10`,
		b.Grep("/var/log/a.gz", "E", false, true, 5, nil, 10):                          `sudo -n grep -n -E -I -m 5 -r -e 'E' -- '/var/log/a.gz' | head -c 10`,
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("commande:\n%s\nattendu:\n%s", got, want)
		}
	}
}

func TestCompressedCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh requis")
	}
	if _, err := exec.LookPath("gzip"); err != nil {
		t.Skip("gzip absent")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "app.log.gz")
	if out, err := exec.Command("sh", "-c", "printf '2026-10-13 10:00:00 ERROR a\\n2026-10-13 10:00:01 INFO b\\n2026-10-13 10:00:02 ERROR c\\n' | gzip > "+Quote(f)).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	bad := filepath.Join(dir, "bad.log.gz")
	if err := os.WriteFile(bad, []byte("texte\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(c string) (string, error) {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		return string(out), err
	}
	b := Builder{}
	cases := map[string]string{
		b.Read(f, 0, 0, 1000):                          "2026-10-13 10:00:00 ERROR a\n2026-10-13 10:00:01 INFO b\n2026-10-13 10:00:02 ERROR c\n",
		b.Read(f, 2, 2, 1000):                          "2026-10-13 10:00:01 INFO b\n",
		b.Tail(f, 1):                                   "2026-10-13 10:00:02 ERROR c\n",
		b.TailFiltered(f, "ERROR", 1):                  "2026-10-13 10:00:02 ERROR c\n",
		b.Grep(f, "ERROR", false, false, 5, nil, 1000): "1:2026-10-13 10:00:00 ERROR a\n3:2026-10-13 10:00:02 ERROR c\n",
		b.GrepCount(f, "ERROR", false, false, nil, 10): "2\n",
	}
	for c, want := range cases {
		if got, err := run(c); err != nil || got != want {
			t.Errorf("%s\n=> %q, %v ; attendu %q", c, got, err, want)
		}
	}
	got, err := run(b.StatTail(f, 30))
	if head, body, _ := strings.Cut(got, "\n"); err != nil || !strings.HasPrefix(head, "83 ") || body != "b\n2026-10-13 10:00:02 ERROR c\n" {
		t.Errorf("stat_tail: %q, %v", got, err)
	}
	for name, c := range map[string]string{"count": b.GrepCount(dir, "ERROR", false, false, nil, 10), "grep": b.Grep(dir, "ERROR", false, false, 5, nil, 1000)} {
		got, err := run(c)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(got, "is a directory") {
			t.Errorf("%s sur un répertoire: %q, %v", name, got, err)
		}
	}
	if got, err := run(b.GrepCount(bad, "ERROR", false, false, nil, 10)); err == nil || !strings.Contains(got, "not in gzip format") {
		t.Errorf("fichier non compressé: %q, %v", got, err)
	}
}

func TestRedact(t *testing.T) {
	in := "db.password=s3cr3t\nfoo=bar\n<property><name>javax.jdo.option.ConnectionPassword</name>\n<value>hunter2</value></property>\ntoken: abc123"
	out := Redact(in)
	for _, leak := range []string{"s3cr3t", "hunter2", "abc123"} {
		if strings.Contains(out, leak) {
			t.Errorf("fuite %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "foo=bar") {
		t.Errorf("valeur non sensible masquée:\n%s", out)
	}
}

func TestPoolExecAndKnownHosts(t *testing.T) {
	dir := t.TempDir()
	client, clientPEM := testutil.NewSSHKey(t)
	keyPath := filepath.Join(dir, "id")
	os.WriteFile(keyPath, clientPEM, 0o600)
	host1, _ := testutil.NewSSHKey(t)
	srv := testutil.StartSSHServer(t, client.PublicKey(), host1, func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "grep") {
			return "", 1
		}
		return "hello\n", 0
	})
	h, p, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(p)
	kh := filepath.Join(dir, "known_hosts")
	pool, err := NewPool(Options{KnownHosts: kh, HostKey: AcceptNew})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ep := Endpoint{Host: h, Port: port, User: "admin", KeyPath: keyPath}
	res, err := pool.Exec(context.Background(), ep, "tail -n 1 -- '/var/log/x'", 3)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "hel" || !res.Truncated || res.Exit != 0 {
		t.Fatalf("résultat: %+v", res)
	}
	res, err = pool.Exec(context.Background(), ep, "grep x", 100)
	if err != nil || res.Exit != 1 {
		t.Fatalf("exit 1 attendu: %+v %v", res, err)
	}
	data, _ := os.ReadFile(kh)
	if !strings.Contains(string(data), "ssh-ed25519") {
		t.Fatalf("known_hosts non alimenté: %q", data)
	}

	host2, _ := testutil.NewSSHKey(t)
	srv2 := testutil.StartSSHServer(t, client.PublicKey(), host2, func(string) (string, int) { return "", 0 })
	_, p2, _ := net.SplitHostPort(srv2.Addr)
	port2, _ := strconv.Atoi(p2)
	os.WriteFile(kh, []byte(strings.Replace(string(data), "]:"+p, "]:"+p2, 1)), 0o600)
	pool2, _ := NewPool(Options{KnownHosts: kh, HostKey: AcceptNew})
	defer pool2.Close()
	if _, err := pool2.Exec(context.Background(), Endpoint{Host: h, Port: port2, User: "admin", KeyPath: keyPath}, "true", 10); err == nil || !strings.Contains(err.Error(), "differs from the one recorded") {
		t.Fatalf("clé d'hôte changée acceptée: %v", err)
	}
	ep2 := Endpoint{Host: h, Port: port2, User: "admin", KeyPath: keyPath}
	withPassword := ep2
	withPassword.Password = func(context.Context) (string, error) { return "x", nil }
	other := "[other.example]:22 " + strings.Fields(string(data))[1] + " " + strings.Fields(string(data))[2] + "\n"
	os.WriteFile(kh, []byte(other+strings.Replace(string(data), "]:"+p, "]:"+p2, 1)), 0o600)
	before, _ := os.ReadFile(kh)
	_, wrongKey := testutil.NewSSHKey(t)
	wrong := withPassword
	wrong.KeyPath = filepath.Join(dir, "wrong")
	os.WriteFile(wrong.KeyPath, wrongKey, 0o600)
	sent := false
	wrong.Password = func(context.Context) (string, error) { sent = true; return "x", nil }
	pw, _ := NewPool(Options{KnownHosts: kh, HostKey: AcceptChanged})
	defer pw.Close()
	if _, err := pw.Exec(context.Background(), wrong, "true", 10); err == nil || !strings.Contains(err.Error(), "no password sent") || sent {
		t.Fatalf("clé changée acceptée sans authentification par clé: %v (mot de passe envoyé: %v)", err, sent)
	}
	if now, _ := os.ReadFile(kh); string(now) != string(before) {
		t.Fatalf("known_hosts modifié sans authentification par clé:\n%s", now)
	}
	var replaced []string
	changed, _ := NewPool(Options{KnownHosts: kh, HostKey: AcceptChanged, OnReplace: func(host, old, new string) { replaced = append(replaced, host, old, new) }})
	defer changed.Close()
	if _, err := changed.Exec(context.Background(), withPassword, "true", 10); err != nil {
		t.Fatalf("clé changée refusée en accept-changed avec un mot de passe de secours: %v", err)
	}
	after, _ := os.ReadFile(kh)
	lines := strings.Split(strings.TrimSpace(string(after)), "\n")
	if len(replaced) != 3 || replaced[1] != gossh.FingerprintSHA256(host1.PublicKey()) || replaced[2] != gossh.FingerprintSHA256(host2.PublicKey()) || len(lines) != 2 || lines[0] != strings.TrimSpace(other) || !strings.Contains(lines[1], "]:"+p2) {
		t.Fatalf("remplacement: %v\n%s", replaced, after)
	}
	again, _ := NewPool(Options{KnownHosts: kh, HostKey: AcceptNew})
	defer again.Close()
	if _, err := again.Exec(context.Background(), ep2, "true", 10); err != nil {
		t.Fatalf("nouvelle clé non retenue: %v", err)
	}
	strict, _ := NewPool(Options{KnownHosts: filepath.Join(dir, "empty"), HostKey: Strict})
	defer strict.Close()
	if _, err := strict.Exec(context.Background(), ep, "true", 10); err == nil {
		t.Fatal("hôte inconnu accepté en strict")
	}
}

func TestPoolRetriesMissingExitStatus(t *testing.T) {
	saved := missingExitRetries
	missingExitRetries = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { missingExitRetries = saved }()
	dir := t.TempDir()
	client, clientPEM := testutil.NewSSHKey(t)
	keyPath := filepath.Join(dir, "id")
	os.WriteFile(keyPath, clientPEM, 0o600)
	hostKey, _ := testutil.NewSSHKey(t)
	var mu sync.Mutex
	calls := map[string]int{}
	srv := testutil.StartSSHServer(t, client.PublicKey(), hostKey, func(cmd string) (string, int) {
		mu.Lock()
		defer mu.Unlock()
		calls[cmd]++
		if cmd == "always" || calls[cmd] == 1 {
			return "", -1
		}
		return "ok\n", 0
	})
	h, p, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(p)
	pool, _ := NewPool(Options{KnownHosts: filepath.Join(dir, "kh"), HostKey: AcceptNew})
	defer pool.Close()
	ep := Endpoint{Host: h, Port: port, User: "admin", KeyPath: keyPath}
	res, err := pool.Exec(context.Background(), ep, "once", 100)
	if err != nil || res.Stdout != "ok\n" || calls["once"] != 2 {
		t.Fatalf("relance attendue: %+v %v (%d appels)", res, err, calls["once"])
	}
	var me *gossh.ExitMissingError
	if _, err := pool.Exec(context.Background(), ep, "always", 100); !errors.As(err, &me) || calls["always"] != 3 {
		t.Fatalf("erreur après relances attendue: %v (%d appels)", err, calls["always"])
	}
}

func TestPoolPasswordFallbackAndStdin(t *testing.T) {
	dir := t.TempDir()
	_, refusedPEM := testutil.NewSSHKey(t)
	keyPath := filepath.Join(dir, "id")
	os.WriteFile(keyPath, refusedPEM, 0o600)
	other, _ := testutil.NewSSHKey(t)
	hostKey, _ := testutil.NewSSHKey(t)
	srv := testutil.StartSSHServerConfig(t, testutil.SSHServerConfig{ClientKey: other.PublicKey(), Password: "s3cret", HostKey: hostKey, Reply: func(cmd, stdin string) (string, int) {
		return "stdin=" + stdin, 0
	}})
	h, p, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(p)
	pool, _ := NewPool(Options{KnownHosts: filepath.Join(dir, "kh"), HostKey: AcceptNew})
	defer pool.Close()
	asked := 0
	pw := "s3cret"
	ep := Endpoint{Host: h, Port: port, User: "ops", KeyPath: keyPath, Password: func(context.Context) (string, error) {
		asked++
		return pw, nil
	}}
	res, err := pool.ExecInput(context.Background(), ep, "cat", "abc\n", 100)
	if err != nil || res.Stdout != "stdin=abc\n" || asked != 1 {
		t.Fatalf("repli sur mot de passe: %+v %v (%d demandes)", res, err, asked)
	}
	if _, err := pool.Exec(context.Background(), ep, "true", 100); err != nil || asked != 1 {
		t.Fatalf("connexion non réutilisée: %v (%d demandes)", err, asked)
	}
	pool2, _ := NewPool(Options{KnownHosts: filepath.Join(dir, "kh"), HostKey: AcceptNew})
	defer pool2.Close()
	pw = "faux"
	if _, err := pool2.Exec(context.Background(), ep, "true", 100); !errors.Is(err, ErrAuth) {
		t.Fatalf("ErrAuth attendu: %v", err)
	}
	noKey := Endpoint{Host: h, Port: port, User: "ops"}
	if _, err := pool2.Exec(context.Background(), noKey, "true", 100); err == nil || !strings.Contains(err.Error(), "nor password") {
		t.Fatalf("absence de clé et de mot de passe: %v", err)
	}
	noPassword := ep
	noPassword.Password = func(context.Context) (string, error) { return "", errors.New("no terminal") }
	if _, err := pool2.Exec(context.Background(), noPassword, "true", 100); err == nil || !strings.Contains(err.Error(), "refused by the server") || !strings.Contains(err.Error(), keyPath) || !strings.Contains(err.Error(), "no terminal") {
		t.Fatalf("clé refusée sans mot de passe: %v", err)
	}
}

func TestPoolPasswordRetype(t *testing.T) {
	dir := t.TempDir()
	hostKey, _ := testutil.NewSSHKey(t)
	other, _ := testutil.NewSSHKey(t)
	srv := testutil.StartSSHServerConfig(t, testutil.SSHServerConfig{ClientKey: other.PublicKey(), Password: "s3cret", HostKey: hostKey, Reply: func(cmd, stdin string) (string, int) {
		return "ok", 0
	}})
	h, p, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(p)
	pool, _ := NewPool(Options{KnownHosts: filepath.Join(dir, "kh"), HostKey: AcceptNew})
	defer pool.Close()
	typed := []string{"faux", "s3cret"}
	var refused []string
	ep := Endpoint{Host: h, Port: port, User: "ops",
		Password: func(context.Context) (string, error) {
			pw := typed[0]
			typed = typed[1:]
			return pw, nil
		},
		Refused: func(pw string) { refused = append(refused, pw) },
	}
	res, err := pool.Exec(context.Background(), ep, "true", 100)
	if err != nil || res.Stdout != "ok" || len(refused) != 1 || refused[0] != "faux" {
		t.Fatalf("seconde saisie : %+v %v, refusés %v", res, err, refused)
	}
	typed = []string{"a", "b", "c", "d"}
	refused = nil
	pool2, _ := NewPool(Options{KnownHosts: filepath.Join(dir, "kh"), HostKey: AcceptNew})
	defer pool2.Close()
	if _, err := pool2.Exec(context.Background(), ep, "true", 100); !errors.Is(err, ErrAuth) || len(refused) != passwordAttempts-1 || len(typed) != 4-passwordAttempts {
		t.Fatalf("échec après %d saisies attendu : %v, refusés %v, restants %v", passwordAttempts, err, refused, typed)
	}
}

func TestSudoWithPassword(t *testing.T) {
	got := SudoWithPassword(Builder{}.Tail("/var/log/x", 5))
	want := `sudo -S -p '' -- sh -c 'exec </dev/null; tail -n 5 -- '"'"'/var/log/x'"'"''`
	if got != want {
		t.Fatalf("commande:\n%s\nattendu:\n%s", got, want)
	}
	for res, want := range map[Result]bool{
		{Stderr: "sudo: a password is required\n"}:                                       true,
		{Stdout: "sudo: a password is required\n"}:                                       true,
		{Stderr: "grep: x: Permission denied"}:                                           false,
		{Stdout: "Oct 11 host sudo[1]: ops : a password is required ; COMMAND=/bin/x\n"}: false,
	} {
		if SudoNeedsPassword(res) != want {
			t.Errorf("SudoNeedsPassword(%+v) != %v", res, want)
		}
	}
	if !SudoPasswordRejected("Sorry, try again.\nsudo: 1 incorrect password attempt\n") {
		t.Fatal("détection du mot de passe sudo refusé")
	}
}

func TestResolveCommand(t *testing.T) {
	if got := (Builder{Sudo: true}).Resolve("app.example.com", true); got != `getent ahosts 'app.example.com'; echo "--- exit $?"; echo '--- resolv.conf'; grep -E '^(nameserver|search|domain)' /etc/resolv.conf` {
		t.Fatal(got)
	}
	if got := (Builder{}).Resolve("app.example.com", false); strings.Contains(got, "resolv.conf") {
		t.Fatal(got)
	}
}

func TestPoolKeyFromVault(t *testing.T) {
	client, clientPEM := testutil.NewSSHKey(t)
	host, _ := testutil.NewSSHKey(t)
	srv := testutil.StartSSHServer(t, client.PublicKey(), host, func(string) (string, int) { return "ok\n", 0 })
	h, p, _ := net.SplitHostPort(srv.Addr)
	port, _ := strconv.Atoi(p)
	var refs []string
	pool, err := NewPool(Options{KnownHosts: filepath.Join(t.TempDir(), "known_hosts"), HostKey: AcceptNew, ReadVault: func(_ context.Context, ref string) (string, error) {
		refs = append(refs, ref)
		return string(clientPEM), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, cmd := range []string{"true", "id"} {
		if res, err := pool.Exec(context.Background(), Endpoint{Host: h, Port: port, User: "admin", KeyVault: "kv/acme/adm"}, cmd, 10); err != nil || res.Stdout != "ok\n" {
			t.Fatalf("%s: %+v %v", cmd, res, err)
		}
	}
	if _, err := pool.Exec(context.Background(), Endpoint{Host: h, Port: port, User: "admin", KeyVault: "kv/acme/adm", KeyField: "ssh_key"}, "true", 10); err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 || refs[0] != "kv/acme/adm#private_key" || refs[1] != "kv/acme/adm#ssh_key" {
		t.Fatalf("lectures Vault: %q", refs)
	}
	for ref, want := range map[[2]string]string{{"kv/a", ""}: "kv/a#private_key", {"kv/a", "key"}: "kv/a#key", {"kv/a#pem", "key"}: "kv/a#pem"} {
		if got := KeyRef(ref[0], ref[1]); got != want {
			t.Errorf("KeyRef(%q, %q) = %q, attendu %q", ref[0], ref[1], got, want)
		}
	}
	nov, _ := NewPool(Options{KnownHosts: filepath.Join(t.TempDir(), "known_hosts"), HostKey: AcceptNew})
	defer nov.Close()
	if _, err := nov.Exec(context.Background(), Endpoint{Host: h, Port: port, User: "admin", KeyVault: "kv/acme/adm#key"}, "true", 10); err == nil {
		t.Fatal("clé Vault sans lecteur acceptée")
	}
}

func TestDecodeKey(t *testing.T) {
	_, pemKey := testutil.NewSSHKey(t)
	enc := base64.StdEncoding.EncodeToString(pemKey)
	wrapped := enc[:40] + "\n" + enc[40:] + "\n"
	for name, in := range map[string]string{"pem": string(pemKey), "base64": enc, "base64 sur plusieurs lignes": wrapped} {
		if _, err := gossh.ParsePrivateKey(decodeKey(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := string(decodeKey("pas une clé")); got != "pas une clé" {
		t.Fatalf("valeur non clé modifiée: %q", got)
	}
}
