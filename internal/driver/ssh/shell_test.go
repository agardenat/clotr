//go:build !windows

package ssh

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const fakeGateway = `printf 'Avertissement\r\nConnexion à %s\r\nPassword: '; stty -echo; read p; stty echo; echo; [ "$p" = secret ] || { echo refusé; exit 1; }; PS1='[u@h ~]$ ' exec sh -i`

func TestShellExec(t *testing.T) {
	asked := 0
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", strings.Replace(fakeGateway, "%s", "%h", 1)},
		MaxConns:    2,
		OpenTimeout: 20 * time.Second,
		Ask: func(_ context.Context, q string) (string, error) {
			asked++
			if !strings.Contains(q, "vm1") || !strings.Contains(q, "Password:") {
				t.Errorf("question %q", q)
			}
			return "secret", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	ep := Endpoint{Host: "vm1"}
	res, err := s.ExecInput(ctx, ep, Exec([]string{"printf", "%s|%s", "a b", "c'd"}), "", 1024)
	if err != nil || res.Stdout != "a b|c'd" || res.Exit != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = s.ExecInput(ctx, ep, "echo oops >&2; echo out; exit 3", "", 1024)
	if err != nil || res.Exit != 3 || res.Stderr != "oops\n" || res.Stdout != "out\n" {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = s.ExecInput(ctx, ep, "cat", "entrée\n'x'\n", 1024)
	if err != nil || res.Stdout != "entrée\n'x'\n" {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = s.ExecInput(ctx, ep, "seq 1 20000", "", 10)
	if err != nil || res.Stdout != "1\n2\n3\n4\n5\n" || !res.Truncated {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = s.ExecInput(ctx, ep, "test -t 1 && echo tty; printf 'a\\tb\\r\\n'", "", 1024)
	if err != nil || res.Stdout != "a\tb\r\n" {
		t.Fatalf("%q %v", res.Stdout, err)
	}
	res, err = s.ExecInput(ctx, ep, "if then", "", 1024)
	if err != nil || res.Exit == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if asked != 1 {
		t.Fatalf("questions : %d", asked)
	}
	cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err = s.ExecInput(cctx, ep, "sleep 30", "", 1024); err == nil {
		t.Fatal("attendu : contexte expiré")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("annulation trop lente : %s", d)
	}
	res, err = s.ExecInput(ctx, ep, "echo reprise", "", 1024)
	if err != nil || res.Stdout != "reprise\n" || asked != 2 {
		t.Fatalf("%+v %v %d", res, err, asked)
	}
}

func TestShellShortHost(t *testing.T) {
	s, err := NewShell(ShellOptions{Command: []string{"sh", "-c", "echo 'cible %s sur %h'; exit 2"}, OpenTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.ExecInput(context.Background(), Endpoint{Host: "vm9.example.test"}, "true", "", 1024)
	if err == nil || !strings.Contains(err.Error(), "cible vm9 sur vm9.example.test") {
		t.Fatalf("%v", err)
	}
}

func TestShellOpenFailure(t *testing.T) {
	s, err := NewShell(ShellOptions{Command: []string{"sh", "-c", "echo 'cible %h inconnue'; exit 2"}, OpenTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.ExecInput(context.Background(), Endpoint{Host: "vm9"}, "true", "", 1024)
	if err == nil || !strings.Contains(err.Error(), "cible vm9 inconnue") {
		t.Fatalf("%v", err)
	}
	s, _ = NewShell(ShellOptions{Command: []string{"sh", "-c", "echo attente; sleep 30"}, OpenTimeout: time.Second})
	defer s.Close()
	_, err = s.ExecInput(context.Background(), Endpoint{Host: "vm9"}, "true", "", 1024)
	if err == nil || !strings.Contains(err.Error(), "attente") {
		t.Fatalf("%v", err)
	}
}

func TestShellThen(t *testing.T) {
	var questions []string
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", "PS1='[u@jump ~]$ ' exec sh -i"},
		Then:        []string{`exec env HOP=%s sh -c 'printf "%h password: "; stty -echo; read p; stty echo; echo; [ "$p" = deux ] || exit 1; PS1="[u@vm ~]$ " exec sh -i'`},
		OpenTimeout: 20 * time.Second,
		Ask: func(_ context.Context, q string) (string, error) {
			questions = append(questions, q)
			return "deux", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err := s.ExecInput(context.Background(), Endpoint{Host: "vm1.example.test"}, "echo $HOP", "", 1024)
	if err != nil || res.Stdout != "vm1\n" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(questions) != 1 || !strings.Contains(questions[0], "vm1.example.test password:") {
		t.Fatalf("%q", questions)
	}
}

func TestShellThenFailure(t *testing.T) {
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", "PS1='[u@jump ~]$ ' exec sh -i"},
		Then:        []string{`exec sh -c 'echo "ssh: Could not resolve hostname %h"; exit 255'`},
		OpenTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.ExecInput(context.Background(), Endpoint{Host: "vm9"}, "echo jump", "", 1024)
	if err == nil || !strings.Contains(err.Error(), "Could not resolve hostname vm9") {
		t.Fatalf("%v", err)
	}
}

func TestShellThenHopFailure(t *testing.T) {
	hop := `exec sh -c 'echo "ssh: connect to host %h port 22: Connection timed out"; printf "user@bastion password: "; read p; echo "Permission denied"; sleep 30'`
	logins, forgot := 0, false
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", "PS1='[u@jump ~]$ ' exec sh -i"},
		Then:        []string{hop},
		OpenTimeout: 10 * time.Second,
		Login: func(context.Context, string) (string, string, error) {
			logins++
			return "ops", "secret", nil
		},
		Forget: func(string, string, string, string) { forgot = true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	start := time.Now()
	_, err = s.ExecInput(context.Background(), Endpoint{Host: "vm9"}, "true", "", 1024)
	if err == nil || !strings.Contains(err.Error(), "ssh: connect to host vm9 port 22: Connection timed out") || strings.Contains(err.Error(), "refus") {
		t.Fatalf("%v", err)
	}
	if logins != 0 || forgot {
		t.Fatalf("mot de passe envoyé après l'échec du rebond : %d appels Login, oubli %v", logins, forgot)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("échec du rebond détecté trop tard : %s", d)
	}
}

func TestShellThenLogin(t *testing.T) {
	hop := `exec sh -c 'while :; do printf "%u@%h password: "; stty -echo; read p; stty echo; echo; [ "$p" = deux ] && break; echo "Permission denied, please try again."; done; HOP=%u@%s PS1="[u@vm ~]$ " exec sh -i'`
	pass, logins, forgot := "deux", 0, ""
	var hosts []string
	var forgotHost, reason string
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", "PS1='[u@jump ~]$ ' exec sh -i"},
		Then:        []string{hop},
		OpenTimeout: 20 * time.Second,
		Ask: func(context.Context, string) (string, error) {
			t.Error("question relayée au lieu des identifiants")
			return "", nil
		},
		Login: func(_ context.Context, host string) (string, string, error) {
			hosts = append(hosts, host)
			logins++
			return "ops", pass, nil
		},
		Forget: func(user, _, host, r string) { forgot, forgotHost, reason = user, host, r },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err := s.ExecInput(context.Background(), Endpoint{Host: "vm1.example.test"}, "echo $HOP", "", 1024)
	if err != nil || res.Stdout != "ops@vm1\n" || forgot != "" {
		t.Fatalf("%+v %v %q", res, err, forgot)
	}
	pass = "faux"
	_, err = s.ExecInput(context.Background(), Endpoint{Host: "vm2"}, "true", "", 1024)
	if err == nil || !strings.Contains(err.Error(), "Permission denied") || forgot != "ops" || forgotHost != "vm2" || reason != "Permission denied, please try again." {
		t.Fatalf("%v %q %q %q", err, forgot, forgotHost, reason)
	}
	if len(hosts) == 0 || hosts[0] != "vm1.example.test" || hosts[len(hosts)-1] != "vm2" {
		t.Fatalf("hôtes transmis à Login : %v", hosts)
	}
	if logins != 6 {
		t.Fatalf("appels Login : %d (compte puis trois saisies sur vm2 attendus)", logins)
	}
}

func TestShellLoginRetype(t *testing.T) {
	hop := `exec sh -c 'while :; do printf "%u@%h password: "; stty -echo; read p; stty echo; echo; [ "$p" = deux ] && break; echo "Permission denied, please try again."; done; HOP=%u@%s PS1="[u@vm ~]$ " exec sh -i'`
	typed := []string{"compte", "faux", "deux"}
	var refused []string
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", "PS1='[u@jump ~]$ ' exec sh -i"},
		Then:        []string{hop},
		OpenTimeout: 20 * time.Second,
		Login: func(context.Context, string) (string, string, error) {
			p := typed[0]
			typed = typed[1:]
			return "ops", p, nil
		},
		Forget: func(_, pass, _, _ string) { refused = append(refused, pass) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err := s.ExecInput(context.Background(), Endpoint{Host: "vm1"}, "echo $HOP", "", 1024)
	if err != nil || res.Stdout != "ops@vm1\n" {
		t.Fatalf("seconde saisie non tentée : %+v %v", res, err)
	}
	if len(refused) != 1 || refused[0] != "faux" || len(typed) != 0 {
		t.Fatalf("refusés %v, restants %v", refused, typed)
	}
}

func TestShellThenAccept(t *testing.T) {
	hop := `exec sh -c 'printf "%u@%h password: "; stty -echo; read p; stty echo; echo; [ "$p" = deux ] || { echo "Permission denied"; exit 1; }; PS1="[u@vm ~]$ " exec sh -i'`
	var accepted []string
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", "PS1='[u@jump ~]$ ' exec sh -i"},
		Then:        []string{hop},
		OpenTimeout: 20 * time.Second,
		Login: func(context.Context, string) (string, string, error) {
			return "ops", "deux", nil
		},
		Accept: func(user, pass, host string) { accepted = append(accepted, user+"/"+pass+"@"+host) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.ExecInput(context.Background(), Endpoint{Host: "vm1"}, "true", "", 1024); err != nil {
		t.Fatal(err)
	}
	if len(accepted) != 1 || accepted[0] != "ops/deux@vm1" {
		t.Fatalf("acceptation signalée : %v", accepted)
	}
}

func TestShellPromptFollowedByNewline(t *testing.T) {
	script := `printf "banner\n What is the reason for this connection ? >\n"; read r; [ "$r" = audit ] || { echo refused; exit 1; }; printf "\n\n"; PS1='[u@vm ~]$ ' exec sh -i`
	var asked []string
	s, err := NewShell(ShellOptions{
		Command:     []string{"sh", "-c", script},
		OpenTimeout: 20 * time.Second,
		Prompt:      regexp.MustCompile(`(?i)((password|passphrase|mot de passe)[^:\n]*: ?|reason for this connection \? ?> ?)$`),
		Ask: func(_ context.Context, q string) (string, error) {
			asked = append(asked, q)
			return "audit", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err := s.ExecInput(context.Background(), Endpoint{Host: "vm1"}, "echo ok", "", 1024)
	if err != nil || res.Stdout != "ok\n" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], "reason for this connection") {
		t.Fatalf("questions posées : %q", asked)
	}
}

func TestShellGatewayOpenedOneAtATime(t *testing.T) {
	dir := t.TempDir()
	gw := `mkdir ` + dir + `/lock 2>/dev/null || touch ` + dir + `/parallel; sleep 0.5; rmdir ` + dir + `/lock; PS1='[u@h ~]$ ' exec sh -i`
	var shells []*Shell
	for range 2 {
		s, err := NewShell(ShellOptions{Command: []string{"sh", "-c", gw}, MaxConns: 2, OpenTimeout: 20 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		shells = append(shells, s)
	}
	errs := make(chan error, 4)
	for _, s := range shells {
		for _, h := range []string{"vm1", "vm2"} {
			go func() {
				res, err := s.ExecInput(context.Background(), Endpoint{Host: h}, "echo ok", "", 1024)
				if err == nil && res.Stdout != "ok\n" {
					err = errors.New(res.Stdout)
				}
				errs <- err
			}()
		}
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(dir + "/parallel"); err == nil {
		t.Fatal("passerelle ouverte deux fois en même temps")
	}
}

func TestShellRetriesOnlyUnstartedCommand(t *testing.T) {
	dir := t.TempDir()
	gw := `echo $$ > ` + dir + `/pid; PS1='[u@h ~]$ ' exec sh -i`
	s, err := NewShell(ShellOptions{Command: []string{"sh", "-c", gw}, MaxConns: 1, OpenTimeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	ep := Endpoint{Host: "vm1"}
	if res, err := s.ExecInput(ctx, ep, "echo a", "", 1024); err != nil || res.Stdout != "a\n" {
		t.Fatalf("%+v %v", res, err)
	}
	cmd := "echo run >> " + dir + "/count; kill -9 $(cat " + dir + "/pid); sleep 5"
	if _, err := s.ExecInput(ctx, ep, cmd, "", 1024); err == nil {
		t.Fatal("attendu : session terminée pendant la commande")
	}
	b, err := os.ReadFile(dir + "/count")
	if err != nil || strings.Count(string(b), "run") != 1 {
		t.Fatalf("commande lancée %q fois, %v", b, err)
	}
	if res, err := s.ExecInput(ctx, ep, "echo b", "", 1024); err != nil || res.Stdout != "b\n" {
		t.Fatalf("%+v %v", res, err)
	}
}
