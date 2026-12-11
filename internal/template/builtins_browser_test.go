package template

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/headless"
)

const browserScript = `
def discover(ctx):
    return {"targets": [{"name": "site", "kind": "web"}]}

def page(a):
    p = browser.read(a["url"])
    return "%s|%d|%s|%s|%d|%s" % (p.url, p.status, p.title, p.text, len(p.links), p.truncated)

tool(name = "page", description = "d", schema = {"type": "object"}, fn = page)
`

func browserTemplate(allow, login string) string {
	return `name: x
script: x.star
connectors:
  web:
    driver: browser
    allow: [` + allow + `]
    timeout: 20s
    max_bytes: 40
` + login
}

func TestBrowserSpec(t *testing.T) {
	for _, c := range []struct {
		yaml, want string
	}{
		{"name: x\nscript: x.star\nconnectors:\n  web: {driver: browser}\n", "allow"},
		{"name: x\nscript: x.star\nconnectors:\n  web: {driver: browser, allow: [a.test], cookies: x}\n", "cookies"},
		{"name: x\nscript: x.star\nconnectors:\n  web: {driver: browser, allow: [a.test], login: {url: 'https://a.test/l', user: '#u', password: '#p', submit: '#s', otp: '#o'}}\n", "otp"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "x.star"), []byte(browserScript), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Parse([]byte(c.yaml), filepath.Join(dir, "x.yaml")); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q : %v", c.want, err)
		}
	}
	for _, c := range []struct {
		login, want string
	}{
		{"    login: {url: 'https://a.test/l', user: '#u', password: '#p', submit: '#s'}\n", "auth"},
		{"    login: {url: 'https://b.test/l', user: '#u', password: '#p', submit: '#s'}\n    auth: {password_env: P}\n", "b.test"},
		{"    login: {url: 'https://a.test/l', user: '#u', password: '#p'}\n    auth: {password_env: P}\n", "submit"},
	} {
		tpl := writeTemplate(t, browserTemplate("a.test", c.login), browserScript)
		if _, err := NewInstance("i", tpl, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q : %v", c.want, err)
		}
	}
}

func TestBrowserMock(t *testing.T) {
	tpl := writeTemplate(t, browserTemplate("'docs.c.test, *.a.test'", ""), browserScript)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	var opened []string
	in.browserMock = func(_, u string) (headless.Page, error) {
		opened = append(opened, u)
		if strings.HasSuffix(u, "/away") {
			return headless.Page{URL: "https://evil.test/x"}, nil
		}
		return headless.Page{URL: u, Status: 200, Title: "T", Text: strings.Repeat("é", 30), Links: []headless.Link{{Text: "a", Href: u + "/a"}}}, nil
	}
	page := toolMap(in)["i_page"]
	out, err := page(`{"url":"https://www.a.test/notes"}`)
	if err != nil || out != "https://www.a.test/notes|200|T|"+strings.Repeat("é", 20)+"|1|True" {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := page(`{"url":"https://docs.c.test/notes"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := page(`{"url":"https://b.test/notes"}`); err == nil || !strings.Contains(err.Error(), "b.test") || len(opened) != 2 {
		t.Fatalf("domaine hors allow ouvert : %v %v", opened, err)
	}
	if _, err := page(`{"url":"https://www.a.test/away"}`); err == nil || !strings.Contains(err.Error(), "evil.test") {
		t.Fatalf("redirection hors allow acceptée : %v", err)
	}
}

func TestBrowserLoginChrome(t *testing.T) {
	if _, err := headless.Find(""); err != nil {
		t.Skip("Chrome absent")
	}
	logins := 0
	mux := http.NewServeMux()
	form := `<html><body>%s<form method="post" action="/login"><input id="u" name="u"><input id="p" type="password" name="p"><button id="s">OK</button></form></body></html>`
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			logins++
			if r.FormValue("u") == "alice" && r.FormValue("p") == "good" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
				http.Redirect(w, r, "/notes", http.StatusFound)
				return
			}
			fmt.Fprintf(w, form, "<p>Bad credentials</p>")
			return
		}
		fmt.Fprintf(w, form, "")
	})
	mux.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "ok" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><head><title>Notes</title></head><body><div id="x"></div><script>setTimeout(() => document.getElementById('x').innerText = 'fix 1.2', 300)</script></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	login := "    login: {url: '" + srv.URL + "/login', user: '#u', password: '#p', submit: '#s'}\n    auth: {label: site de test, user_env: B_USER, password_env: B_PASS}\n"
	tpl := writeTemplate(t, browserTemplate("127.0.0.1", login), browserScript)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	in.creds["web"] = creds.Pair{User: "alice", Pass: "bad"}
	page := toolMap(in)["i_page"]
	if _, err := page(`{"url":"` + srv.URL + `/notes"}`); err == nil || !strings.Contains(err.Error(), "Bad credentials") {
		t.Fatalf("mot de passe faux accepté : %v", err)
	}
	t.Setenv("B_USER", "alice")
	t.Setenv("B_PASS", "good")
	creds.Forget("site de test", "alice")
	out, err := page(`{"url":"` + srv.URL + `/notes"}`)
	if err != nil || out != srv.URL+"/notes|200|Notes|fix 1.2|0|False" {
		t.Fatalf("%q %v", out, err)
	}
	if out, err = page(`{"url":"` + srv.URL + `/notes"}`); err != nil || logins != 2 {
		t.Fatalf("%d connexions, %q %v", logins, out, err)
	}
}
