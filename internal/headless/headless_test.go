package headless

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func site() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.ParseForm()
			if r.Form.Get("email") == "alice" && r.Form.Get("secret") == "s3cr\"et" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
				http.Redirect(w, r, "/home", http.StatusFound)
				return
			}
			fmt.Fprint(w, `<html><body><p>Invalid credentials</p><form method="post" action="/login"><input id="email" name="email"><input id="pw" type="password" name="secret"><button id="go" type="submit">Sign in</button></form></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body><form method="post" action="/login"><input id="email" name="email"><input id="pw" type="password" name="secret"><button id="go" type="submit">Sign in</button></form></body></html>`)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "ok" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><head><title>Home</title></head><body><div id="app"></div><a href="/release/1.2.3">Release 1.2.3</a><script>setTimeout(() => { document.getElementById('app').innerText = 'Fixed in 1.2.3'; }, 600);</script></body></html>`)
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	})
	return httptest.NewServer(mux)
}

func start(t *testing.T) *Browser {
	t.Helper()
	if _, err := Find(""); err != nil {
		t.Skip("no Chrome")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := Start(ctx, Options{Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

func TestLoginAndRead(t *testing.T) {
	srv := site()
	defer srv.Close()
	b := start(t)
	ctx := context.Background()
	p, err := b.Read(ctx, srv.URL+"/home", Wait{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(p.URL, "/login") {
		t.Fatalf("not redirected to login: %s", p.URL)
	}
	if ok, _ := b.Present(ctx, "#pw"); !ok {
		t.Fatal("login form not seen")
	}
	l := Login{URL: srv.URL + "/login", User: "#email", Password: "#pw", Submit: "#go"}
	if _, err := b.Login(ctx, l, "alice", "wrong"); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("wrong password accepted: %v", err)
	}
	if _, err := b.Login(ctx, l, "alice", "s3cr\"et"); err != nil {
		t.Fatal(err)
	}
	p, err = b.Read(ctx, srv.URL+"/home", Wait{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Title != "Home" || !strings.Contains(p.Text, "Fixed in 1.2.3") || p.Status != 200 {
		t.Fatalf("page: %+v", p)
	}
	if len(p.Links) != 1 || p.Links[0].Href != srv.URL+"/release/1.2.3" || p.Links[0].Text != "Release 1.2.3" {
		t.Fatalf("links: %+v", p.Links)
	}
	p, err = b.Read(ctx, srv.URL+"/missing", Wait{})
	if err != nil || p.Status != 404 {
		t.Fatalf("missing: %+v %v", p, err)
	}
}

func TestHostAllowed(t *testing.T) {
	for _, c := range []struct {
		url  string
		want bool
	}{
		{"https://www.example.com/a", true},
		{"https://docs.example.org/x", true},
		{"https://example.org/x", true},
		{"https://evil-example.org/x", false},
		{"https://example.com/a", false},
		{"file:///etc/passwd", false},
		{"javascript:alert(1)", false},
	} {
		if got := HostAllowed(c.url, []string{"www.example.com", "*.example.org"}); got != c.want {
			t.Errorf("%s: %v", c.url, got)
		}
	}
}
