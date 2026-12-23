package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/audit"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/llm"
)

func TestExecReviewer(t *testing.T) {
	var answer atomic.Value
	var calls atomic.Int32
	var lastUser atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Model != "judge" || len(req.Messages) != 2 || req.Messages[0].Role != "system" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		lastUser.Store(req.Messages[1].Content)
		a := answer.Load().(string)
		switch a {
		case "500":
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		case "404":
			http.Error(w, "route not found", http.StatusNotFound)
			return
		case "slow":
			time.Sleep(300 * time.Millisecond)
		}
		body, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": a}}}})
		w.Write(body)
	}))
	defer srv.Close()
	cfg, err := config.Parse([]byte("providers:\n  - {name: j, base_url: " + srv.URL + ", sovereign: true, stream: false}\n  - {name: n, base_url: " + srv.URL + ", stream: false}\nexec_review:\n  model: j/judge\n  timeout: 100ms\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ExecReview.Timeout.Duration != 100*time.Millisecond {
		t.Fatalf("délai : %v", cfg.ExecReview.Timeout)
	}
	cfg.Clients = []config.Client{{Name: "acme"}, {Name: "quiet", ExecReview: "off"}, {Name: "care", Compliance: "hds"}}
	cfg.Compliance = map[string]config.Compliance{"hds": {Confidential: true}}
	dir := t.TempDir()
	lg, err := audit.Open(dir, "r")
	if err != nil {
		t.Fatal(err)
	}
	rt := &app{cfg: cfg, pool: llm.NewPool(cfg, srv.Client()), audit: lg}
	o := &options{request: "état du service web", incident: true}
	var warns []string
	warn := func(m string) { warns = append(warns, m) }
	rv := rt.newExecReviewer(o, warn)
	if rv.forInstance(config.Instance{Name: "q1", Client: "quiet"}) != nil {
		t.Fatal("exec_review: off ignoré")
	}
	review := rv.forInstance(config.Instance{Name: "vm1", Client: "acme"})
	ctx := context.Background()
	req := access.ReviewRequest{Instance: "vm1", Level: "exec", Shell: "sh", Command: "demo-tool --status", NotReadOnly: "programme inconnu"}

	answer.Store(`{"decision":"allow","reason":"consultation"}`)
	got, err := review(ctx, req)
	if err != nil || got.Decision != access.Allowed || got.Reason != "consultation" || got.Model != "j/judge" {
		t.Fatalf("allow : %+v %v", got, err)
	}
	u := lastUser.Load().(string)
	if !strings.Contains(u, `"user_request": "état du service web"`) || !strings.Contains(u, `"run_mode": "incident"`) || strings.Contains(u, `"confidential"`) {
		t.Fatalf("message : %s", u)
	}
	if _, err := review(ctx, req); err != nil || calls.Load() != 1 {
		t.Fatalf("cache : %d appels, %v", calls.Load(), err)
	}
	for _, c := range []struct {
		answer string
		want   access.Decision
		fails  bool
	}{
		{`{"decision":"deny","reason":"écrit"}`, access.Denied, false},
		{`{"decision":"ask"}`, access.Ask, false},
		{`peut-être`, access.Ask, true},
		{`500`, access.Ask, true},
		{`slow`, access.Ask, true},
	} {
		answer.Store(c.answer)
		req.Command += " x"
		got, err := review(ctx, req)
		if got.Decision != c.want || (err != nil) != c.fails {
			t.Errorf("%s : %+v %v", c.answer, got, err)
		}
	}
	answer.Store(`{"decision":"allow"}`)
	if _, err := review(ctx, req); err != nil || len(warns) != 0 {
		t.Fatalf("erreur gardée en cache : %v %v", err, warns)
	}

	answer.Store("404")
	req.Command += " y"
	if _, err := review(ctx, req); err == nil || len(warns) != 1 {
		t.Fatalf("404 : %v %v", err, warns)
	}
	n := calls.Load()
	answer.Store(`{"decision":"allow"}`)
	req.Command += " z"
	if _, err := review(ctx, req); err == nil || calls.Load() != n || len(warns) != 1 {
		t.Fatalf("relecteur rappelé après une erreur définitive : %d→%d, %v", n, calls.Load(), err)
	}
	warns = nil
	rv = rt.newExecReviewer(o, warn)
	hds := rv.forInstance(config.Instance{Name: "vm2", Client: "care"})
	if _, err := hds(ctx, access.ReviewRequest{Instance: "vm2", Shell: "sh", Command: "demo-tool --status"}); err != nil || !strings.Contains(lastUser.Load().(string), `"confidential": true`) {
		t.Fatalf("confidentiel : %v", err)
	}
	cfg.ExecReview.Model = "n/judge"
	if rt.newExecReviewer(o, warn).forInstance(config.Instance{Name: "vm2", Client: "care"}) != nil || len(warns) != 1 {
		t.Fatalf("fournisseur non souverain sur données confidentielles : %v", warns)
	}
	if rt.newExecReviewer(o, warn).forInstance(config.Instance{Name: "vm1", Client: "acme"}) == nil {
		t.Fatal("fournisseur non souverain refusé hors confidentiel")
	}
	_ = lg.Close()
	data, _ := os.ReadFile(filepath.Join(dir, "r.jsonl"))
	if n := strings.Count(string(data), `"exec_review"`); n < 7 || !strings.Contains(string(data), `"decision":"deny"`) {
		t.Fatalf("audit exec_review (%d) : %s", n, data)
	}
	cfg.ExecReview.Model = ""
	if rt.newExecReviewer(o, warn) != nil {
		t.Fatal("relecteur sans modèle")
	}
}

func TestExecReviewConfig(t *testing.T) {
	base := "providers:\n  - {name: j, base_url: http://127.0.0.1:1}\n"
	for _, bad := range []string{"exec_review: {model: x/judge}\n", "exec_review: {model: judge}\n", "exec_review: {model: j/judge, timeout: -1s}\n"} {
		if _, err := config.Parse([]byte(base + bad)); err == nil {
			t.Errorf("accepté : %s", bad)
		}
	}
}
