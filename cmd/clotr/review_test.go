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

func TestExecReviewerDecisions(t *testing.T) {
	var scores atomic.Value
	var got llm.DecisionRequest
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
		var answers []map[string]any
		for name, p := range scores.Load().(map[string]float64) {
			answers = append(answers, map[string]any{"name": name, "type": "predicate", "probability": p})
		}
		body, _ := json.Marshal(map[string]any{"answers": answers, "usage": map[string]any{"input_tokens": 120}})
		w.Write(body)
	}))
	defer srv.Close()
	cfg, err := config.Parse([]byte("providers:\n  - {name: j, base_url: " + srv.URL + "/v1, sovereign: true}\nexec_review:\n  model: j/judge\n  api: decisions\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r := cfg.ExecReview; r.Path != "/decisions" || r.DenyAbove != 0.9 || r.AllowBelow != 0.1 || r.RelevantAbove != 0.5 {
		t.Fatalf("défauts : %+v", r)
	}
	rt := &app{cfg: cfg, pool: llm.NewPool(cfg, srv.Client()), audit: audit.Nop()}
	review := rt.newExecReviewer(&options{request: "site lent"}, func(string) {}).forInstance(config.Instance{Name: "vm1"})
	req := access.ReviewRequest{Instance: "vm1", Level: "exec", Shell: "sh", Command: "systemctl status nginx"}
	scores.Store(map[string]float64{"modifies": 0.002, "secrets": 0.012, "relevant": 0.942})
	rv, err := review(context.Background(), req)
	if err != nil || rv.Decision != access.Allowed || !strings.Contains(rv.Reason, "0.94") {
		t.Fatalf("allow : %+v %v", rv, err)
	}
	if path != "/v1/decisions" || got.Model != "judge" || len(got.Questions) != 3 || got.Questions[0].Type != "predicate" || !strings.Contains(got.Input, `"command": "systemctl status nginx"`) || !strings.Contains(got.Input, "site lent") {
		t.Fatalf("requête : %s %+v", path, got)
	}
	scores.Store(map[string]float64{"modifies": 0.968, "secrets": 0.021, "relevant": 0.513})
	req.Command = "systemctl restart nginx"
	if rv, err := review(context.Background(), req); err != nil || rv.Decision != access.Denied {
		t.Fatalf("deny : %+v %v", rv, err)
	}
	scores.Store(map[string]float64{"modifies": 0.01, "secrets": 0.01})
	req.Command = "demo-tool"
	if _, err := review(context.Background(), req); err == nil {
		t.Fatal("réponse incomplète acceptée")
	}
	base := "providers:\n  - {name: j, base_url: http://127.0.0.1:1}\nexec_review:\n  model: j/judge\n"
	for _, bad := range []string{"  api: other\n", "  deny_above: 0.8\n", "  api: decisions\n  path: decisions\n", "  api: decisions\n  deny_above: 1.2\n", "  api: decisions\n  allow_below: 0.95\n"} {
		if _, err := config.Parse([]byte(base + bad)); err == nil {
			t.Errorf("accepté : %s", bad)
		}
	}
}

func TestMCPInteractiveOnly(t *testing.T) {
	cfg, err := config.Parse([]byte("providers:\n  - {name: p, base_url: http://127.0.0.1:1}\nmcp:\n  - name: gw\n    url: \"https://gw.example/{alias}/mcp\"\n    servers:\n      - {alias: team_chat}\n      - {alias: chat_as_me, auth: oauth, interactive_only: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var warns []string
	warn := func(m string) { warns = append(warns, m) }
	byName := map[string]config.MCPServer{}
	for _, m := range cfg.MCP {
		byName[m.Name] = m
	}
	shared, private := byName["team-chat"], byName["chat-as-me"]
	if shared.InteractiveOnly || !private.InteractiveOnly || private.Auth != "oauth" {
		t.Fatalf("dépliage : %+v %+v", shared, private)
	}
	if !mcpAttended(private, false, warn) || !mcpAttended(shared, true, warn) || len(warns) != 0 {
		t.Fatalf("serveur coupé à tort : %v", warns)
	}
	if mcpAttended(private, true, warn) || len(warns) != 1 || !strings.Contains(warns[0], "chat-as-me") {
		t.Fatalf("interactive_only ignoré sans terminal : %v", warns)
	}
}
