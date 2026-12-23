package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agardenat/clotr/internal/config"
)

func TestMessageDecoding(t *testing.T) {
	var m Message
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":null,"tool_calls":[{"id":"1","type":"function","function":{"name":"x","arguments":{"a":1}}}]}`), &m); err != nil {
		t.Fatal(err)
	}
	if m.Content != "" || m.ToolCalls[0].Function.Arguments != `{"a":1}` {
		t.Fatalf("%+v", m)
	}
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}`), &m); err != nil || m.Content != "ab" {
		t.Fatalf("parts: %q %v", m.Content, err)
	}
}

func TestClientAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Model {
		case "ok":
			if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
				w.WriteHeader(400)
				return
			}
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":3}}`))
		case "busy":
			w.WriteHeader(429)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	t.Setenv("K", "k")
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + "/v1, api_key_env: K, max_concurrency: 1}\n"))
	pool := NewPool(cfg, srv.Client())
	resp, err := pool.Chat(context.Background(), "p", Request{Model: "ok"})
	if err != nil || resp.Choices[0].Message.Content != "hi" || resp.Usage.PromptTokens != 3 {
		t.Fatalf("%+v %v", resp, err)
	}
	_, err = pool.Chat(context.Background(), "p", Request{Model: "busy"})
	if !Transient(err) || !Failover(err) {
		t.Fatalf("429: %v", err)
	}
	_, err = pool.Chat(context.Background(), "p", Request{Model: "missing"})
	if Transient(err) || !Failover(err) {
		t.Fatalf("404: %v", err)
	}
	if Failover(&APIError{Status: 401}) || Failover(errors.New("x")) {
		t.Fatal("401 ne doit pas basculer")
	}
}

func TestQuota(t *testing.T) {
	q := &APIError{Status: 429, Body: `{"error":"INSUFFICIENT QUOTA"}`}
	if !Transient(q) || !Failover(q) || Unavailable(q) {
		t.Fatal("429 quota: temporaire, retry puis bascule, jamais écarté")
	}
	b := &APIError{Status: 403, Body: "Budget has been exceeded"}
	if Transient(b) || !Failover(b) || Unavailable(b) {
		t.Fatal("403 budget: bascule directe sans écartement")
	}
	if !Unavailable(&APIError{Status: 404}) {
		t.Fatal("404: modèle écarté")
	}
	if parseRetryAfter("7") != 7*time.Second || parseRetryAfter("") != 0 {
		t.Fatal("Retry-After")
	}
}

func TestCostHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-litellm-response-cost", "3.63e-05")
		w.Header().Set("x-litellm-key-spend", "0.1518")
		w.Header().Set("x-litellm-key-max-budget", "50.0")
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"x"}}]}`))
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + "}\n"))
	resp, err := NewPool(cfg, srv.Client()).Chat(context.Background(), "p", Request{Model: "m"})
	if err != nil || resp.Cost.Response != 3.63e-05 || !resp.Cost.HasKey || resp.Cost.KeyMax != 50 {
		t.Fatalf("%+v %v", resp.Cost, err)
	}
}

func TestUserAgentAndSession(t *testing.T) {
	var ua, sess string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua, sess = r.Header.Get("User-Agent"), r.Header.Get("x-opencode-session")
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"x"}}]}`))
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + ", session_header: x-opencode-session}\n  - {name: q, base_url: " + srv.URL + "}\n"))
	pool := NewPool(cfg, srv.Client())
	if _, err := pool.Chat(context.Background(), "p", Request{Model: "m", Session: "s1"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ua, "clotr/") || sess != "s1" {
		t.Fatalf("ua=%q session=%q", ua, sess)
	}
	_, _ = pool.Chat(context.Background(), "q", Request{Model: "m", Session: "s2"})
	if sess != "" {
		t.Fatalf("session envoyée sans session_header: %q", sess)
	}
}

func sse(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	f := w.(http.Flusher)
	for _, c := range chunks {
		fmt.Fprintf(w, "data: %s\n\n", c)
		f.Flush()
	}
}

func TestStream(t *testing.T) {
	var gotStream bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotStream = req["stream"] == true && req["stream_options"] != nil
		sse(w,
			`{"choices":[{"delta":{"role":"assistant","reasoning_content":"je réfléchis"}}]}`,
			`{"choices":[{"delta":{"content":"Voici "}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"k8s_list","arguments":"{\"reso"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":1,"id":"c2","function":{"name":"k8s_get","arguments":{"name":"x"}}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"urce\":\"pods\"}"}}]}}]}`,
			`{"choices":[{"delta":{"content":"le plan"},"finish_reason":"tool_calls"}]}`,
			`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":7}}`,
			`[DONE]`)
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + "}\n"))
	var calls []StreamProgress
	var deltas []string
	resp, err := NewPool(cfg, srv.Client()).Chat(context.Background(), "p", Request{Model: "m", OnProgress: func(p StreamProgress) { calls = append(calls, p) }, OnContent: func(d string) { deltas = append(deltas, d) }})
	if err != nil {
		t.Fatal(err)
	}
	m := resp.Choices[0].Message
	if !gotStream || m.Content != "Voici le plan" || len(m.ToolCalls) != 2 || resp.Choices[0].FinishReason != "tool_calls" {
		t.Fatalf("%+v stream=%v", resp, gotStream)
	}
	if m.ToolCalls[0].ID != "c1" || m.ToolCalls[0].Function.Arguments != `{"resource":"pods"}` || m.ToolCalls[1].Function.Arguments != `{"name":"x"}` {
		t.Fatalf("tool calls: %+v", m.ToolCalls)
	}
	if resp.Usage.CompletionTokens != 7 || resp.Cost.Reported {
		t.Fatalf("usage/cost: %+v %+v", resp.Usage, resp.Cost)
	}
	if strings.Join(deltas, "|") != "Voici |le plan" {
		t.Fatalf("texte en direct: %q", deltas)
	}
	if len(calls) != 7 || calls[len(calls)-1].ToolCalls != 2 || calls[0].ReasoningChars == 0 {
		t.Fatalf("progression: %+v", calls)
	}
}

func TestStreamIdleAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req["model"] {
		case "stall":
			sse(w, `{"choices":[{"delta":{"content":"a"}}]}`)
			time.Sleep(500 * time.Millisecond)
		case "err":
			sse(w, `{"error":{"message":"upstream exploded"}}`)
		case "empty":
			sse(w, `[DONE]`)
		case "keepalive":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for range 20 {
				_, _ = w.Write([]byte(": ping\n\n"))
				w.(http.Flusher).Flush()
				time.Sleep(30 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + "}\nlimits: {idle_timeout: 100ms}\n"))
	pool := NewPool(cfg, srv.Client())
	t0 := time.Now()
	_, err := pool.Chat(context.Background(), "p", Request{Model: "stall"})
	if err == nil || !Transient(err) || !strings.Contains(err.Error(), "no data received") || time.Since(t0) > 400*time.Millisecond {
		t.Fatalf("idle: %v en %v", err, time.Since(t0))
	}
	t0 = time.Now()
	if _, err := pool.Chat(context.Background(), "p", Request{Model: "keepalive"}); err == nil || !strings.Contains(err.Error(), "no data received") || time.Since(t0) > 400*time.Millisecond {
		t.Fatalf("lignes de maintien seules: %v en %v", err, time.Since(t0))
	}
	if _, err := pool.Chat(context.Background(), "p", Request{Model: "err"}); err == nil || !Transient(err) || !strings.Contains(err.Error(), "exploded") {
		t.Fatalf("erreur de flux: %v", err)
	}
	if _, err := pool.Chat(context.Background(), "p", Request{Model: "empty"}); err == nil {
		t.Fatal("flux vide accepté")
	}
}

func TestStreamTiming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		time.Sleep(30 * time.Millisecond)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if req["model"] == "silent" {
			time.Sleep(300 * time.Millisecond)
			return
		}
		time.Sleep(80 * time.Millisecond)
		sse(w, `{"choices":[{"delta":{"content":"a"},"finish_reason":"stop"}]}`, `[DONE]`)
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + "}\nlimits: {idle_timeout: 150ms}\n"))
	pool := NewPool(cfg, srv.Client())
	var tm Timing
	if _, err := pool.Chat(context.Background(), "p", Request{Model: "m", Timing: &tm}); err != nil {
		t.Fatal(err)
	}
	if tm.Headers < 20*time.Millisecond || tm.FirstChunk < tm.Headers+60*time.Millisecond {
		t.Fatalf("délais: %+v", tm)
	}
	tm = Timing{}
	if _, err := pool.Chat(context.Background(), "p", Request{Model: "silent", Timing: &tm}); err == nil || tm.Headers < 20*time.Millisecond || tm.FirstChunk != 0 {
		t.Fatalf("en-têtes sans flux: %v %+v", err, tm)
	}
}

func TestRequestTimeoutFailsOver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 10 {
			sse(w, `{"choices":[{"delta":{"content":"a"}}]}`)
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + "}\nlimits: {request_timeout: 150ms, idle_timeout: 1s}\n"))
	pool := NewPool(cfg, srv.Client())
	_, err := pool.Chat(context.Background(), "p", Request{Model: "slow"})
	if !errors.Is(err, ErrRequestTimeout) || Transient(err) || !Failover(err) {
		t.Fatalf("request_timeout: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := pool.Chat(ctx, "p", Request{Model: "slow"}); errors.Is(err, ErrRequestTimeout) {
		t.Fatalf("délai de l'appelant pris pour request_timeout: %v", err)
	}
}

func TestStreamDisabled(t *testing.T) {
	var gotStream any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotStream = req["stream"]
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"x"}}]}`))
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + ", stream: false}\n"))
	if _, err := NewPool(cfg, srv.Client()).Chat(context.Background(), "p", Request{Model: "m"}); err != nil || gotStream != nil {
		t.Fatalf("stream=%v err=%v", gotStream, err)
	}
}

func TestStreamResetIsTransient(t *testing.T) {
	err := errors.New("stream error: stream ID 341; INTERNAL_ERROR; received from peer")
	if !Transient(err) || !Failover(err) {
		t.Fatal("reset de flux HTTP/2 non traité comme temporaire")
	}
	if Transient(errors.New("x509: certificate signed by unknown authority")) {
		t.Fatal("erreur TLS traitée comme temporaire")
	}
}

func TestReasoningEffortInBody(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"x"}}]}`))
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + ", stream: false}\n"))
	pool := NewPool(cfg, srv.Client())
	for _, effort := range []string{"max", ""} {
		if _, err := pool.Chat(context.Background(), "p", Request{Model: "m", ReasoningEffort: effort}); err != nil {
			t.Fatal(err)
		}
	}
	if bodies[0]["reasoning_effort"] != "max" {
		t.Fatalf("avec réglage: %+v", bodies[0])
	}
	if _, ok := bodies[1]["reasoning_effort"]; ok {
		t.Fatalf("sans réglage: %+v", bodies[1])
	}
}

func TestWebOffAndInjection(t *testing.T) {
	var hdr string
	var body map[string]any
	stream := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Get("x-auto-tools")
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Query().Get("marker") != "" || body["model"] == "marked" {
			w.Header().Set("x-tools-injected", "web_search")
		}
		if stream {
			sse(w,
				`{"choices":[{"delta":{"role":"assistant","reasoning_content":"Je lance une recherche "}}]}`,
				`{"choices":[{"delta":{"reasoning_content":"[auto-tool: web_search] nginx"}}]}`,
				`{"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}`,
				`[DONE]`)
			return
		}
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok","reasoning_content":"rien à signaler"}}]}`))
	}))
	defer srv.Close()
	cfg, err := config.Parse([]byte("providers:\n  - name: p\n    base_url: " + srv.URL + "\n    stream: false\n    web_off_headers: {x-auto-tools: \"off\"}\n    web_off_params: {auto_tools: false, model: ignored}\n    injection_header: x-tools-injected\n    injection_reasoning: '\\[auto-tool: [a-z_]+\\]'\n  - name: s\n    base_url: " + srv.URL + "\n    injection_reasoning: '\\[auto-tool: [a-z_]+\\]'\n"))
	if err == nil {
		t.Fatal("web_off_params.model accepté")
	}
	cfg, err = config.Parse([]byte("providers:\n  - name: p\n    base_url: " + srv.URL + "\n    stream: false\n    web_off_headers: {x-auto-tools: \"off\"}\n    web_off_params: {auto_tools: false}\n    injection_header: x-tools-injected\n    injection_reasoning: '\\[auto-tool: [a-z_]+\\]'\n  - name: s\n    base_url: " + srv.URL + "\n    injection_reasoning: '\\[auto-tool: [a-z_]+\\]'\n"))
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(cfg, srv.Client())
	resp, err := pool.Chat(context.Background(), "p", Request{Model: "m"})
	if err != nil || hdr != "" || body["auto_tools"] != nil || resp.Injection != "" || resp.ReasoningChars == 0 {
		t.Fatalf("web actif : en-tête %q, corps %v, injection %q, %v", hdr, body, resp.Injection, err)
	}
	pool.SetWebOff(true)
	resp, err = pool.Chat(context.Background(), "p", Request{Model: "marked"})
	if err != nil || hdr != "off" || body["auto_tools"] != false || body["model"] != "marked" {
		t.Fatalf("web coupé : en-tête %q, corps %v, %v", hdr, body, err)
	}
	if resp.Injection != "x-tools-injected: web_search" {
		t.Fatalf("marqueur d'en-tête : %q", resp.Injection)
	}
	stream = true
	resp, err = pool.Chat(context.Background(), "s", Request{Model: "m"})
	if err != nil || !strings.Contains(resp.Injection, "[auto-tool: web_search] nginx") || !strings.HasPrefix(resp.Injection, "reasoning: ") {
		t.Fatalf("marqueur du reasoning : %q %v", resp.Injection, err)
	}
	if _, err := config.Parse([]byte("providers:\n  - {name: p, base_url: " + srv.URL + ", injection_reasoning: '['}\n")); err == nil {
		t.Fatal("regex invalide acceptée")
	}
}
