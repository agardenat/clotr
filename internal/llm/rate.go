package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/filelock"
)

const rateWindow = time.Minute + time.Second

var rateDir = func() string { return filepath.Join(config.StateDir(), "clotr", "rate") }

type rateGate struct {
	mu      sync.Mutex
	limit   int
	learned int
	sent    []time.Time
	until   time.Time
	file    *os.File
	now     func() time.Time
	after   func(time.Duration) <-chan time.Time
}

type rateState struct {
	Sent  []time.Time `json:"sent"`
	Until time.Time   `json:"until"`
	Limit int         `json:"limit,omitempty"`
}

func newRateGate(limit int) *rateGate {
	return &rateGate{limit: limit, now: time.Now, after: time.After}
}

var unsafeRateName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func newSharedRateGate(limit int, provider string) *rateGate {
	g := newRateGate(limit)
	if f, err := filelock.Open(filepath.Join(rateDir(), unsafeRateName.ReplaceAllString(provider, "_")+".json")); err == nil {
		g.file = f
	}
	return g
}

func (g *rateGate) shared(fn func()) {
	if g.file == nil || filelock.Lock(g.file) != nil {
		fn()
		return
	}
	defer func() { _ = filelock.Unlock(g.file) }()
	if data, err := filelock.ReadLocked(g.file); err == nil {
		var st rateState
		if json.Unmarshal(data, &st) != nil {
			st = rateState{}
		}
		g.sent, g.until, g.learned = st.Sent, st.Until, st.Limit
	}
	fn()
	if data, err := json.Marshal(rateState{Sent: g.sent, Until: g.until, Limit: g.learned}); err == nil {
		_ = filelock.WriteLocked(g.file, data)
	}
}

func (g *rateGate) delay() time.Duration {
	now := g.now()
	if now.Before(g.until) {
		return g.until.Sub(now)
	}
	limit := g.limit
	if g.learned > 0 && (limit <= 0 || g.learned < limit) {
		limit = g.learned
	}
	if limit <= 0 {
		return 0
	}
	cut := now.Add(-rateWindow)
	i := 0
	for i < len(g.sent) && !g.sent[i].After(cut) {
		i++
	}
	g.sent = g.sent[i:]
	if len(g.sent) < limit {
		g.sent = append(g.sent, now)
		return 0
	}
	return g.sent[0].Add(rateWindow).Sub(now)
}

func (g *rateGate) wait(ctx context.Context) error {
	for {
		var d time.Duration
		g.mu.Lock()
		g.shared(func() { d = g.delay() })
		g.mu.Unlock()
		if d <= 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-g.after(d):
		}
	}
}

func (g *rateGate) block(d time.Duration) {
	if d <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shared(func() {
		if until := g.now().Add(min(d, rateWindow)); until.After(g.until) {
			g.until = until
		}
	})
}

func (g *rateGate) learn(n int) {
	if n <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shared(func() { g.learned = n })
}

func parseRateLimit(h http.Header) int {
	best := 0
	for k, vs := range h {
		k = strings.ToLower(k)
		if !strings.HasPrefix(k, "x-ratelimit-") || !strings.HasSuffix(k, "-limit-requests") || len(vs) == 0 {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(vs[0])); err == nil && n > 0 && (best == 0 || n < best) {
			best = n
		}
	}
	return best
}

var limitResets = regexp.MustCompile(`[Ll]imit resets at:? (\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}) UTC`)

func parseLimitReset(body string, now time.Time) time.Duration {
	m := limitResets.FindStringSubmatch(body)
	if m == nil {
		return 0
	}
	t, err := time.Parse("2006-01-02 15:04:05", m[1][:10]+" "+m[1][11:])
	if err != nil {
		return 0
	}
	if d := t.Sub(now); d > 0 {
		return d
	}
	return 0
}

type Gate struct {
	g *rateGate
}

func NewGate(limit int) *Gate {
	return &Gate{g: newRateGate(limit)}
}

func SharedGate(limit int, provider string) *Gate {
	return &Gate{g: newSharedRateGate(limit, provider)}
}

func (g *Gate) Close() error {
	if g == nil || g.g.file == nil {
		return nil
	}
	return g.g.file.Close()
}

func (g *Gate) Wait(ctx context.Context) error {
	return g.g.wait(ctx)
}

var rateLimited = regexp.MustCompile(`(?i)rate limit exceeded|too many requests`)

const defaultRatePause = 20 * time.Second

func (g *Gate) Limited(text string) bool {
	if !rateLimited.MatchString(text) {
		return false
	}
	d := parseLimitReset(text, g.g.now().UTC())
	if d <= 0 {
		d = defaultRatePause
	}
	g.g.block(d)
	return true
}
