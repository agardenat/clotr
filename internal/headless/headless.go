package headless

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

var ErrNoChrome = errors.New("headless: Chrome or Chromium not found")

type Options struct {
	Chrome  string
	Proxy   string
	Lang    string
	Timeout time.Duration
}

type Browser struct {
	cmd     *exec.Cmd
	dir     string
	ws      *websocket.Conn
	timeout time.Duration
	next    atomic.Int64
	mu      sync.Mutex
	waiting map[int64]chan reply
	done    chan struct{}
	exited  chan struct{}
	err     error
	session string
	pageMu  sync.Mutex
}

type reply struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type message struct {
	ID int64 `json:"id"`
	reply
}

var candidates = map[string][]string{
	"linux":   {"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"},
	"darwin":  {"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"},
	"windows": {`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`},
}

func Find(path string) (string, error) {
	if path != "" {
		return exec.LookPath(path)
	}
	for _, c := range candidates[runtime.GOOS] {
		if p, err := exec.LookPath(c); err == nil {
			return p, nil
		}
	}
	return "", ErrNoChrome
}

func Start(ctx context.Context, o Options) (*Browser, error) {
	bin, err := Find(o.Chrome)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "clotr-browser-")
	if err != nil {
		return nil, err
	}
	args := []string{
		"--headless=new",
		"--remote-debugging-port=0",
		"--remote-allow-origins=http://127.0.0.1",
		"--user-data-dir=" + dir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-default-apps",
		"--disable-component-update",
		"--disable-dev-shm-usage",
		"--mute-audio",
		"--password-store=basic",
		"--window-size=1366,900",
	}
	if o.Proxy != "" {
		args = append(args, "--proxy-server="+o.Proxy)
	}
	if o.Lang != "" {
		args = append(args, "--lang="+o.Lang)
	}
	args = append(args, "about:blank")
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("%s: %w", bin, err)
	}
	b := &Browser{cmd: cmd, dir: dir, timeout: o.Timeout, waiting: map[int64]chan reply{}, done: make(chan struct{}), exited: make(chan struct{})}
	go func() {
		cmd.Wait()
		close(b.exited)
	}()
	if b.timeout <= 0 {
		b.timeout = 60 * time.Second
	}
	wsURL, err := b.devtoolsURL(ctx)
	if err != nil {
		b.Close()
		return nil, err
	}
	cfg, err := websocket.NewConfig(wsURL, "http://127.0.0.1")
	if err != nil {
		b.Close()
		return nil, err
	}
	cfg.Dialer = nil
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		b.Close()
		return nil, fmt.Errorf("headless: DevTools: %w", err)
	}
	ws.MaxPayloadBytes = 64 << 20
	b.ws = ws
	go b.readLoop()
	if err := b.openPage(ctx); err != nil {
		b.Close()
		return nil, err
	}
	return b, nil
}

func (b *Browser) devtoolsURL(ctx context.Context) (string, error) {
	file := filepath.Join(b.dir, "DevToolsActivePort")
	deadline := time.Now().Add(30 * time.Second)
	for {
		if data, err := os.ReadFile(file); err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) == 2 {
				return "ws://127.0.0.1:" + strings.TrimSpace(lines[0]) + strings.TrimSpace(lines[1]), nil
			}
		}
		select {
		case <-b.exited:
			return "", fmt.Errorf("headless: %s exited before opening DevTools", filepath.Base(b.cmd.Path))
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return "", errors.New("headless: DevTools did not start within 30s")
		}
	}
}

func (b *Browser) readLoop() {
	r := bufio.NewReaderSize(b.ws, 1<<20)
	dec := json.NewDecoder(r)
	for {
		var m message
		if err := dec.Decode(&m); err != nil {
			b.mu.Lock()
			b.err = err
			for id, ch := range b.waiting {
				close(ch)
				delete(b.waiting, id)
			}
			b.mu.Unlock()
			close(b.done)
			return
		}
		if m.ID == 0 {
			continue
		}
		b.mu.Lock()
		ch := b.waiting[m.ID]
		delete(b.waiting, m.ID)
		b.mu.Unlock()
		if ch != nil {
			ch <- m.reply
		}
	}
}

func (b *Browser) call(ctx context.Context, session, method string, params any, out any) error {
	id := b.next.Add(1)
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	if session != "" {
		req["sessionId"] = session
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ch := make(chan reply, 1)
	b.mu.Lock()
	if b.err != nil {
		b.mu.Unlock()
		return fmt.Errorf("headless: DevTools closed: %w", b.err)
	}
	b.waiting[id] = ch
	b.mu.Unlock()
	if err := websocket.Message.Send(b.ws, string(data)); err != nil {
		b.mu.Lock()
		delete(b.waiting, id)
		b.mu.Unlock()
		return err
	}
	select {
	case r, ok := <-ch:
		if !ok {
			return errors.New("headless: DevTools closed")
		}
		if r.Error != nil {
			return fmt.Errorf("%s: %s", method, r.Error.Message)
		}
		if out != nil && len(r.Result) > 0 {
			return json.Unmarshal(r.Result, out)
		}
		return nil
	case <-ctx.Done():
		b.mu.Lock()
		delete(b.waiting, id)
		b.mu.Unlock()
		return ctx.Err()
	}
}

func (b *Browser) openPage(ctx context.Context) error {
	var t struct {
		TargetID string `json:"targetId"`
	}
	if err := b.call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &t); err != nil {
		return err
	}
	var a struct {
		SessionID string `json:"sessionId"`
	}
	if err := b.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true}, &a); err != nil {
		return err
	}
	b.session = a.SessionID
	if err := b.call(ctx, "", "Browser.setDownloadBehavior", map[string]any{"behavior": "deny"}, nil); err != nil {
		return err
	}
	return b.call(ctx, b.session, "Page.enable", nil, nil)
}

func (b *Browser) Close() {
	if b.ws != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		b.call(ctx, "", "Browser.close", nil, nil)
		cancel()
		b.ws.Close()
	}
	if b.cmd != nil && b.cmd.Process != nil {
		select {
		case <-b.exited:
		case <-time.After(3 * time.Second):
			b.cmd.Process.Kill()
			<-b.exited
		}
	}
	os.RemoveAll(b.dir)
}

func (b *Browser) eval(ctx context.Context, expr string, out any) error {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception *struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := b.call(ctx, b.session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true}, &r); err != nil {
		return err
	}
	if e := r.ExceptionDetails; e != nil {
		msg := e.Text
		if e.Exception != nil && e.Exception.Description != "" {
			msg = e.Exception.Description
		}
		return fmt.Errorf("headless: script: %s", msg)
	}
	if out == nil || len(r.Result.Value) == 0 {
		return nil
	}
	return json.Unmarshal(r.Result.Value, out)
}

func js(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

func (b *Browser) navigate(ctx context.Context, u string) error {
	b.eval(ctx, `window.__clotrPrevious = true`, nil)
	var r struct {
		ErrorText string `json:"errorText"`
	}
	if err := b.call(ctx, b.session, "Page.navigate", map[string]any{"url": u}, &r); err != nil {
		return err
	}
	if r.ErrorText != "" {
		return fmt.Errorf("%s: %s", u, r.ErrorText)
	}
	return nil
}

const deepJS = `const __clotrQuery = (sel) => {
  const walk = (root) => {
    const hit = root.querySelector(sel);
    if (hit) return hit;
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot) {
        const found = walk(el.shadowRoot);
        if (found) return found;
      }
    }
    return null;
  };
  return walk(document);
};`

func query(sel string) string {
	return fmt.Sprintf("(() => { %s return __clotrQuery(%s); })()", deepJS, js(sel))
}

type Wait struct {
	Selector string
	Settle   time.Duration
}

func (b *Browser) settle(ctx context.Context, w Wait) error {
	settle := w.Settle
	if settle <= 0 {
		settle = 1500 * time.Millisecond
	}
	tick := 250 * time.Millisecond
	last, stable := -1, time.Duration(0)
	for {
		var st struct {
			Ready string `json:"ready"`
			Len   int    `json:"len"`
			Found bool   `json:"found"`
		}
		expr := fmt.Sprintf(`({ready: window.__clotrPrevious ? 'loading' : document.readyState, len: document.body ? document.body.innerText.length : 0, found: %s ? !!%s : false})`, js(w.Selector != ""), query(w.Selector))
		if err := b.eval(ctx, expr, &st); err == nil {
			if w.Selector != "" && st.Found && st.Ready != "loading" {
				return nil
			}
			if w.Selector == "" && st.Ready == "complete" {
				if st.Len == last {
					stable += tick
				} else {
					stable = 0
				}
				last = st.Len
				if stable >= settle {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			if w.Selector != "" {
				return fmt.Errorf("headless: %s not found in the page", w.Selector)
			}
			return nil
		case <-time.After(tick):
		}
	}
}

type Link struct {
	Text string `json:"text"`
	Href string `json:"href"`
}

type Page struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Links  []Link `json:"links"`
}

const snapshotJS = `(() => {
  const nav = performance.getEntriesByType('navigation')[0];
  const links = [];
  const seen = new Set();
  for (const a of document.querySelectorAll('a[href]')) {
    const href = a.href;
    if (!/^https?:/.test(href) || seen.has(href)) continue;
    seen.add(href);
    links.push({text: (a.innerText || a.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ').slice(0, 200), href});
    if (links.length >= 400) break;
  }
  return {url: location.href, status: nav && nav.responseStatus ? nav.responseStatus : 0, title: document.title, text: document.body ? document.body.innerText : '', links};
})()`

func (b *Browser) Read(ctx context.Context, u string, w Wait) (Page, error) {
	b.pageMu.Lock()
	defer b.pageMu.Unlock()
	return b.read(ctx, u, w)
}

func (b *Browser) read(ctx context.Context, u string, w Wait) (Page, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	if err := b.navigate(ctx, u); err != nil {
		return Page{}, err
	}
	if err := b.settle(ctx, w); err != nil {
		return Page{}, err
	}
	return b.snapshot(context.WithoutCancel(ctx))
}

func (b *Browser) snapshot(ctx context.Context) (Page, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var p Page
	err := b.eval(ctx, snapshotJS, &p)
	return p, err
}

type Login struct {
	URL      string
	User     string
	Next     string
	Password string
	Submit   string
	Done     string
}

func (b *Browser) Present(ctx context.Context, selector string) (bool, error) {
	b.pageMu.Lock()
	defer b.pageMu.Unlock()
	return b.present(ctx, selector)
}

func (b *Browser) present(ctx context.Context, selector string) (bool, error) {
	var found bool
	err := b.eval(ctx, "!!"+query(selector), &found)
	return found, err
}

const fillJS = `((el, value) => {
  if (!el) return false;
  el.focus();
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value);
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return true;
})`

const clickJS = `((el) => {
  if (!el) return false;
  el.click();
  return true;
})`

var ErrLoginRefused = errors.New("headless: login refused")

func (b *Browser) Login(ctx context.Context, l Login, user, pass string) (Page, error) {
	b.pageMu.Lock()
	defer b.pageMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	if err := b.navigate(ctx, l.URL); err != nil {
		return Page{}, err
	}
	if err := b.settle(ctx, Wait{Selector: l.User}); err != nil {
		return Page{}, err
	}
	if err := b.fill(ctx, l.User, user); err != nil {
		return Page{}, err
	}
	if l.Next != "" {
		if err := b.click(ctx, l.Next); err != nil {
			return Page{}, err
		}
	}
	if err := b.settle(ctx, Wait{Selector: l.Password}); err != nil {
		return Page{}, err
	}
	if err := b.fill(ctx, l.Password, pass); err != nil {
		return Page{}, err
	}
	b.eval(ctx, `window.__clotrPrevious = true`, nil)
	if err := b.click(ctx, l.Submit); err != nil {
		return Page{}, err
	}
	for {
		select {
		case <-ctx.Done():
			p, _ := b.snapshot(context.WithoutCancel(ctx))
			if l.Done != "" {
				return p, fmt.Errorf("%w: %s not found after submitting the form", ErrLoginRefused, l.Done)
			}
			return p, fmt.Errorf("%w: the password field is still displayed", ErrLoginRefused)
		case <-time.After(500 * time.Millisecond):
		}
		if l.Done != "" {
			if ok, _ := b.present(ctx, l.Done); ok {
				return b.snapshot(context.WithoutCancel(ctx))
			}
		}
		var ready string
		if err := b.eval(ctx, `window.__clotrPrevious ? 'loading' : document.readyState`, &ready); err != nil || ready != "complete" {
			continue
		}
		if err := b.settle(ctx, Wait{Settle: time.Second}); err != nil {
			return Page{}, err
		}
		if l.Done != "" {
			if ok, _ := b.present(ctx, l.Done); ok {
				return b.snapshot(context.WithoutCancel(ctx))
			}
		}
		pw, err := b.present(ctx, l.Password)
		if err != nil {
			continue
		}
		if pw {
			p, _ := b.snapshot(context.WithoutCancel(ctx))
			return p, fmt.Errorf("%w: the login form is displayed again", ErrLoginRefused)
		}
		if l.Done == "" {
			return b.snapshot(context.WithoutCancel(ctx))
		}
	}
}

func (b *Browser) fill(ctx context.Context, selector, value string) error {
	var ok bool
	if err := b.eval(ctx, fmt.Sprintf("%s(%s, %s)", fillJS, query(selector), js(value)), &ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("headless: %s not found in the page", selector)
	}
	return nil
}

func (b *Browser) click(ctx context.Context, selector string) error {
	var ok bool
	if err := b.eval(ctx, fmt.Sprintf("%s(%s)", clickJS, query(selector)), &ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("headless: %s not found in the page", selector)
	}
	return nil
}

func HostAllowed(raw string, patterns []string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if suffix, ok := strings.CutPrefix(p, "*."); ok {
			if h == suffix || strings.HasSuffix(h, "."+suffix) {
				return true
			}
			continue
		}
		if h == p {
			return true
		}
	}
	return false
}
