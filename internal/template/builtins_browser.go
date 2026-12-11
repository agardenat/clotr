package template

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/headless"
	"github.com/agardenat/clotr/internal/i18n"
)

var browserOptionKeys = []string{"allow", "chrome", "proxy", "lang", "timeout", "max_bytes", "login", "auth"}

var browserLoginKeys = []string{"url", "user", "next", "password", "submit", "done"}

const defaultBrowserMaxBytes = 256 << 10

type browserConn struct {
	name     string
	allow    []string
	opts     headless.Options
	maxBytes int
	login    *headless.Login
	auth     options

	mu       sync.Mutex
	b        browserReader
	loggedIn bool
	cred     *creds.Pair
	stale    bool
}

type browserReader interface {
	Read(ctx context.Context, u string, w headless.Wait) (headless.Page, error)
	Present(ctx context.Context, selector string) (bool, error)
	Login(ctx context.Context, l headless.Login, user, pass string) (headless.Page, error)
	Close()
}

func checkBrowserOptions(name string, o options) error {
	for k := range o {
		if !slices.Contains(browserOptionKeys, k) {
			return i18n.E("tpl.browser.option", name, k, strings.Join(browserOptionKeys, ", "))
		}
	}
	for k := range o.sub("login") {
		if !slices.Contains(browserLoginKeys, k) {
			return i18n.E("tpl.browser.login_option", name, k, strings.Join(browserLoginKeys, ", "))
		}
	}
	if len(o.list("allow")) == 0 {
		return i18n.E("tpl.browser.allow", name)
	}
	return checkAuthOptions(o)
}

func newBrowserConn(name string, o options) (*browserConn, error) {
	bc := &browserConn{name: name, auth: o.sub("auth"), opts: headless.Options{Chrome: o.str("chrome"), Proxy: o.str("proxy"), Lang: o.str("lang")}}
	for _, a := range o.list("allow") {
		bc.allow = append(bc.allow, strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == ' ' })...)
	}
	if len(bc.allow) == 0 {
		return nil, i18n.E("tpl.browser.allow", name)
	}
	var err error
	if bc.opts.Timeout, err = time.ParseDuration(defaultStr(o.str("timeout"), "60s")); err != nil {
		return nil, i18n.E("tpl.browser.timeout", name, o.str("timeout"))
	}
	if bc.maxBytes, err = o.int("max_bytes", defaultBrowserMaxBytes); err != nil {
		return nil, err
	}
	if l := o.sub("login"); l.str("url") != "" {
		bc.login = &headless.Login{URL: l.str("url"), User: l.str("user"), Next: l.str("next"), Password: l.str("password"), Submit: l.str("submit"), Done: l.str("done")}
		if bc.login.User == "" || bc.login.Password == "" || bc.login.Submit == "" {
			return nil, i18n.E("tpl.browser.login", name)
		}
		if !headless.HostAllowed(bc.login.URL, bc.allow) {
			return nil, i18n.E("tpl.browser.login_host", name, bc.login.URL)
		}
		if len(bc.auth) == 0 {
			return nil, i18n.E("tpl.browser.auth", name)
		}
	}
	return bc, nil
}

func (bc *browserConn) label(instance string) string {
	return defaultStr(bc.auth.str("label"), instance+" (web)")
}

func (in *Instance) browserCreds(ctx context.Context, bc *browserConn) (creds.Pair, error) {
	a := bc.auth
	return creds.ResolveRefs(ctx, a.str("user_env"), a.str("user_vault"), a.str("password_env"), a.str("password_vault"), bc.label(in.Name))
}

func (in *Instance) browserModule() *starlarkstruct.Module {
	return &starlarkstruct.Module{Name: "browser", Members: starlark.StringDict{
		"read": starlark.NewBuiltin("browser.read", in.browserRead),
	}}
}

func (in *Instance) browserFor(cn string) (*browserConn, error) {
	if cn != "" {
		if bc, ok := in.browsers[cn]; ok {
			return bc, nil
		}
		return nil, i18n.E("tpl.browser.no_connector", in.T.Name)
	}
	for _, n := range sortedKeys(in.browsers) {
		return in.browsers[n], nil
	}
	return nil, i18n.E("tpl.browser.no_connector", in.T.Name)
}

func (in *Instance) browserRead(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var raw, cn, wait string
	var settle float64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "url", &raw, "connector?", &cn, "wait?", &wait, "settle?", &settle); err != nil {
		return nil, err
	}
	bc, err := in.browserFor(cn)
	if err != nil {
		return nil, err
	}
	if !headless.HostAllowed(raw, bc.allow) {
		return nil, i18n.E("tpl.browser.denied", raw, strings.Join(bc.allow, ", "))
	}
	ctx := threadCtx(thread)
	start := time.Now()
	p, err := in.browserPage(ctx, bc, raw, headless.Wait{Selector: wait, Settle: time.Duration(settle * float64(time.Second))})
	f := map[string]any{"tool": threadTool(thread), "connector": bc.name, "url": raw, "final_url": p.URL, "status": p.Status, "bytes": len(p.Text), "duration_ms": time.Since(start).Milliseconds()}
	if err != nil {
		f["error"] = err.Error()
	}
	in.audit("browser_read", f)
	if err != nil {
		return nil, err
	}
	truncated := false
	if len(p.Text) > bc.maxBytes {
		cut := bc.maxBytes
		for cut > 0 && !utf8.RuneStart(p.Text[cut]) {
			cut--
		}
		p.Text, truncated = p.Text[:cut], true
	}
	links := make([]starlark.Value, 0, len(p.Links))
	for _, l := range p.Links {
		links = append(links, starlarkstruct.FromStringDict(starlarkstruct.Default, starlark.StringDict{"text": starlark.String(l.Text), "href": starlark.String(l.Href)}))
	}
	return starlarkstruct.FromStringDict(starlarkstruct.Default, starlark.StringDict{
		"url":       starlark.String(p.URL),
		"status":    starlark.MakeInt(p.Status),
		"title":     starlark.String(p.Title),
		"text":      starlark.String(p.Text),
		"links":     starlark.NewList(links),
		"truncated": starlark.Bool(truncated),
	}), nil
}

func (in *Instance) browserPage(ctx context.Context, bc *browserConn, raw string, w headless.Wait) (headless.Page, error) {
	if in.browserMock != nil {
		p, err := in.browserMock(bc.name, raw)
		if err == nil && !headless.HostAllowed(p.URL, bc.allow) {
			return headless.Page{}, i18n.E("tpl.browser.redirected", raw, p.URL)
		}
		return p, err
	}
	bc.mu.Lock()
	defer bc.mu.Unlock()
	br, err := in.browserStart(ctx, bc)
	if err != nil {
		return headless.Page{}, err
	}
	if bc.login != nil && !bc.loggedIn {
		if err := in.browserLogin(ctx, bc, br); err != nil {
			return headless.Page{}, err
		}
	}
	p, err := br.Read(ctx, raw, w)
	if err != nil {
		return p, err
	}
	if bc.login != nil {
		if form, _ := br.Present(ctx, bc.login.Password); form {
			bc.loggedIn = false
			if err := in.browserLogin(ctx, bc, br); err != nil {
				return headless.Page{}, err
			}
			if p, err = br.Read(ctx, raw, w); err != nil {
				return p, err
			}
			if form, _ := br.Present(ctx, bc.login.Password); form {
				return headless.Page{}, i18n.E("tpl.browser.still_login", p.URL)
			}
		}
	}
	if !headless.HostAllowed(p.URL, bc.allow) {
		return headless.Page{}, i18n.E("tpl.browser.redirected", raw, p.URL)
	}
	return p, nil
}

func (in *Instance) browserStart(ctx context.Context, bc *browserConn) (browserReader, error) {
	if bc.b != nil {
		return bc.b, nil
	}
	b, err := headless.Start(ctx, bc.opts)
	if errors.Is(err, headless.ErrNoChrome) {
		return nil, i18n.E("tpl.browser.no_chrome")
	}
	if err != nil {
		return nil, err
	}
	bc.b = b
	return b, nil
}

func (in *Instance) browserLogin(ctx context.Context, bc *browserConn, br browserReader) error {
	if bc.cred == nil {
		cr, ok := in.creds[bc.name]
		if !ok || bc.stale {
			var err error
			if cr, err = in.browserCreds(ctx, bc); err != nil {
				return err
			}
		}
		bc.cred = &cr
	}
	cr := *bc.cred
	host := ""
	if u, err := url.Parse(bc.login.URL); err == nil {
		host = u.Hostname()
	}
	label := bc.label(in.Name)
	if err := creds.HostRefused(label, host); err != nil {
		return err
	}
	start := time.Now()
	p, err := br.Login(ctx, *bc.login, cr.User, cr.Pass)
	f := map[string]any{"connector": bc.name, "url": bc.login.URL, "user": cr.User, "final_url": p.URL, "duration_ms": time.Since(start).Milliseconds()}
	if err != nil {
		f["error"] = err.Error()
	}
	in.audit("browser_login", f)
	if errors.Is(err, headless.ErrLoginRefused) {
		msg := strings.Join(strings.Fields(p.Text), " ")
		if len(msg) > 300 {
			msg = msg[:300]
			for len(msg) > 0 && !utf8.ValidString(msg) {
				msg = msg[:len(msg)-1]
			}
		}
		creds.RejectOn(label, cr.User, cr.Pass, host, msg)
		bc.cred, bc.stale = nil, true
		return i18n.E("tpl.browser.refused", bc.login.URL, cr.User, msg)
	}
	if err != nil {
		return err
	}
	if p.URL != "" && !headless.HostAllowed(p.URL, bc.allow) {
		return i18n.E("tpl.browser.redirected", bc.login.URL, p.URL)
	}
	creds.Accept(label, cr.User, cr.Pass)
	bc.loggedIn = true
	return nil
}

func (in *Instance) closeBrowsers() {
	for _, bc := range in.browsers {
		bc.mu.Lock()
		if bc.b != nil {
			bc.b.Close()
			bc.b = nil
			bc.loggedIn = false
		}
		bc.mu.Unlock()
	}
}
