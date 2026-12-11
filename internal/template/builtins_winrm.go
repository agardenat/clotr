package template

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/driver/ssh"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/winrm"
)

var winrmOptionKeys = []string{"via", "port", "scheme", "path", "verify_tls", "user_prefix", "auth", "auth_scheme", "curl", "operation_timeout"}

const curlStatusMark = "clotr-http-status:"

type winrmConn struct {
	name       string
	via        string
	scheme     string
	port       int
	path       string
	verifyTLS  bool
	userPrefix string
	authScheme string
	curl       string
	timeout    int
	auth       options
}

func checkWinRMOptions(name string, o options) error {
	for k := range o {
		if !slices.Contains(winrmOptionKeys, k) {
			return i18n.E("tpl.winrm.option", name, k, strings.Join(winrmOptionKeys, ", "))
		}
	}
	return checkAuthOptions(o)
}

func newWinRMConn(name string, o options) (*winrmConn, error) {
	wc := &winrmConn{name: name, via: o.str("via"), scheme: defaultStr(o.str("scheme"), "https"), path: defaultStr(o.str("path"), "/wsman"), userPrefix: o.str("user_prefix"), authScheme: defaultStr(o.str("auth_scheme"), "ntlm"), curl: defaultStr(o.str("curl"), "curl"), auth: o.sub("auth")}
	if wc.via == "" {
		return nil, i18n.E("tpl.winrm.via", name)
	}
	if wc.scheme != "https" && wc.scheme != "http" {
		return nil, i18n.E("tpl.winrm.scheme", name, wc.scheme)
	}
	if wc.authScheme != "ntlm" && wc.authScheme != "negotiate" {
		return nil, i18n.E("tpl.winrm.auth_scheme", name, wc.authScheme)
	}
	if wc.authScheme == "ntlm" && len(wc.auth) == 0 {
		return nil, i18n.E("tpl.winrm.auth", name)
	}
	def := 5986
	if wc.scheme == "http" {
		def = 5985
	}
	var err error
	if wc.port, err = o.int("port", def); err != nil {
		return nil, err
	}
	if wc.port == 0 {
		wc.port = def
	}
	if wc.verifyTLS, err = o.bool("verify_tls", true); err != nil {
		return nil, err
	}
	if wc.timeout, err = o.int("operation_timeout", 20); err != nil {
		return nil, err
	}
	return wc, nil
}

func (wc *winrmConn) label(instance string) string {
	return defaultStr(wc.auth.str("label"), instance+" (WinRM)")
}

func (in *Instance) winrmCreds(ctx context.Context, wc *winrmConn) (creds.Pair, error) {
	a := wc.auth
	return creds.ResolveRefs(ctx, a.str("user_env"), a.str("user_vault"), a.str("password_env"), a.str("password_vault"), wc.label(in.Name))
}

func (in *Instance) winrmModule() *starlarkstruct.Module {
	return &starlarkstruct.Module{Name: "winrm", Members: starlark.StringDict{
		"powershell": starlark.NewBuiltin("winrm.powershell", in.winrmPowerShell),
	}}
}

func (in *Instance) winrmPowerShell(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var host, script, target, cn string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "host", &host, "script", &script, "target?", &target, "connector?", &cn); err != nil {
		return nil, err
	}
	wc, err := in.winrmFor(cn)
	if err != nil {
		return nil, err
	}
	t, h, err := in.sshPrepare(thread, target, host)
	if err != nil {
		return nil, err
	}
	ctx := threadCtx(thread)
	if !in.allowed(ctx, access.Exec) {
		return nil, i18n.E("tpl.access.required", "winrm powershell", access.Exec)
	}
	if err := in.authorizePowerShell(ctx, h.Name, script); err != nil {
		return nil, err
	}
	res, err := in.runWinRM(ctx, threadTool(thread), t, h, wc, script, maxRead)
	if err != nil {
		return nil, err
	}
	return resultValue(res, h.Name)
}

func (in *Instance) winrmFor(cn string) (*winrmConn, error) {
	if cn != "" {
		if wc, ok := in.winrms[cn]; ok {
			return wc, nil
		}
		return nil, i18n.E("tpl.winrm.no_connector", in.T.Name)
	}
	for _, n := range sortedKeys(in.winrms) {
		return in.winrms[n], nil
	}
	return nil, i18n.E("tpl.winrm.no_connector", in.T.Name)
}

func (in *Instance) runWinRM(ctx context.Context, tool string, t *Target, h *Host, wc *winrmConn, script string, maxBytes int) (ssh.Result, error) {
	if in.winrmMock != nil {
		return in.winrmMock(h.Name, script)
	}
	addr := defaultStr(h.IP, h.Name)
	var cr creds.Pair
	label := wc.label(in.Name)
	if wc.authScheme == "negotiate" {
		addr = h.Name
	} else {
		var ok bool
		if cr, ok = in.creds[wc.name]; !ok {
			return ssh.Result{}, i18n.E("tpl.winrm.creds", wc.name)
		}
		if err := creds.HostRefused(label, addr); err != nil {
			return ssh.Result{}, err
		}
	}
	pool, err := in.sshPool()
	if err != nil {
		return ssh.Result{}, err
	}
	ep, login, err := in.sshEndpoint(ctx, &Target{}, &Host{Name: wc.via})
	if err != nil {
		return ssh.Result{}, err
	}
	url := wc.scheme + "://" + net.JoinHostPort(addr, strconv.Itoa(wc.port)) + wc.path
	user := ""
	if wc.authScheme == "ntlm" {
		user = wc.userPrefix + cr.User
	}
	tr := &curlTransport{pool: pool, ep: ep, login: login, wc: wc, url: url, user: user, pass: cr.Pass}
	client := &winrm.Client{URL: url, T: tr, Timeout: wc.timeout}
	start := time.Now()
	r, err := client.RunPowerShell(ctx, PowerShellEnvelope+script, maxBytes)
	f := map[string]any{"tool": tool, "target": t.Name, "host": addr, "via": wc.via, "user": user, "transport": "winrm", "command": script, "duration_ms": time.Since(start).Milliseconds(), "exit": r.Exit, "bytes": len(r.Stdout)}
	if err != nil {
		f["error"] = err.Error()
	}
	in.audit("remote_exec", f)
	if errors.Is(err, winrm.ErrUnauthorized) && wc.authScheme == "ntlm" {
		creds.RejectOn(label, cr.User, cr.Pass, addr, err.Error())
	}
	if err != nil {
		return ssh.Result{}, err
	}
	return ssh.Result{Stdout: r.Stdout, Stderr: r.Stderr, Exit: r.Exit, Truncated: r.Truncated}, nil
}

type curlTransport struct {
	pool  sshExecutor
	ep    ssh.Endpoint
	login *sshLogin
	wc    *winrmConn
	url   string
	user  string
	pass  string
}

func (c *curlTransport) Post(ctx context.Context, body []byte) (int, []byte, error) {
	cmd := strings.TrimSuffix(ssh.Exec([]string{c.wc.curl, "-K", "-"}), " </dev/null")
	res, err := c.pool.ExecInput(ctx, c.ep, cmd, curlConfig(c.url, c.wc.authScheme, c.user, c.pass, c.wc.verifyTLS, c.wc.timeout, body), 4<<20)
	if err != nil {
		if c.login != nil && errors.Is(err, ssh.ErrAuth) {
			c.login.forget()
		}
		return 0, nil, err
	}
	if res.Exit != 0 {
		return 0, nil, i18n.E("winrm.curl_exit", c.url, c.wc.via, res.Exit, strings.TrimSpace(ssh.Redact(res.Stderr)))
	}
	i := strings.LastIndex(res.Stdout, curlStatusMark)
	if i < 0 {
		return 0, nil, i18n.E("winrm.curl_output", c.url, c.wc.via, strings.TrimSpace(ssh.Redact(res.Stderr)))
	}
	status, err := strconv.Atoi(strings.TrimSpace(res.Stdout[i+len(curlStatusMark):]))
	if err != nil {
		return 0, nil, i18n.E("winrm.curl_output", c.url, c.wc.via, strings.TrimSpace(ssh.Redact(res.Stderr)))
	}
	out := strings.TrimSuffix(res.Stdout[:i], "\n")
	data := []byte(out)
	if rep, ok := parseHTTPOutput([]byte(out)); ok {
		data = rep.data
	}
	if status == 401 {
		return 0, nil, fmt.Errorf("%w%s", winrm.ErrUnauthorized, i18n.T("winrm.offered", c.wc.authScheme, defaultStr(strings.Join(offeredSchemes(out), ", "), "-")))
	}
	return status, data, nil
}

func curlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s) + `"`
}

func curlConfig(url, scheme, user, pass string, verifyTLS bool, timeout int, body []byte) string {
	auth := []string{"ntlm", "user = " + curlQuote(user+":"+pass)}
	if scheme == "negotiate" {
		auth = []string{"negotiate", `user = ":"`}
	}
	lines := append([]string{"url = " + curlQuote(url)}, auth...)
	lines = append(lines,
		"include",
		"http1.1",
		`noproxy = "*"`,
		"silent",
		"show-error",
		"max-time = "+strconv.Itoa(timeout+60),
		"header = "+curlQuote("Content-Type: application/soap+xml;charset=UTF-8"),
		"data-binary = "+curlQuote(string(body)),
		"write-out = "+curlQuote("\n"+curlStatusMark+"%{http_code}\n"),
	)
	if !verifyTLS {
		lines = append(lines, "insecure")
	}
	return strings.Join(lines, "\n") + "\n"
}

func offeredSchemes(out string) []string {
	var schemes []string
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok || !strings.EqualFold(k, "www-authenticate") {
			continue
		}
		if f := strings.Fields(v); len(f) > 0 && !slices.Contains(schemes, f[0]) {
			schemes = append(schemes, f[0])
		}
	}
	return schemes
}
