package template

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/driver/ssh"
)

type fakeCurl struct {
	hosts   []string
	configs []string
	stdin   string
	status  int
}

func curlValue(cfg, key string) string {
	for _, l := range strings.Split(cfg, "\n") {
		if v, ok := strings.CutPrefix(l, key+" = "); ok {
			v = strings.TrimSuffix(strings.TrimPrefix(v, `"`), `"`)
			return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n", `\r`, "\r", `\t`, "\t").Replace(v)
		}
	}
	return ""
}

func (f *fakeCurl) Close() {}

func (f *fakeCurl) ExecInput(_ context.Context, e ssh.Endpoint, cmd, stdin string, _ int) (ssh.Result, error) {
	if cmd != "exec 'curl' '-K' '-'" {
		return ssh.Result{Exit: 2, Stderr: "commande " + cmd}, nil
	}
	f.hosts = append(f.hosts, e.Host)
	f.configs = append(f.configs, stdin)
	if f.status != 0 {
		return ssh.Result{Stdout: "HTTP/1.1 401 \r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: Kerberos\r\n\r\n\n" + curlStatusMark + "401\n"}, nil
	}
	body := curlValue(stdin, "data-binary")
	var resp string
	switch {
	case strings.Contains(body, "transfer/Create"):
		resp = `<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>`
	case strings.Contains(body, "shell/Command<"):
		resp = `<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>`
	case strings.Contains(body, "shell/Send<"):
		i := strings.Index(body, `End="true">`) + len(`End="true">`)
		d, _ := base64.StdEncoding.DecodeString(body[i : i+strings.Index(body[i:], "<")])
		f.stdin = string(d)
	case strings.Contains(body, "shell/Receive<"):
		resp = `<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="C1">` + base64.StdEncoding.EncodeToString([]byte("KB5001\r\n")) + `</rsp:Stream><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`
	}
	xml := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Body>` + resp + `</s:Body></s:Envelope>`
	return ssh.Result{Stdout: "HTTP/1.1 200 \r\nContent-Type: application/soap+xml\r\n\r\n" + xml + "\n" + curlStatusMark + "200\n"}, nil
}

const winrmTemplate = `name: x
script: x.star
connectors:
  ssh: {driver: ssh, user: ops}
  win:
    driver: winrm
    via: rebond
    verify_tls: false
    user_prefix: 'DOM\'
    auth: {label: rebond partagé, user_env: W_USER, password_env: W_PASS}
`

const winrmScript = `
def discover(ctx):
    return {"targets": [{"name": "t", "kind": "hosts", "hosts": [{"name": "win1.dom.local", "ip": "10.0.0.5"}]}]}

tool(name = "run", description = "d", schema = {"type": "object"}, fn = lambda a: winrm.powershell(host = "win1.dom.local", script = a["script"]).stdout, access = "exec")
`

func TestWinRMPowerShell(t *testing.T) {
	tpl := writeTemplate(t, winrmTemplate, winrmScript)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	fc := &fakeCurl{}
	in.pool = fc
	in.creds["win"] = creds.Pair{User: "jdoe", Pass: `p"a\ss`}
	if _, offered := toolMap(in)["i_run"]; offered {
		t.Fatal("outil winrm offert sans niveau exec")
	}
	in.SetAccess(access.Exec)
	out, err := toolMap(in)["i_run"](`{"script":"Get-HotFix | Select-Object HotFixID"}`)
	if err != nil || out != "KB5001\r\n" {
		t.Fatalf("%q %v", out, err)
	}
	if fc.stdin != PowerShellEnvelope+"Get-HotFix | Select-Object HotFixID\r\n" {
		t.Fatalf("script %q", fc.stdin)
	}
	if len(fc.configs) != 5 || fc.hosts[0] != "rebond" {
		t.Fatalf("%d requêtes vers %v", len(fc.configs), fc.hosts)
	}
	cfg := fc.configs[0]
	if curlValue(cfg, "url") != "https://10.0.0.5:5986/wsman" || curlValue(cfg, "user") != `DOM\jdoe:p"a\ss` {
		t.Fatalf("config %q", cfg)
	}
	for _, l := range []string{"ntlm", "insecure", `noproxy = "*"`, "http1.1"} {
		if !strings.Contains(cfg, "\n"+l+"\n") {
			t.Fatalf("%s absent de %q", l, cfg)
		}
	}
	var questions []string
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		questions = append(questions, q)
		return access.No, nil
	}
	if _, err := toolMap(in)["i_run"](`{"script":"Stop-Service Spooler"}`); err == nil || len(questions) != 1 || !strings.Contains(questions[0], "Stop-Service Spooler") {
		t.Fatalf("%v %q", err, questions)
	}
	if len(fc.configs) != 5 {
		t.Fatalf("commande refusée envoyée : %d requêtes", len(fc.configs))
	}
}

func TestWinRMUnauthorizedHost(t *testing.T) {
	tpl := writeTemplate(t, winrmTemplate, winrmScript)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	fc := &fakeCurl{status: 401}
	in.pool = fc
	in.creds["win"] = creds.Pair{User: "jdoe", Pass: "ok"}
	creds.Accept("rebond partagé", "jdoe", "ok")
	in.SetAccess(access.Exec)
	if _, err := toolMap(in)["i_run"](`{"script":"Get-HotFix"}`); err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "Negotiate") {
		t.Fatalf("%v", err)
	}
	if _, err := toolMap(in)["i_run"](`{"script":"Get-HotFix"}`); err == nil || len(fc.configs) != 1 {
		t.Fatalf("hôte refusé retenté : %d requêtes, %v", len(fc.configs), err)
	}
}

func TestWinRMNeedsSSHConnector(t *testing.T) {
	tpl := writeTemplate(t, `name: x
script: x.star
connectors:
  win: {driver: winrm, via: rebond, auth: {password_env: W_PASS}}
`, winrmScript)
	if _, err := NewInstance("i", tpl, nil); err == nil || !strings.Contains(err.Error(), "winrm") {
		t.Fatalf("%v", err)
	}
}

func TestWinRMSpec(t *testing.T) {
	if err := checkWinRMOptions("win", options{"via": "r", "auth": map[string]any{"password_env": "P"}, "proxy": "x"}); err == nil {
		t.Fatal("option inconnue acceptée")
	}
	tpl := writeTemplate(t, "name: x\nscript: x.star\nconnectors:\n  ssh: {driver: ssh, user: ops}\n  win: {driver: winrm, via: r}\n", winrmScript)
	if _, err := NewInstance("i", tpl, nil); err == nil || !strings.Contains(err.Error(), "auth") {
		t.Fatalf("auth absent accepté en ntlm : %v", err)
	}
}

func TestWinRMNegotiate(t *testing.T) {
	tpl := writeTemplate(t, strings.Replace(winrmTemplate, "    verify_tls: false\n", "    verify_tls: false\n    auth_scheme: negotiate\n", 1), winrmScript)
	in, err := NewInstance("i", tpl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Discover(context.Background(), "", 0, true); err != nil {
		t.Fatal(err)
	}
	fc := &fakeCurl{}
	in.pool = fc
	in.SetAccess(access.Exec)
	if out, err := toolMap(in)["i_run"](`{"script":"Get-HotFix"}`); err != nil || out != "KB5001\r\n" {
		t.Fatalf("%q %v", out, err)
	}
	cfg := fc.configs[0]
	if curlValue(cfg, "url") != "https://win1.dom.local:5986/wsman" || curlValue(cfg, "user") != ":" || !strings.Contains(cfg, "\nnegotiate\n") || strings.Contains(cfg, "ntlm") {
		t.Fatalf("config %q", cfg)
	}
}
