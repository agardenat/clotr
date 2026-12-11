package winrm

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

type fakeServer struct {
	actions  []string
	stdin    string
	receives int
	chunks   []string
	exit     int
	status   int
}

func action(body string) string {
	i := strings.Index(body, `<a:Action s:mustUnderstand="true">`)
	rest := body[i+len(`<a:Action s:mustUnderstand="true">`):]
	return rest[:strings.Index(rest, "<")]
}

func (f *fakeServer) Post(_ context.Context, body []byte) (int, []byte, error) {
	b := string(body)
	a := action(b)
	f.actions = append(f.actions, a[strings.LastIndex(a, "/")+1:])
	if f.status != 0 {
		return f.status, nil, nil
	}
	env := func(s string) []byte {
		return []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="` + nsShell + `" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header/><s:Body>` + s + `</s:Body></s:Envelope>`)
	}
	switch a {
	case actionCreate:
		if !strings.Contains(b, "WINRS_CODEPAGE") {
			return 500, nil, errors.New("codepage absent")
		}
		return 200, env(`<rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell>`), nil
	case actionCommand:
		if !strings.Contains(b, `<w:Selector Name="ShellId">SHELL-1</w:Selector>`) || !strings.Contains(b, "<rsp:Command>powershell.exe</rsp:Command>") || !strings.Contains(b, "<rsp:Arguments>-Command</rsp:Arguments><rsp:Arguments>-</rsp:Arguments>") {
			return 500, nil, errors.New("commande inattendue")
		}
		return 200, env(`<rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse>`), nil
	case actionSend:
		i := strings.Index(b, `End="true">`) + len(`End="true">`)
		d, _ := base64.StdEncoding.DecodeString(b[i : i+strings.Index(b[i:], "<")])
		f.stdin = string(d)
		return 200, env(`<rsp:SendResponse/>`), nil
	case actionReceive:
		f.receives++
		if f.receives == 1 {
			return 500, env(`<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="">timeout</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150858793"/></s:Detail></s:Fault>`), nil
		}
		var s strings.Builder
		s.WriteString(`<rsp:ReceiveResponse>`)
		for _, c := range f.chunks {
			s.WriteString(`<rsp:Stream Name="stdout" CommandId="CMD-1">` + base64.StdEncoding.EncodeToString([]byte(c)) + `</rsp:Stream>`)
		}
		s.WriteString(`<rsp:Stream Name="stderr" CommandId="CMD-1">` + base64.StdEncoding.EncodeToString([]byte("#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">refus_x000D__x000A_</S></Objs>")) + `</rsp:Stream>`)
		s.WriteString(`<rsp:Stream Name="stdout" CommandId="CMD-1" End="true"></rsp:Stream>`)
		s.WriteString(`<rsp:CommandState CommandId="CMD-1" State="` + stateDone + `"><rsp:ExitCode>` + strings.TrimSpace(strings.Repeat("0", 1)) + `</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
		return 200, env(s.String()), nil
	case actionSignal:
		return 200, env(`<rsp:SignalResponse/>`), nil
	case actionDelete:
		return 200, env(""), nil
	}
	return 500, nil, errors.New("action inconnue " + a)
}

func TestRunPowerShell(t *testing.T) {
	f := &fakeServer{chunks: []string{"Windows ", "Server 2019\r\n"}}
	c := &Client{URL: "https://h:5986/wsman", T: f}
	res, err := c.RunPowerShell(context.Background(), "Get-HotFix", 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "Windows Server 2019\r\n" || res.Exit != 0 || res.Truncated {
		t.Fatalf("résultat %+v", res)
	}
	if res.Stderr != "refus\r\n" {
		t.Fatalf("stderr %q", res.Stderr)
	}
	if f.stdin != "Get-HotFix\r\n" {
		t.Fatalf("stdin %q", f.stdin)
	}
	want := "Create,Command,Send,Receive,Receive,Delete"
	if got := strings.Join(f.actions, ","); got != want {
		t.Fatalf("actions %s, attendu %s", got, want)
	}
}

func TestRunPowerShellTruncated(t *testing.T) {
	f := &fakeServer{chunks: []string{strings.Repeat("x", 50)}}
	c := &Client{URL: "https://h:5986/wsman", T: f}
	res, err := c.RunPowerShell(context.Background(), "Get-Service", 10)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Stdout) != 10 {
		t.Fatalf("résultat %+v", res)
	}
	if got := strings.Join(f.actions, ","); got != "Create,Command,Send,Receive,Receive,Signal,Delete" {
		t.Fatalf("actions %s", got)
	}
}

func TestUnauthorized(t *testing.T) {
	c := &Client{URL: "https://h:5986/wsman", T: &fakeServer{status: 401}}
	_, err := c.RunPowerShell(context.Background(), "Get-HotFix", 0)
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("erreur %v", err)
	}
}

func TestFault(t *testing.T) {
	data := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:AccessDenied</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">Access is denied.</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="5" Machine="h"><f:Message>Accès refusé.</f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`)
	_, f, err := parse(data)
	if err != nil || f == nil {
		t.Fatalf("fault %v %v", f, err)
	}
	if f.Code != "5" || f.Subcode != "w:AccessDenied" || f.Reason != "Accès refusé." {
		t.Fatalf("fault %+v", f)
	}
}

func TestCleanCLIXML(t *testing.T) {
	if got := CleanCLIXML("texte simple"); got != "texte simple" {
		t.Fatal(got)
	}
	in := "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\"><T>System.Management.Automation.PSCustomObject</T></TN></Obj><S S=\"Error\">Get-Service : introuvable_x000D__x000A_</S><S S=\"Error\">ligne 2_x000D__x000A_</S></Objs>"
	if got := CleanCLIXML(in); got != "Get-Service : introuvable\r\nligne 2\r\n" {
		t.Fatalf("%q", got)
	}
}
