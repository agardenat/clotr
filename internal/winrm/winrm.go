package winrm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/agardenat/clotr/internal/i18n"
)

const (
	nsShell       = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	resourceCmd   = nsShell + "/cmd"
	actionCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	actionDelete  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	actionCommand = nsShell + "/Command"
	actionSend    = nsShell + "/Send"
	actionReceive = nsShell + "/Receive"
	actionSignal  = nsShell + "/Signal"
	signalStop    = nsShell + "/signal/terminate"
	stateDone     = nsShell + "/CommandState/Done"
	faultTimedOut = "2150858793"
)

type Transport interface {
	Post(ctx context.Context, body []byte) (status int, resp []byte, err error)
}

type Result struct {
	Stdout    string
	Stderr    string
	Exit      int
	Truncated bool
}

type Fault struct {
	Status  int
	Code    string
	Subcode string
	Reason  string
}

func (f *Fault) Error() string {
	msg := strings.TrimSpace(f.Reason)
	if msg == "" {
		msg = f.Subcode
	}
	if f.Code != "" {
		return i18n.T("winrm.fault", f.Status, f.Code, msg)
	}
	return i18n.T("winrm.fault_nocode", f.Status, msg)
}

var ErrUnauthorized error = i18n.Key("winrm.unauthorized")

type Client struct {
	URL     string
	T       Transport
	Timeout int
}

func (c *Client) timeout() int {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 20
}

func (c *Client) RunPowerShell(ctx context.Context, script string, maxBytes int) (Result, error) {
	shell, err := c.createShell(ctx)
	if err != nil {
		return Result{}, err
	}
	defer c.call(context.WithoutCancel(ctx), actionDelete, shell, "", "")
	args := []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"}
	cmd, err := c.command(ctx, shell, "powershell.exe", args)
	if err != nil {
		return Result{}, err
	}
	in := script
	if !strings.HasSuffix(in, "\n") {
		in += "\r\n"
	}
	body := `<rsp:Send><rsp:Stream Name="stdin" CommandId="` + esc(cmd) + `" End="true">` + base64.StdEncoding.EncodeToString([]byte(in)) + `</rsp:Stream></rsp:Send>`
	if _, err := c.call(ctx, actionSend, shell, "", body); err != nil {
		return Result{}, err
	}
	res, done, err := c.receive(ctx, shell, cmd, maxBytes)
	if !done {
		sig := `<rsp:Signal CommandId="` + esc(cmd) + `"><rsp:Code>` + signalStop + `</rsp:Code></rsp:Signal>`
		_, _ = c.call(context.WithoutCancel(ctx), actionSignal, shell, "", sig)
	}
	if err != nil {
		return Result{}, err
	}
	res.Stderr = CleanCLIXML(res.Stderr)
	return res, nil
}

func (c *Client) createShell(ctx context.Context) (string, error) {
	opts := `<w:OptionSet><w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>`
	body := `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	r, err := c.call(ctx, actionCreate, "", opts, body)
	if err != nil {
		return "", err
	}
	if r.shellID == "" {
		return "", i18n.E("winrm.no_shell")
	}
	return r.shellID, nil
}

func (c *Client) command(ctx context.Context, shell, prog string, args []string) (string, error) {
	opts := `<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">FALSE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">TRUE</w:Option></w:OptionSet>`
	var b strings.Builder
	b.WriteString(`<rsp:CommandLine><rsp:Command>` + esc(prog) + `</rsp:Command>`)
	for _, a := range args {
		b.WriteString(`<rsp:Arguments>` + esc(a) + `</rsp:Arguments>`)
	}
	b.WriteString(`</rsp:CommandLine>`)
	r, err := c.call(ctx, actionCommand, shell, opts, b.String())
	if err != nil {
		return "", err
	}
	if r.commandID == "" {
		return "", i18n.E("winrm.no_command")
	}
	return r.commandID, nil
}

func (c *Client) receive(ctx context.Context, shell, cmd string, maxBytes int) (Result, bool, error) {
	var out, errb bytes.Buffer
	res := Result{}
	body := `<rsp:Receive><rsp:DesiredStream CommandId="` + esc(cmd) + `">stdout stderr</rsp:DesiredStream></rsp:Receive>`
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, false, err
		}
		r, err := c.call(ctx, actionReceive, shell, "", body)
		var f *Fault
		if errors.As(err, &f) && f.Code == faultTimedOut {
			continue
		}
		if err != nil {
			return Result{}, false, err
		}
		for _, s := range r.streams {
			switch s.name {
			case "stdout":
				out.Write(s.data)
			case "stderr":
				errb.Write(s.data)
			}
		}
		if maxBytes > 0 && out.Len() > maxBytes {
			res.Stdout, res.Stderr, res.Truncated = out.String()[:maxBytes], errb.String(), true
			return res, false, nil
		}
		if r.done {
			res.Stdout, res.Stderr, res.Exit = out.String(), errb.String(), r.exit
			return res, true, nil
		}
	}
}

type reply struct {
	shellID   string
	commandID string
	streams   []stream
	done      bool
	exit      int
}

type stream struct {
	name string
	data []byte
}

func (c *Client) call(ctx context.Context, action, shell, opts, body string) (reply, error) {
	env := c.envelope(action, shell, opts, body)
	status, resp, err := c.T.Post(ctx, []byte(env))
	if err != nil {
		return reply{}, err
	}
	if status == 401 {
		return reply{}, ErrUnauthorized
	}
	r, f, err := parse(resp)
	if f != nil {
		f.Status = status
		return reply{}, f
	}
	if err != nil {
		return reply{}, i18n.E("winrm.unreadable", status, err)
	}
	if status != 200 {
		return reply{}, i18n.E("winrm.status", status)
	}
	return r, nil
}

func (c *Client) envelope(action, shell, opts, body string) string {
	var b strings.Builder
	b.WriteString(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:rsp="` + nsShell + `"><s:Header>`)
	b.WriteString(`<a:To>` + esc(c.URL) + `</a:To>`)
	b.WriteString(`<w:ResourceURI s:mustUnderstand="true">` + resourceCmd + `</w:ResourceURI>`)
	b.WriteString(`<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>`)
	b.WriteString(`<a:Action s:mustUnderstand="true">` + action + `</a:Action>`)
	b.WriteString(`<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>`)
	b.WriteString(`<a:MessageID>uuid:` + uuid() + `</a:MessageID>`)
	b.WriteString(`<w:Locale xml:lang="en-US" s:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>`)
	b.WriteString(`<w:OperationTimeout>PT` + strconv.Itoa(c.timeout()) + `S</w:OperationTimeout>`)
	if shell != "" {
		b.WriteString(`<w:SelectorSet><w:Selector Name="ShellId">` + esc(shell) + `</w:Selector></w:SelectorSet>`)
	}
	b.WriteString(opts)
	b.WriteString(`</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`)
	return b.String()
}

func parse(data []byte) (reply, *Fault, error) {
	var r reply
	var f *Fault
	dec := xml.NewDecoder(bytes.NewReader(data))
	var stack []xml.StartElement
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return r, f, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Copy())
			text.Reset()
			switch t.Name.Local {
			case "Fault":
				f = &Fault{}
			case "WSManFault":
				if f != nil {
					f.Code = attr(t, "Code")
				}
			case "CommandState":
				if attr(t, "State") == stateDone {
					r.done = true
				}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			el := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			v := strings.TrimSpace(text.String())
			switch el.Name.Local {
			case "ShellId":
				r.shellID = v
			case "Selector":
				if attr(el, "Name") == "ShellId" && r.shellID == "" {
					r.shellID = v
				}
			case "CommandId":
				r.commandID = v
			case "ExitCode":
				if n, err := strconv.Atoi(v); err == nil {
					r.exit = n
				}
			case "Stream":
				if v != "" {
					d, err := base64.StdEncoding.DecodeString(v)
					if err != nil {
						return r, f, err
					}
					r.streams = append(r.streams, stream{name: attr(el, "Name"), data: d})
				}
			case "Value":
				if f != nil && len(stack) > 0 && stack[len(stack)-1].Name.Local == "Subcode" {
					f.Subcode = v
				}
			case "Text":
				if f != nil && f.Reason == "" {
					f.Reason = v
				}
			case "Message":
				if f != nil && v != "" {
					f.Reason = v
				}
			}
			text.Reset()
		}
	}
	return r, f, nil
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return strings.ToUpper(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32])
}

func CleanCLIXML(s string) string {
	const head = "#< CLIXML"
	if !strings.HasPrefix(strings.TrimSpace(s), head) {
		return s
	}
	body := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), head))
	dec := xml.NewDecoder(strings.NewReader("<r>" + body + "</r>"))
	var b strings.Builder
	in := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			in = t.Name.Local == "S" && attr(t, "S") == "Error"
		case xml.CharData:
			if in {
				b.WriteString(decodeEscapes(string(t)))
			}
		case xml.EndElement:
			in = false
		}
	}
	return b.String()
}

func decodeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+7 <= len(s) && s[i] == '_' && s[i+1] == 'x' && s[i+6] == '_' {
			if n, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
				b.WriteRune(rune(n))
				i += 7
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
