package template

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/png"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	starjson "go.starlark.net/lib/json"
	startime "go.starlark.net/lib/time"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/agardenat/clotr/internal/access"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/driver/ssh"
	"github.com/agardenat/clotr/internal/gitsync"
	"github.com/agardenat/clotr/internal/headless"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/integrity"
)

func TestPath(t *Template) string {
	if t.ScriptPath != "" {
		return strings.TrimSuffix(t.ScriptPath, ".star") + "_test.star"
	}
	return strings.TrimSuffix(strings.TrimSuffix(t.Source, ".yaml"), ".yml") + "_test.star"
}

func RunTests(ctx context.Context, t *Template, w io.Writer) (passed, failed int, err error) {
	path := TestPath(t)
	src, err := integrity.ReadFile(path)
	if err != nil {
		return 0, 0, i18n.E("tpl.test.err", t.Name, err)
	}
	h := &testHarness{t: t}
	thread := &starlark.Thread{Name: "load", Print: func(_ *starlark.Thread, msg string) { fmt.Fprintln(w, msg) }}
	globals, err := starlark.ExecFileOptions(fileOptions, thread, path, src, h.predeclared())
	if err != nil {
		return 0, 0, fmt.Errorf("%s", scriptTrace(err))
	}
	globals.Freeze()
	var names []string
	for n, v := range globals {
		if _, ok := v.(starlark.Callable); ok && strings.HasPrefix(n, "test_") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		start := time.Now()
		th := &starlark.Thread{Name: n, Print: func(_ *starlark.Thread, msg string) { fmt.Fprintln(w, "  "+msg) }}
		th.SetLocal(localCtx, ctx)
		th.SetMaxExecutionSteps(maxScriptSteps)
		_, err := starlark.Call(th, globals[n].(starlark.Callable), nil, nil)
		if err != nil {
			failed++
			fmt.Fprintf(w, "FAIL %s (%s)\n%s\n", n, time.Since(start).Round(time.Millisecond), indent(scriptTrace(err)))
			continue
		}
		passed++
		fmt.Fprintf(w, "ok   %s (%s)\n", n, time.Since(start).Round(time.Millisecond))
	}
	return passed, failed, nil
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n  ")
}

type testHarness struct {
	t *Template
}

func (h *testHarness) predeclared() starlark.StringDict {
	return starlark.StringDict{
		"template": &starlarkstruct.Module{Name: "template", Members: starlark.StringDict{
			"instance": starlark.NewBuiltin("template.instance", h.newInstance),
		}},
		"assert":   assertModule,
		"json":     starjson.Module,
		"time":     startime.Module,
		"struct":   starlark.NewBuiltin("struct", starlarkstruct.Make),
		"sprintf":  starlark.NewBuiltin("sprintf", builtinSprintf),
		"jq":       starlark.NewBuiltin("jq", builtinJQ),
		"base64":   base64Module,
		"crypto":   cryptoModule,
		"catch":    starlark.NewBuiltin("catch", builtinCatch),
		"xml":      xmlModule,
		"zip":      zipModule,
		"markdown": markdownModule,
	}
}

func (h *testHarness) newInstance(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	name := "test"
	var params, env, files, credsD, vaultD *starlark.Dict
	var httpMock, sshMock, mcpMock, gitMock, winrmMock, browserMock starlark.Value
	var now, level, confirm string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "name?", &name, "params?", &params, "http?", &httpMock, "ssh?", &sshMock, "mcp?", &mcpMock, "env?", &env, "files?", &files, "now?", &now, "creds?", &credsD, "access?", &level, "confirm?", &confirm, "vault?", &vaultD, "git?", &gitMock, "winrm?", &winrmMock, "browser?", &browserMock); err != nil {
		return nil, err
	}
	lvl, err := access.Parse(level)
	if err != nil {
		return nil, err
	}
	given := map[string]any{}
	if params != nil {
		g, err := fromStarlark(params)
		if err != nil {
			return nil, err
		}
		given = g.(map[string]any)
	}
	in, err := NewInstance(name, h.t, given)
	if err != nil {
		return nil, err
	}
	ti := &testInstance{in: in}
	in.SetAccess(lvl)
	in.Confirm = func(_ context.Context, q string) (access.Answer, error) {
		ti.mu.Lock()
		ti.questions = append(ti.questions, q)
		ti.mu.Unlock()
		return access.ParseAnswer(confirm), nil
	}
	in.Print = func(msg string) { fmt.Println("  " + msg) }
	in.Notice = func(_, msg string) {
		ti.mu.Lock()
		ti.notices = append(ti.notices, msg)
		ti.mu.Unlock()
	}
	envMap := dictStrings(env)
	in.getenv = func(k string) string { return envMap[k] }
	vaultMap := dictStrings(vaultD)
	in.readVault = func(_ context.Context, ref string) (string, error) {
		if v, ok := vaultMap[ref]; ok {
			return v, nil
		}
		return "", i18n.E("tpl.test.vault_absent", ref)
	}
	fileMap := map[string]string{}
	for k, v := range dictStrings(files) {
		fileMap[config.ExpandHome(k)] = v
	}
	in.readFile = func(p string) ([]byte, error) {
		if v, ok := fileMap[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	in.realPath = func(p string) (string, error) {
		return p, nil
	}
	in.listDir = func(root string, depth, limit int) ([]dirEntry, bool, error) {
		return mockListDir(fileMap, root, depth, limit)
	}
	if now != "" {
		ts, err := time.Parse(time.RFC3339, now)
		if err != nil {
			return nil, fmt.Errorf("now: %w", err)
		}
		in.now = func() time.Time { return ts }
	}
	in.sleep = func(context.Context, time.Duration) error { return nil }
	in.transport = &mockTransport{ti: ti, mock: httpMock}
	in.pool = &mockSSH{ti: ti, mock: sshMock}
	in.winrmMock = func(host, script string) (ssh.Result, error) {
		return ti.mockWinRM(winrmMock, host, script)
	}
	in.browserMock = func(connector, url string) (headless.Page, error) {
		return ti.mockBrowser(browserMock, connector, url)
	}
	in.MCP = func(_ context.Context, server string) (MCPCaller, error) {
		return &mockMCP{ti: ti, mock: mcpMock, server: server}, nil
	}
	in.oauth.fixed = "test-token"
	in.SetGitRoots("/config", "/config/templates")
	in.gitSync = func(_ context.Context, url, path, ref string) gitsync.Result {
		return ti.mockGit(gitMock, url, path, ref)
	}
	given2 := dictTuples(credsD)
	for cn, hc := range in.https {
		if hc.auth == nil {
			continue
		}
		p := creds.Pair{User: "user", Pass: "pass"}
		if v, ok := given2[cn]; ok && len(v) == 2 {
			p = creds.Pair{User: v[0], Pass: v[1]}
		}
		in.creds[cn] = p
	}
	for cn := range in.winrms {
		p := creds.Pair{User: "user", Pass: "pass"}
		if v, ok := given2[cn]; ok && len(v) == 2 {
			p = creds.Pair{User: v[0], Pass: v[1]}
		}
		in.creds[cn] = p
	}
	if in.sshName != "" && len(in.conns[in.sshName].sub("auth")) > 0 {
		p := creds.Pair{User: "user", Pass: "pass"}
		if v, ok := given2[in.sshName]; ok && len(v) == 2 {
			p = creds.Pair{User: v[0], Pass: v[1]}
		}
		in.creds[in.sshName] = p
	}
	return ti, nil
}

func (ti *testInstance) mockGit(mock starlark.Value, url, path, ref string) gitsync.Result {
	if ref == "" {
		ref = "main"
	}
	ti.mu.Lock()
	ti.gitCalls = append(ti.gitCalls, map[string]any{"url": url, "path": filepath.ToSlash(path), "ref": ref})
	ti.mu.Unlock()
	r := gitsync.Result{URL: url, Path: filepath.ToSlash(path), Ref: ref, Status: gitsync.Current}
	var v starlark.Value
	switch m := mock.(type) {
	case *starlark.Dict:
		v, _, _ = m.Get(starlark.String(url))
	case starlark.Callable:
		out, err := starlark.Call(&starlark.Thread{Name: "git"}, m, starlark.Tuple{starlark.String(url), starlark.String(path), starlark.String(ref)}, nil)
		if err != nil {
			r.Status, r.Reason = gitsync.Failed, err.Error()
			return r
		}
		v = out
	}
	switch x := v.(type) {
	case starlark.String:
		r.Status = string(x)
	case *starlark.Dict:
		d := dictStrings(x)
		if d["status"] != "" {
			r.Status = d["status"]
		}
		r.From, r.To, r.Reason = d["from"], d["to"], d["reason"]
		if n, err := strconv.Atoi(d["commits"]); err == nil {
			r.Commits = n
		}
	}
	return r
}

func mockListDir(fileMap map[string]string, root string, depth, limit int) ([]dirEntry, bool, error) {
	found := map[string]dirEntry{}
	for p, content := range fileMap {
		rel, ok := strings.CutPrefix(p, root+"/")
		if !ok {
			continue
		}
		parts := strings.Split(rel, "/")
		for i := range min(len(parts), depth) {
			full := root + "/" + strings.Join(parts[:i+1], "/")
			if i == len(parts)-1 {
				found[full] = dirEntry{path: full, kind: "file", size: int64(len(content))}
			} else if _, seen := found[full]; !seen {
				found[full] = dirEntry{path: full, kind: "dir"}
			}
		}
	}
	if len(found) == 0 {
		if _, ok := fileMap[root]; !ok {
			return nil, false, os.ErrNotExist
		}
	}
	out := slices.SortedFunc(maps.Values(found), func(a, b dirEntry) int { return strings.Compare(a.path, b.path) })
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

func dictStrings(d *starlark.Dict) map[string]string {
	out := map[string]string{}
	if d == nil {
		return out
	}
	for _, it := range d.Items() {
		k, _ := starlark.AsString(it[0])
		out[k] = plain(it[1])
	}
	return out
}

func dictTuples(d *starlark.Dict) map[string][]string {
	out := map[string][]string{}
	if d == nil {
		return out
	}
	for _, it := range d.Items() {
		k, _ := starlark.AsString(it[0])
		if t, ok := it[1].(starlark.Tuple); ok {
			for _, e := range t {
				out[k] = append(out[k], plain(e))
			}
		}
	}
	return out
}

type testInstance struct {
	in        *Instance
	mu        sync.Mutex
	requests  []map[string]any
	mcpCalls  []map[string]any
	commands  []map[string]any
	questions []string
	notices   []string
	gitCalls  []map[string]any
}

func (ti *testInstance) String() string        { return "template.instance(" + ti.in.Name + ")" }
func (ti *testInstance) Type() string          { return "template.instance" }
func (ti *testInstance) Freeze()               {}
func (ti *testInstance) Truth() starlark.Bool  { return true }
func (ti *testInstance) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable") }
func (ti *testInstance) AttrNames() []string {
	return []string{"call", "cleanup", "commands", "diagram_reference", "diagram_render", "diagram_shapes", "discover", "environment", "error", "fn", "follow", "git_calls", "mcp_calls", "notices", "questions", "render", "requests", "secret_read", "startup", "ticket_get", "ticket_search", "tools", "tracked"}
}

func (ti *testInstance) Attr(name string) (starlark.Value, error) {
	switch name {
	case "discover":
		return starlark.NewBuiltin("discover", func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
				return nil, err
			}
			if err := ti.in.Discover(threadCtx(thread), "", 0, true); err != nil {
				return nil, err
			}
			return ti.in.invValue, nil
		}), nil
	case "call", "error":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var tool string
			var targs *starlark.Dict
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "tool", &tool, "args?", &targs); err != nil {
				return nil, err
			}
			raw := []byte("{}")
			if targs != nil {
				var err error
				if raw, err = starlarkJSON(targs); err != nil {
					return nil, err
				}
			}
			for _, tl := range ti.in.Tools() {
				if tl.Name() != ti.in.Name+"_"+tool {
					continue
				}
				out, err := tl.Call(threadCtx(thread), raw)
				if name == "error" {
					if err == nil {
						return starlark.String(""), nil
					}
					return starlark.String(err.Error()), nil
				}
				if err != nil {
					return nil, fmt.Errorf("%s: %w", tool, err)
				}
				return starlark.String(out), nil
			}
			return nil, i18n.E("tpl.test.tool", tool, strings.Join(ti.in.ToolNames(), ", "))
		}), nil
	case "follow":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var tool string
			var targs *starlark.Dict
			var cursor starlark.Value = starlark.None
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "tool", &tool, "args?", &targs, "cursor?", &cursor); err != nil {
				return nil, err
			}
			raw := []byte("{}")
			if targs != nil {
				var err error
				if raw, err = starlarkJSON(targs); err != nil {
					return nil, err
				}
			}
			cur, err := starlarkJSON(cursor)
			if err != nil {
				return nil, err
			}
			lines, next, err := ti.in.Follow(threadCtx(thread), tool, raw, cur)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", tool, err)
			}
			l := make([]starlark.Value, len(lines))
			for i, s := range lines {
				l[i] = starlark.String(s)
			}
			c, err := jsonToStarlark(next)
			if err != nil {
				return nil, err
			}
			d := starlark.NewDict(2)
			_ = d.SetKey(starlark.String("lines"), starlark.NewList(l))
			_ = d.SetKey(starlark.String("cursor"), c)
			return d, nil
		}), nil
	case "fn":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if len(args) == 0 {
				return nil, i18n.E("tpl.test.fn")
			}
			fname, _ := starlark.AsString(args[0])
			if ti.in.script == nil {
				return nil, i18n.E("tpl.test.no_script")
			}
			fn, ok := ti.in.script.globals[fname].(starlark.Callable)
			if !ok {
				return nil, i18n.E("tpl.test.no_func", fname)
			}
			v, err := ti.in.call(threadCtx(thread), fname, fn, args[1:]...)
			if err != nil {
				return nil, scriptErr(err)
			}
			return v, nil
		}), nil
	case "environment":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			return toStarlark(ti.in.EnvironmentLines())
		}), nil
	case "tools":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			out := map[string]any{}
			for _, tl := range ti.in.Tools() {
				out[strings.TrimPrefix(tl.Name(), ti.in.Name+"_")] = map[string]any{"description": tl.Description(), "schema": string(tl.Schema())}
			}
			return toStarlark(out)
		}), nil
	case "questions":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			ti.mu.Lock()
			defer ti.mu.Unlock()
			return toStarlark(append([]string(nil), ti.questions...))
		}), nil
	case "notices":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			ti.mu.Lock()
			defer ti.mu.Unlock()
			return toStarlark(append([]string{}, ti.notices...))
		}), nil
	case "tracked":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			return toStarlark(append([]string{}, ti.in.Tracked()...))
		}), nil
	case "cleanup":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var out []any
			for _, r := range ti.in.Cleanup(threadCtx(thread)) {
				e := ""
				if r.Err != nil {
					e = r.Err.Error()
				}
				out = append(out, map[string]any{"resource": r.Resource, "error": e})
			}
			return toStarlark(out)
		}), nil
	case "render":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var d DocumentInput
			var images *starlark.Dict
			var projects *starlark.List
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "markdown", &d.Markdown, "title?", &d.Title, "mode?", &d.Mode, "label?", &d.Label, "language?", &d.Language, "request?", &d.Request, "ticket?", &d.Ticket, "date?", &d.Date, "session?", &d.Session, "audience?", &d.Audience, "images?", &images, "projects?", &projects); err != nil {
				return nil, err
			}
			if projects != nil {
				for i := range projects.Len() {
					item, ok := projects.Index(i).(starlark.Tuple)
					if !ok || len(item) != 4 {
						return nil, fmt.Errorf("%s: projects = [(code, label, client, client_label)]", b.Name())
					}
					var f [4]string
					for k := range f {
						f[k], _ = starlark.AsString(item[k])
					}
					d.Projects = append(d.Projects, DocumentProject{Name: f[0], Label: f[1], Client: f[2], ClientLabel: f[3]})
				}
			}
			if images != nil {
				d.Images = map[string]Image{}
				for _, k := range images.Keys() {
					v, _, _ := images.Get(k)
					name, ok1 := starlark.AsString(k)
					data, ok2 := asText(v)
					if !ok1 || !ok2 {
						return nil, fmt.Errorf("%s: images = {nom: octets}", b.Name())
					}
					im := Image{Data: []byte(data)}
					if c, format, err := image.DecodeConfig(strings.NewReader(data)); err == nil {
						im.Format, im.Width, im.Height = format, c.Width, c.Height
					}
					d.Images[name] = im
				}
			}
			out, err := ti.in.RenderDocument(threadCtx(thread), d)
			if err != nil {
				return nil, err
			}
			return starlark.Bytes(out), nil
		}), nil
	case "diagram_reference", "diagram_shapes":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var query, cloud string
			var err error
			var out string
			if name == "diagram_reference" {
				if err = starlark.UnpackArgs(b.Name(), args, kwargs, "cloud", &cloud); err != nil {
					return nil, err
				}
				out, err = ti.in.DiagramReference(threadCtx(thread), cloud)
			} else {
				if err = starlark.UnpackArgs(b.Name(), args, kwargs, "query", &query, "cloud", &cloud); err != nil {
					return nil, err
				}
				out, err = ti.in.DiagramShapes(threadCtx(thread), query, cloud)
			}
			if err != nil {
				return nil, err
			}
			return starlark.String(out), nil
		}), nil
	case "diagram_render":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var specV starlark.Value
			var cloud string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "spec", &specV, "cloud", &cloud); err != nil {
				return nil, err
			}
			g, err := fromStarlark(specV)
			if err != nil {
				return nil, err
			}
			spec, ok := g.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s: spec doit être un dict", b.Name())
			}
			r, err := ti.in.DiagramRender(threadCtx(thread), cloud, spec)
			if err != nil {
				return nil, err
			}
			list := func(xs []string) *starlark.List {
				out := starlark.NewList(nil)
				for _, x := range xs {
					_ = out.Append(starlark.String(x))
				}
				return out
			}
			return starlarkstruct.FromStringDict(starlarkstruct.Default, starlark.StringDict{
				"drawio":   starlark.Bytes(r.Drawio),
				"png":      starlark.Bytes(r.PNG),
				"warnings": list(r.Warnings),
				"notes":    list(r.Notes),
			}), nil
		}), nil
	case "startup":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			if err := starlark.UnpackArgs(b.Name(), args, kwargs); err != nil {
				return nil, err
			}
			res, err := ti.in.RunStartup(threadCtx(thread))
			if err != nil {
				return nil, err
			}
			out := make([]any, 0, len(res))
			for _, r := range res {
				out = append(out, map[string]any{"url": r.URL, "path": r.Path, "ref": r.Ref, "status": r.Status, "from": r.From, "to": r.To, "commits": r.Commits, "reason": r.Reason})
			}
			return toStarlark(out)
		}), nil
	case "secret_read":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var ref string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "ref", &ref); err != nil {
				return nil, err
			}
			v, err := ti.in.SecretRead(threadCtx(thread), ref)
			if err != nil {
				return nil, err
			}
			return starlark.String(v), nil
		}), nil
	case "ticket_get":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var id string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "id", &id); err != nil {
				return nil, err
			}
			t, err := ti.in.TicketGet(threadCtx(thread), id)
			if err != nil || t == nil {
				return starlark.None, err
			}
			return ticketValue(t)
		}), nil
	case "ticket_search":
		return starlark.NewBuiltin(name, func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var q TicketQuery
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "query?", &q.Query, "kind?", &q.Kind, "state?", &q.State, "since_days?", &q.SinceDays, "limit?", &q.Limit, "customer?", &q.Customer, "all_customers?", &q.AllCustomers, "exclude?", &q.Exclude); err != nil {
				return nil, err
			}
			ts, err := ti.in.TicketSearch(threadCtx(thread), q)
			if err != nil {
				return nil, err
			}
			return ticketValue(ts)
		}), nil
	case "git_calls":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			ti.mu.Lock()
			defer ti.mu.Unlock()
			return toStarlark(append([]map[string]any(nil), ti.gitCalls...))
		}), nil
	case "mcp_calls":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			ti.mu.Lock()
			defer ti.mu.Unlock()
			return toStarlark(append([]map[string]any(nil), ti.mcpCalls...))
		}), nil
	case "requests":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			ti.mu.Lock()
			defer ti.mu.Unlock()
			return toStarlark(append([]map[string]any(nil), ti.requests...))
		}), nil
	case "commands":
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			ti.mu.Lock()
			defer ti.mu.Unlock()
			return toStarlark(append([]map[string]any(nil), ti.commands...))
		}), nil
	}
	return nil, nil
}

type mockTransport struct {
	ti   *testInstance
	mock starlark.Value
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
	}
	query := map[string]any{}
	for k, v := range req.URL.Query() {
		query[k] = strings.Join(v, ",")
	}
	headers := map[string]any{}
	for k := range req.Header {
		headers[strings.ToLower(k)] = req.Header.Get(k)
	}
	rec := map[string]any{"method": req.Method, "url": req.URL.String(), "host": req.URL.Host, "path": req.URL.Path, "query": query, "headers": headers, "body": string(body), "proxy": "", "tls": map[string]any{}}
	if ri, ok := req.Context().Value(requestInfoKey{}).(requestInfo); ok {
		rec["proxy"] = ri.proxy
		if ri.tls != nil {
			rec["tls"] = map[string]any{"ca": string(ri.tls.CAPEM), "cert": string(ri.tls.CertPEM), "key": string(ri.tls.KeyPEM), "insecure": !ri.tls.Verify}
		}
	}
	m.ti.mu.Lock()
	m.ti.requests = append(m.ti.requests, rec)
	m.ti.mu.Unlock()
	status, out, hdr, msgs, err := m.respond(rec)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") && msgs != nil {
		if status == http.StatusOK {
			status = http.StatusSwitchingProtocols
		}
		if h.Get("Sec-WebSocket-Accept") == "" {
			h.Set("Sec-WebSocket-Accept", wsAccept(req.Header.Get("Sec-WebSocket-Key")))
		}
		if p := req.Header.Get("Sec-WebSocket-Protocol"); h.Get("Sec-WebSocket-Protocol") == "" && p != "" {
			h.Set("Sec-WebSocket-Protocol", strings.TrimSpace(strings.Split(p, ",")[0]))
		}
		var buf bytes.Buffer
		for _, msg := range msgs {
			_ = encodeFrame(&buf, wsBinary, msg, false)
		}
		_ = encodeFrame(&buf, wsClose, []byte{0x03, 0xE8}, false)
		return &http.Response{StatusCode: status, Header: h, Body: &mockWS{Reader: &buf}, Request: req}, nil
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(out)), Request: req}, nil
}

type mockWS struct {
	io.Reader
}

func (m *mockWS) Write(p []byte) (int, error) { return len(p), nil }
func (m *mockWS) Close() error                { return nil }

func (m *mockTransport) respond(rec map[string]any) (int, []byte, map[string]string, [][]byte, error) {
	var resp starlark.Value
	switch mk := m.mock.(type) {
	case nil, starlark.NoneType:
		return 0, nil, nil, nil, i18n.E("tpl.test.no_http_mock")
	case *starlark.Dict:
		key := fmt.Sprintf("%s %s", rec["method"], rec["path"])
		v, found, _ := mk.Get(starlark.String(key))
		if !found {
			v, found, _ = mk.Get(starlark.String("*"))
		}
		if !found {
			return http.StatusNotFound, []byte(i18n.T("tpl.test.no_route") + key), nil, nil, nil
		}
		resp = v
		if fn, ok := v.(starlark.Callable); ok {
			r, err := callMock(fn, rec)
			if err != nil {
				return 0, nil, nil, nil, err
			}
			resp = r
		}
	case starlark.Callable:
		r, err := callMock(mk, rec)
		if err != nil {
			return 0, nil, nil, nil, err
		}
		resp = r
	default:
		return 0, nil, nil, nil, i18n.E("tpl.test.http_mock")
	}
	return decodeMockResponse(resp)
}

func callMock(fn starlark.Callable, rec map[string]any) (starlark.Value, error) {
	req, err := makeStruct(rec)
	if err != nil {
		return nil, err
	}
	th := &starlark.Thread{Name: "mock"}
	th.SetMaxExecutionSteps(maxScriptSteps)
	v, err := starlark.Call(th, fn, starlark.Tuple{req}, nil)
	if err != nil {
		return nil, fmt.Errorf("mock: %s", scriptTrace(err))
	}
	return v, nil
}

func decodeMockResponse(v starlark.Value) (int, []byte, map[string]string, [][]byte, error) {
	g, err := fromStarlark(v)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	m, ok := g.(map[string]any)
	if !ok {
		return 0, nil, nil, nil, i18n.E("tpl.test.http_response")
	}
	status := 200
	if s, ok := m["status"].(int64); ok {
		status = int(s)
	}
	var out []byte
	if j, ok := m["json"]; ok {
		raw, err := starlarkJSONAny(j)
		if err != nil {
			return 0, nil, nil, nil, err
		}
		out = raw
	} else if b, ok := m["body"].(string); ok {
		out = []byte(b)
	}
	hdr := map[string]string{}
	if h, ok := m["headers"].(map[string]any); ok {
		for k, v := range h {
			hdr[k] = fmt.Sprint(v)
		}
	}
	var msgs [][]byte
	if l, ok := m["messages"].([]any); ok {
		msgs = [][]byte{}
		for _, e := range l {
			msgs = append(msgs, []byte(fmt.Sprint(e)))
		}
	}
	return status, out, hdr, msgs, nil
}

type mockSSH struct {
	ti   *testInstance
	mock starlark.Value
}

func (m *mockSSH) Close() {}

func (m *mockSSH) ExecInput(_ context.Context, e ssh.Endpoint, cmd, stdin string, maxBytes int) (ssh.Result, error) {
	m.ti.mu.Lock()
	m.ti.commands = append(m.ti.commands, map[string]any{"host": e.Host, "user": e.User, "command": cmd, "stdin": stdin != ""})
	m.ti.mu.Unlock()
	fn, ok := m.mock.(starlark.Callable)
	if !ok {
		return ssh.Result{}, i18n.E("tpl.test.no_ssh_mock")
	}
	th := &starlark.Thread{Name: "mock-ssh"}
	th.SetMaxExecutionSteps(maxScriptSteps)
	v, err := starlark.Call(th, fn, starlark.Tuple{starlark.String(e.Host), starlark.String(cmd)}, nil)
	if err != nil {
		return ssh.Result{}, fmt.Errorf("mock ssh: %s", scriptTrace(err))
	}
	if s, ok := v.(starlark.String); ok {
		return ssh.Result{Stdout: string(s)}, nil
	}
	g, err := fromStarlark(v)
	if err != nil {
		return ssh.Result{}, err
	}
	d, ok := g.(map[string]any)
	if !ok {
		return ssh.Result{}, i18n.E("tpl.test.ssh_mock")
	}
	r := ssh.Result{}
	r.Stdout, _ = d["stdout"].(string)
	r.Stderr, _ = d["stderr"].(string)
	if x, ok := d["exit"].(int64); ok {
		r.Exit = int(x)
	}
	if maxBytes > 0 && len(r.Stdout) > maxBytes {
		r.Stdout, r.Truncated = r.Stdout[:maxBytes], true
	}
	return r, nil
}

func (ti *testInstance) mockWinRM(mock starlark.Value, host, script string) (ssh.Result, error) {
	ti.mu.Lock()
	ti.commands = append(ti.commands, map[string]any{"host": host, "command": script, "transport": "winrm"})
	ti.mu.Unlock()
	fn, ok := mock.(starlark.Callable)
	if !ok {
		return ssh.Result{}, i18n.E("tpl.test.winrm_mock")
	}
	th := &starlark.Thread{Name: "mock-winrm"}
	th.SetMaxExecutionSteps(maxScriptSteps)
	v, err := starlark.Call(th, fn, starlark.Tuple{starlark.String(host), starlark.String(script)}, nil)
	if err != nil {
		return ssh.Result{}, fmt.Errorf("mock winrm: %s", scriptTrace(err))
	}
	if s, ok := v.(starlark.String); ok {
		return ssh.Result{Stdout: string(s)}, nil
	}
	g, err := fromStarlark(v)
	if err != nil {
		return ssh.Result{}, err
	}
	d, ok := g.(map[string]any)
	if !ok {
		return ssh.Result{}, i18n.E("tpl.test.winrm_mock")
	}
	r := ssh.Result{}
	r.Stdout, _ = d["stdout"].(string)
	r.Stderr, _ = d["stderr"].(string)
	if x, ok := d["exit"].(int64); ok {
		r.Exit = int(x)
	}
	return r, nil
}

func (ti *testInstance) mockBrowser(mock starlark.Value, connector, u string) (headless.Page, error) {
	ti.mu.Lock()
	ti.commands = append(ti.commands, map[string]any{"connector": connector, "url": u, "transport": "browser"})
	ti.mu.Unlock()
	fn, ok := mock.(starlark.Callable)
	if !ok {
		return headless.Page{}, i18n.E("tpl.test.browser_mock")
	}
	th := &starlark.Thread{Name: "mock-browser"}
	th.SetMaxExecutionSteps(maxScriptSteps)
	v, err := starlark.Call(th, fn, starlark.Tuple{starlark.String(u)}, nil)
	if err != nil {
		return headless.Page{}, fmt.Errorf("mock browser: %s", scriptTrace(err))
	}
	if s, ok := v.(starlark.String); ok {
		return headless.Page{URL: u, Status: 200, Text: string(s)}, nil
	}
	g, err := fromStarlark(v)
	if err != nil {
		return headless.Page{}, err
	}
	d, ok := g.(map[string]any)
	if !ok {
		return headless.Page{}, i18n.E("tpl.test.browser_mock")
	}
	p := headless.Page{URL: u, Status: 200}
	if s, ok := d["url"].(string); ok && s != "" {
		p.URL = s
	}
	if x, ok := d["status"].(int64); ok {
		p.Status = int(x)
	}
	p.Title, _ = d["title"].(string)
	p.Text, _ = d["text"].(string)
	links, _ := d["links"].([]any)
	for _, l := range links {
		m, _ := l.(map[string]any)
		text, _ := m["text"].(string)
		href, _ := m["href"].(string)
		p.Links = append(p.Links, headless.Link{Text: text, Href: href})
	}
	return p, nil
}

func starlarkJSONAny(v any) ([]byte, error) {
	sv, err := toStarlark(v)
	if err != nil {
		return nil, err
	}
	return starlarkJSON(sv)
}

var assertModule = &starlarkstruct.Module{
	Name: "assert",
	Members: starlark.StringDict{
		"eq": starlark.NewBuiltin("assert.eq", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var x, y, msg starlark.Value
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "got", &x, "want", &y, "msg?", &msg); err != nil {
				return nil, err
			}
			eq, err := starlark.Equal(x, y)
			if err != nil {
				return nil, err
			}
			if !eq {
				return nil, i18n.E("tpl.test.eq", prefix(msg), x.String(), y.String())
			}
			return starlark.None, nil
		}),
		"true": starlark.NewBuiltin("assert.true", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var x, msg starlark.Value
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "cond", &x, "msg?", &msg); err != nil {
				return nil, err
			}
			if !x.Truth() {
				return nil, i18n.E("tpl.test.false", prefix(msg))
			}
			return starlark.None, nil
		}),
		"contains": starlark.NewBuiltin("assert.contains", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var hay, needle string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "text", &hay, "sub", &needle); err != nil {
				return nil, err
			}
			if !strings.Contains(hay, needle) {
				return nil, i18n.E("tpl.test.absent", needle, hay)
			}
			return starlark.None, nil
		}),
		"not_contains": starlark.NewBuiltin("assert.not_contains", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var hay, needle string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "text", &hay, "sub", &needle); err != nil {
				return nil, err
			}
			if strings.Contains(hay, needle) {
				return nil, i18n.E("tpl.test.present", needle, hay)
			}
			return starlark.None, nil
		}),
		"fails": starlark.NewBuiltin("assert.fails", func(thread *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var fn starlark.Callable
			var sub string
			if err := starlark.UnpackArgs(b.Name(), args, kwargs, "fn", &fn, "sub", &sub); err != nil {
				return nil, err
			}
			_, err := starlark.Call(thread, fn, nil, nil)
			if err == nil {
				return nil, i18n.E("tpl.test.no_error", sub)
			}
			if msg := scriptErr(err).Error(); !strings.Contains(msg, sub) {
				return nil, i18n.E("tpl.test.error", msg, sub)
			}
			return starlark.None, nil
		}),
	},
}

func prefix(msg starlark.Value) string {
	if msg == nil || msg == starlark.None {
		return ""
	}
	return plain(msg) + " : "
}

type mockMCP struct {
	ti     *testInstance
	mock   starlark.Value
	server string
}

func (m *mockMCP) CallTool(_ context.Context, tool string, args map[string]any) (*MCPResult, error) {
	rec := map[string]any{"server": m.server, "tool": tool, "args": args}
	m.ti.mu.Lock()
	m.ti.mcpCalls = append(m.ti.mcpCalls, rec)
	m.ti.mu.Unlock()
	fn, ok := m.mock.(starlark.Callable)
	if !ok {
		return nil, i18n.E("tpl.test.no_mcp_mock")
	}
	v, err := callMock(fn, rec)
	if err != nil {
		return nil, err
	}
	res := &MCPResult{}
	if st, ok := v.(*starlarkstruct.Struct); ok {
		for _, n := range st.AttrNames() {
			a, _ := st.Attr(n)
			switch n {
			case "text":
				res.Text, _ = starlark.AsString(a)
			case "error":
				res.IsError = bool(a.Truth())
			case "data":
				if res.Data, err = starlarkJSON(a); err != nil {
					return nil, err
				}
			default:
				return nil, i18n.E("tpl.test.mcp_mock")
			}
		}
		return res, nil
	}
	switch v.(type) {
	case *starlark.Dict, *starlark.List:
		if res.Data, err = starlarkJSON(v); err != nil {
			return nil, err
		}
		res.Text = string(res.Data)
		return res, nil
	}
	return nil, i18n.E("tpl.test.mcp_mock")
}

func ticketValue(v any) (starlark.Value, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jsonToStarlark(b)
}
