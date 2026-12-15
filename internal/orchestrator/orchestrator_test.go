package orchestrator

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agardenat/clotr/internal/agent"
	"github.com/agardenat/clotr/internal/audit"
	"github.com/agardenat/clotr/internal/catalog"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/cve"
	"github.com/agardenat/clotr/internal/evidence"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/lead"
	"github.com/agardenat/clotr/internal/llm"
	"github.com/agardenat/clotr/internal/memory"
	"github.com/agardenat/clotr/internal/progress"
	"github.com/agardenat/clotr/internal/report"
	"github.com/agardenat/clotr/internal/router"
	"github.com/agardenat/clotr/internal/template"
	"github.com/agardenat/clotr/internal/testutil"
	"github.com/agardenat/clotr/internal/ticket"
	"github.com/agardenat/clotr/internal/tools"
	"github.com/agardenat/clotr/internal/tools/dns"
)

var taskID = regexp.MustCompile(`Ta tâche \(([^)]+)\)`)

const workDelay = 150 * time.Millisecond

type timeline struct {
	mu     sync.Mutex
	start  map[string]time.Time
	end    map[string]time.Time
	input  map[string]string
	system map[string]string
}

func newOrch(t *testing.T, plans []string, fail map[string]bool) (*Orchestrator, *timeline) {
	cfg, err := config.Parse([]byte(`
providers:
  - {name: p, base_url: http://x}
roles:
  planner: {tier: deep}
  collector: {tier: fast, tools: true}
  thinker: {tier: balanced}
  synthesizer: {tier: deep}
limits: {max_agents: 8, max_tasks: 5}
`))
	if err != nil {
		t.Fatal(err)
	}
	cat := &catalog.Catalog{Models: []catalog.ModelInfo{
		{Provider: "p", ID: "small", Tier: "fast", Tools: true},
		{Provider: "p", ID: "big", Tier: "deep", Tools: true},
	}}
	rt, _ := router.New(cfg, cat, nil, "")
	reg := tools.NewRegistry(1000)
	reg.Add(testutil.FakeTool{ToolName: "k8s_list", Fn: func(context.Context, json.RawMessage) (string, error) { return "ok", nil }})
	reg.Add(testutil.FakeTool{ToolName: "fs_read", Fn: func(context.Context, json.RawMessage) (string, error) { return "ok", nil }})
	tl := &timeline{start: map[string]time.Time{}, end: map[string]time.Time{}, input: map[string]string{}, system: map[string]string{}}
	var planIdx int
	var pmu sync.Mutex
	chat := &testutil.FakeChat{Fn: func(ctx context.Context, _ string, req llm.Request) (*llm.Response, error) {
		sys := req.Messages[0].Content
		user := req.Messages[1].Content
		switch {
		case strings.Contains(sys, "planificateur"):
			pmu.Lock()
			defer pmu.Unlock()
			p := plans[min(planIdx, len(plans)-1)]
			planIdx++
			tl.mu.Lock()
			tl.input["planner"] = user
			tl.mu.Unlock()
			return testutil.Reply(p), nil
		case strings.Contains(sys, "cadrage commun"):
			tl.mu.Lock()
			tl.input["frame"] = user
			tl.mu.Unlock()
			return testutil.Reply("- Variante retenue : progressive"), nil
		case strings.Contains(sys, "réponse finale"):
			tl.mu.Lock()
			tl.input["synthesizer"], tl.system["synthesizer"] = user, sys
			tl.mu.Unlock()
			return testutil.Reply("# Rapport"), nil
		}
		id := taskID.FindStringSubmatch(user)[1]
		tl.mu.Lock()
		tl.start[id] = time.Now()
		tl.input[id] = user
		tl.mu.Unlock()
		select {
		case <-time.After(workDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		tl.mu.Lock()
		tl.end[id] = time.Now()
		tl.mu.Unlock()
		if fail[id] {
			return nil, &llm.APIError{Status: 401, Body: "denied"}
		}
		return testutil.Reply(`{"findings":["[INFO] ` + id + ` vu"],"evidence":["e"],"gaps":[]}`), nil
	}}
	runner := &agent.Runner{Chat: chat, Tools: reg, Audit: audit.Nop(), Events: progress.Nop{}, MaxSteps: 3, Attempts: 1}
	mem := memory.NewStore()
	reg.Add(mem.Tools()...)
	return &Orchestrator{Cfg: cfg, Router: rt, Runner: runner, Tools: reg, Audit: audit.Nop(), Events: progress.Nop{}, Memory: mem}, tl
}

const dagPlan = "```json\n" + `{"tasks":[
 {"id":"t1","role":"collector","goal":"g1","tools":["k8s"]},
 {"id":"t2","role":"collector","goal":"g2","tools":["k8s_list"]},
 {"id":"t3","role":"collector","goal":"g3"},
 {"id":"t4","role":"thinker","goal":"g4","depends_on":["t1","t2"]}
]}` + "\n```"

func TestParallelDAG(t *testing.T) {
	o, tl := newOrch(t, []string{dagPlan}, nil)
	t0 := time.Now()
	rep, err := o.Run(context.Background(), "analyse")
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(t0)
	if elapsed > 3*workDelay {
		t.Errorf("exécution non parallèle: %v", elapsed)
	}
	for _, id := range []string{"t1", "t2", "t3"} {
		if tl.start[id].Sub(t0) > workDelay/2 {
			t.Errorf("%s démarré tardivement", id)
		}
	}
	if tl.start["t4"].Before(tl.end["t1"]) || tl.start["t4"].Before(tl.end["t2"]) {
		t.Error("t4 démarré avant ses dépendances")
	}
	if !strings.Contains(tl.input["t4"], "t1 vu") || !strings.Contains(tl.input["t4"], "t2 vu") {
		t.Errorf("résultats des dépendances absents: %s", tl.input["t4"])
	}
	if rep.Markdown != "# Rapport" || len(rep.Results) != 4 {
		t.Fatalf("%+v", rep)
	}
	if got := strings.Join(rep.Plan.Tasks[1].Tools, ","); got != "k8s_list,memory_write,memory_search" {
		t.Errorf("outils mémoire non ajoutés: %s", got)
	}
	if st := o.Memory.Stats(); st.Entries != 4 {
		t.Errorf("constats non versés en mémoire: %+v", st)
	}
	if got := strings.Join(rep.Plan.Tasks[2].Tools, ","); got != "k8s_list,fs_read,memory_write,memory_search" {
		t.Errorf("outils par défaut: %s", got)
	}
	if rep.Results[0].Model != "p/small" || rep.Results[3].Model != "p/big" {
		t.Errorf("routage: %s %s", rep.Results[0].Model, rep.Results[3].Model)
	}
}

func TestFailureIsolation(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, map[string]bool{"t2": true})
	rep, err := o.Run(context.Background(), "analyse")
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, r := range rep.Results {
		status[r.TaskID] = r.Status
	}
	if status["t2"] != "failed" || status["t1"] != "ok" || status["t3"] != "ok" || status["t4"] != "ok" {
		t.Fatalf("statuts: %v", status)
	}
	if rep.Markdown == "" {
		t.Fatal("synthèse absente")
	}
}

func TestPlanRetryAndValidation(t *testing.T) {
	o, _ := newOrch(t, []string{"pas de json", `{"tasks":[{"id":"t1","role":"collector","goal":"g"}]}`}, nil)
	p, err := o.Plan(context.Background(), "x")
	if err != nil || len(p.Tasks) != 1 {
		t.Fatalf("retry: %v %+v", err, p)
	}
	cases := map[string]string{
		`{"tasks":[]}`: "no task",
		`{"tasks":[{"id":"a","role":"planner","goal":"g"}]}`:                                                                                  "invalid role",
		`{"tasks":[{"id":"a","role":"collector","goal":"g","tools":["nope"]}]}`:                                                               "outil inconnu",
		`{"tasks":[{"id":"a","role":"thinker","goal":"g","tools":["k8s"]}]}`:                                                                  "does not use tools",
		`{"tasks":[{"id":"a","role":"collector","goal":"g","depends_on":["z"]}]}`:                                                             "invalid dependency",
		`{"tasks":[{"id":"a","role":"collector","goal":"g","depends_on":["b"]},{"id":"b","role":"collector","goal":"g","depends_on":["a"]}]}`: "cycle",
		`{"tasks":[{"id":"a","role":"collector","goal":"g"},{"id":"a","role":"collector","goal":"g"}]}`:                                       "duplicated id",
	}
	for in, want := range cases {
		var p Plan
		if err := ExtractJSON(in, &p); err != nil {
			t.Fatal(err)
		}
		if err := o.Validate(&p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, attendu %q", in, err, want)
		}
	}
}

func TestAllFailed(t *testing.T) {
	o, _ := newOrch(t, []string{`{"tasks":[{"id":"t1","role":"collector","goal":"g"}]}`}, map[string]bool{"t1": true})
	if _, err := o.Run(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "all tasks failed") {
		t.Fatalf("err=%v", err)
	}
}

func TestCancel(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), workDelay/3)
	defer cancel()
	t0 := time.Now()
	_, err := o.Run(ctx, "x")
	if err == nil || time.Since(t0) > workDelay*2 {
		t.Fatalf("annulation: err=%v durée=%v", err, time.Since(t0))
	}
}

func TestLanguageDirective(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	var systems []string
	var mu sync.Mutex
	inner := o.Runner.Chat.(*testutil.FakeChat).Fn
	o.Runner.Chat.(*testutil.FakeChat).Fn = func(ctx context.Context, p string, req llm.Request) (*llm.Response, error) {
		mu.Lock()
		systems = append(systems, req.Messages[0].Content)
		mu.Unlock()
		return inner(ctx, p, req)
	}
	o.Language = "en"
	if _, err := o.Run(context.Background(), "état du cluster"); err != nil {
		t.Fatal(err)
	}
	for _, sys := range systems {
		if !strings.Contains(sys, "in English, whatever the language of the request") {
			t.Fatalf("consigne absente: %.200s", sys)
		}
	}
	o.Language = "auto"
	if !strings.Contains(o.langDirective(), "langue de la demande") {
		t.Fatal("auto")
	}
}

func TestContinuationBeforeDependents(t *testing.T) {
	plan := `{"tasks":[{"id":"t1","role":"collector","goal":"g1","tools":["k8s"]},{"id":"t2","role":"thinker","goal":"analyse","depends_on":["t1"]}]}`
	o, tl := newOrch(t, []string{plan}, nil)
	withToolFirst(o)
	rep, err := o.Run(context.Background(), "analyse")
	if err != nil {
		t.Fatal(err)
	}
	r1 := rep.Results[0]
	if r1.Continuations != 1 || r1.Status != "ok" || r1.Steps < 2 {
		t.Fatalf("suite non exécutée: %+v", r1)
	}
	if tl.start["t2"].Before(tl.end["t1.2"]) {
		t.Error("tâche dépendante démarrée avant la suite")
	}
	if !strings.Contains(tl.input["t1.2"], "Suite de la tâche t1") || !strings.Contains(tl.input["t1.2"], "t1 vu") {
		t.Errorf("entrée de la suite: %s", tl.input["t1.2"])
	}
	if len(rep.Results) != 2 {
		t.Errorf("résultats: %d", len(rep.Results))
	}
	zero := 0
	o2, _ := newOrch(t, []string{plan}, nil)
	withToolFirst(o2)
	o2.Cfg.Limits.Continuations = &zero
	rep2, _ := o2.Run(context.Background(), "analyse")
	if rep2.Results[0].Continuations != 0 {
		t.Error("suite exécutée malgré continuations=0")
	}
	if g := strings.Join(rep2.Results[0].Gaps, "\n"); rep2.Results[0].Limit != "max_steps" || !strings.Contains(g, "investigation incomplète") {
		t.Errorf("arrêt sur limite non signalé: %+v", rep2.Results[0])
	}
}

func withToolFirst(o *Orchestrator) {
	orig := o.Runner.Chat.(*testutil.FakeChat)
	o.Runner.MaxSteps = 1
	o.Runner.Chat = &testutil.FakeChat{Fn: func(ctx context.Context, p string, req llm.Request) (*llm.Response, error) {
		if len(req.Tools) > 0 && len(req.Messages) == 2 && !strings.Contains(req.Messages[0].Content, "planificateur") {
			return testutil.Reply("", testutil.Call("k8s_list", map[string]any{})), nil
		}
		return orig.Fn(ctx, p, req)
	}}
}

func TestSynthInputCompact(t *testing.T) {
	in := synthInput([]Result{{TaskID: "t1", Role: "collector", Status: "ok", Goal: "g", Findings: []string{"[MAJEUR] disque 15 GiB [E012]"}, Evidence: []string{"[E012] prod_cm_events : texte long"}, Gaps: []string{"reste"}, Limited: true, Limit: "agent_timeout"}})
	if strings.Contains(in, "texte long") || !strings.Contains(in, "[E012]") || !strings.Contains(in, "arrêtée par agent_timeout") || !strings.Contains(in, "- reste") {
		t.Fatalf("entrée du synthesizer:\n%s", in)
	}
}

func TestWebToolsAndRule(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	if !strings.Contains(o.workerPrompt("collector"), "Recherche web non disponible") {
		t.Error("consigne sans recherche web absente")
	}
	o.Tools.Add(testutil.FakeTool{ToolName: "mcp_search_web_search", Fn: func(context.Context, json.RawMessage) (string, error) { return "ok", nil }})
	o.WebTools = []string{"mcp_search_web_search"}
	p := Plan{Tasks: []Task{{ID: "a", Role: "collector", Goal: "g", Tools: []string{"k8s_list"}}}}
	if err := o.Validate(&p); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Tasks[0].Tools, "mcp_search_web_search") {
		t.Errorf("outil web non ajouté: %v", p.Tasks[0].Tools)
	}
	if w := o.workerPrompt("collector"); !strings.Contains(w, "Recherche web disponible") || !strings.Contains(w, "identifiant interne") || !strings.Contains(w, "Reste factuel") {
		t.Errorf("consigne web:\n%s", w)
	}
}

func TestExtractJSONRepairsCommonDefects(t *testing.T) {
	in := "{\"findings\":[\"grep -E 'ERROR\\s+Audit' sur C:\\data\",\"ligne 1\nligne 2\"],\"gaps\":[\"tab\there\"]}"
	var p struct {
		Findings []string `json:"findings"`
		Gaps     []string `json:"gaps"`
	}
	if err := ExtractJSON(in, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Findings) != 2 || p.Findings[0] != `grep -E 'ERROR\s+Audit' sur C:\data` || p.Findings[1] != "ligne 1\nligne 2" || p.Gaps[0] != "tab\there" {
		t.Fatalf("réparation: %q %q", p.Findings, p.Gaps)
	}
}

func TestExtractJSONClosesUnterminated(t *testing.T) {
	var p struct {
		Findings []string `json:"findings"`
		Gaps     []string `json:"gaps"`
	}
	for _, in := range []string{`{"findings":["a"],"gaps":["b"]`, `{"findings":["a {x}"],"gaps":["b"]`} {
		if err := ExtractJSON(in, &p); err != nil || len(p.Findings) != 1 || p.Gaps[0] != "b" {
			t.Fatalf("%s: %v %+v", in, err, p)
		}
	}
}

func TestMarkUnproven(t *testing.T) {
	ev := evidence.Open(t.TempDir(), 1)
	id := ev.Add("t1", "prod_ssh_disk", `{}`, "/var 77%", nil)
	f := []string{"[MAJEUR] /var à 77 % [" + id + "]", "[MAJEUR] index sur le stockage partagé [#148]", "[INFO] cite une preuve inventée [E999]"}
	if n := markUnproven(ev, f); n != 2 || strings.HasPrefix(f[0], UnprovenTag) || !strings.HasPrefix(f[1], UnprovenTag) || !strings.HasPrefix(f[2], UnprovenTag) {
		t.Fatalf("%d %q", n, f)
	}
	if markUnproven(ev, f) != 0 {
		t.Fatal("double marquage")
	}
}

func TestFlagNoteBackedByEvidence(t *testing.T) {
	ev := evidence.Open(t.TempDir(), 1)
	id := ev.Add("t1", "prod_ssh_disk", `{}`, "/var 77%", nil)
	out, n := flagNoteOnlyLines("- /var à 77 % [#290]", ev, map[string]string{"290": "df /var 77 % [" + id + "]"})
	if n != 0 || strings.Contains(out, "⚠") {
		t.Fatalf("note étayée signalée: %s", out)
	}
}

func TestFlagNoteOnlyLines(t *testing.T) {
	ev := evidence.Open(t.TempDir(), 1)
	id := ev.Add("t1", "prod_ssh_disk", `{}`, "/var 77%", nil)
	md := "- /var à 77 % [" + id + "]\n- projection en 10 h [#290]\n- valeur notée (mémoire #72)\n- mixte [#290][" + id + "]\n- sans citation"
	out, n := flagNoteOnlyLines(md, ev, map[string]string{"72": "sans preuve"})
	lines := strings.Split(out, "\n")
	if n != 2 || strings.Contains(lines[0], "⚠") || !strings.Contains(lines[1], "⚠") || !strings.Contains(lines[2], "⚠") || strings.Contains(lines[3], "⚠") || strings.Contains(lines[4], "⚠") {
		t.Fatalf("%d\n%s", n, out)
	}
}

func TestVerifyMarksFindings(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	ev := evidence.Open(t.TempDir(), 1)
	id := ev.Add("t1", "prod_ssh_disk", `{}`, "/var 77%", nil)
	o.Runner.Evidence = ev
	o.Tools.Add(ev.Tool(), ev.SearchTool())
	var seen string
	o.Runner.Chat = &testutil.FakeChat{Fn: func(_ context.Context, _ string, req llm.Request) (*llm.Response, error) {
		if !strings.Contains(req.Messages[0].Content, "vérificateur") {
			t.Fatalf("appel inattendu: %s", req.Messages[0].Content[:60])
		}
		seen = req.Messages[1].Content
		return testutil.Reply(`{"verdicts":[{"n":1,"verdict":"confirmé"},{"n":2,"verdict":"non étayé","raison":"aucune mention du stockage partagé dans ` + id + `"}]}`), nil
	}}
	results := []Result{{TaskID: "t1", Status: "ok", Goal: "g", Findings: []string{
		"[MAJEUR] /var à 77 % [" + id + "]",
		"[CRITIQUE] index sur le stockage partagé [" + id + "]",
		"[INFO] détail [" + id + "]",
	}}}
	o.Verify(context.Background(), results)
	f := results[0].Findings
	if !strings.HasPrefix(f[0], "[VÉRIFIÉ] [MAJEUR]") || !strings.HasPrefix(f[1], "[NON ÉTAYÉ : aucune mention du stockage partagé") || !strings.HasPrefix(f[2], "[INFO]") {
		t.Fatalf("verdicts: %q", f)
	}
	if strings.Contains(seen, "[INFO]") || !strings.Contains(seen, "2. [CRITIQUE]") {
		t.Fatalf("entrée du vérificateur: %s", seen)
	}
	if notes := o.Memory.All(); len(notes) == 0 || notes[len(notes)-1].Kind != "verification" {
		t.Fatalf("verdict non enregistré en mémoire: %+v", notes)
	}
}

func TestConcludeNowAbandonsVerification(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	ev := evidence.Open(t.TempDir(), 1)
	id := ev.Add("t1", "prod_ssh_disk", `{}`, "/var 77%", nil)
	o.Runner.Evidence = ev
	o.Tools.Add(ev.Tool(), ev.SearchTool())
	started := make(chan struct{}, 1)
	o.Runner.Chat = &testutil.FakeChat{Fn: func(ctx context.Context, _ string, _ llm.Request) (*llm.Response, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	results := []Result{{TaskID: "t1", Status: "ok", Goal: "g", Findings: []string{"[MAJEUR] /var à 77 % [" + id + "]"}}}
	go func() {
		<-started
		o.ConcludeNow()
	}()
	done := make(chan struct{})
	go func() {
		o.Verify(context.Background(), results)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("vérification non abandonnée après la demande de conclusion")
	}
	if results[0].Findings[0] != "[MAJEUR] /var à 77 % ["+id+"]" {
		t.Fatalf("constat modifié: %q", results[0].Findings[0])
	}
	if o.stopVerify.Load() != nil {
		t.Fatal("annulation des vérifications restée enregistrée")
	}
	o.Verify(context.Background(), results)
}

func TestCheckVerdicts(t *testing.T) {
	if p := checkVerdicts(`{"verdicts":[{"n":1,"verdict":"Confirmée"},{"n":2,"verdict":"partielle","raison":"x"},{"n":3,"verdict":"non etayé"}]}`, 3); p != "" {
		t.Fatalf("variantes refusées: %s", p)
	}
	if p := checkVerdicts(`{"verdicts":[{"n":1,"verdict":"confirmé"},{"n":3,"verdict":"peut-être"}]}`, 3); !strings.Contains(p, "n° 2, 3") || !strings.Contains(p, `3 ("peut-être")`) {
		t.Fatalf("manquants: %s", p)
	}
	if p := checkVerdicts(`{"verdicts":[{"n":1,"verdict":"confirmé" "raison":"x"}]}`, 1); !strings.Contains(p, "JSON valide") {
		t.Fatalf("JSON invalide non signalé: %s", p)
	}
	if p := checkWorker(nil)(`<|channel|>commentary to=functions.prod_get{"path": "/clusters"}<|call|>`); !strings.Contains(p, "ni findings") {
		t.Fatalf("appel d'outil en texte accepté: %q", p)
	}
	if checkWorker(nil)(`{"findings":["a"]`) != "" || checkWorker(nil)("pas de json") == "" {
		t.Fatal("contrôle JSON des sous-agents")
	}
	ev := evidence.Open(t.TempDir(), 2)
	id := ev.Add("t1", "prod_metrics", `{}`, "load_1 0.1", nil)
	check := checkWorker(ev)
	if p := check(`{"findings":["[INFO] charge faible"],"evidence":["[` + id + `] load"]}`); !strings.Contains(p, "1. [INFO] charge faible") {
		t.Fatalf("constat sans citation accepté: %q", p)
	}
	if p := check(`{"findings":["[INFO] charge faible [` + id + `]"],"evidence":[]}`); p != "" {
		t.Fatalf("constat cité refusé: %q", p)
	}
}

func TestDirect(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	o.Runner.Evidence = evidence.Open(t.TempDir(), 1)
	var mu sync.Mutex
	var systems []string
	o.Runner.Chat = &testutil.FakeChat{Fn: func(_ context.Context, _ string, req llm.Request) (*llm.Response, error) {
		mu.Lock()
		systems = append(systems, req.Messages[0].Content)
		mu.Unlock()
		if req.Messages[len(req.Messages)-1].Role != "tool" {
			return testutil.Reply("", testutil.Call("k8s_list", map[string]string{"resource": "nodes"})), nil
		}
		req.OnContent("3 nœuds Ready [E001].")
		return testutil.Reply("3 nœuds Ready [E001]."), nil
	}}
	var live []string
	o.OnAnswer = func(s string) { live = append(live, s) }
	if rep, err := o.Direct(context.Background(), "combien de nœuds ?", ""); err != nil || strings.TrimSpace(rep.Markdown) != "3 nœuds Ready." || !strings.Contains(systems[0], "Ce rapport ne cite aucune preuve") {
		t.Fatalf("réponse sans preuve demandée: %v %+v", err, rep)
	}
	systems, live, o.CiteEvidence = nil, nil, true
	o.Runner.Evidence = evidence.Open(t.TempDir(), 1)
	rep, err := o.Direct(context.Background(), "combien de nœuds ?", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Plan.Tasks) != 1 || rep.Plan.Tasks[0].Role != "collector" || !slices.Contains(rep.Plan.Tasks[0].Tools, "k8s_list") {
		t.Fatalf("plan: %+v", rep.Plan)
	}
	if !strings.HasPrefix(rep.Markdown, "3 nœuds Ready [E001].") || !strings.Contains(rep.Markdown, "k8s_list") || rep.Results[0].Status != "ok" || rep.Results[0].ToolCalls != 1 {
		t.Fatalf("rapport: %+v\n%s", rep.Results, rep.Markdown)
	}
	if live[len(live)-1] != "3 nœuds Ready [E001]." {
		t.Fatalf("texte en direct: %q", live)
	}
	for _, s := range systems {
		if strings.Contains(s, "planificateur") || !strings.Contains(s, "sans planification") {
			t.Fatalf("prompt: %s", s)
		}
	}
	if r, err := o.DirectRole("thinker"); err != nil || r != "thinker" {
		t.Fatalf("rôle explicite: %s %v", r, err)
	}
	if _, err := o.DirectRole("planner"); err == nil {
		t.Fatal("planner accepté comme rôle direct")
	}
}

func TestPruneSameRoleDeps(t *testing.T) {
	p := &Plan{Tasks: []Task{
		{ID: "t1", Role: "collector"},
		{ID: "t2", Role: "collector", DependsOn: []string{"t1"}},
		{ID: "t3", Role: "analyst", DependsOn: []string{"t1", "t2"}},
	}}
	dropped := pruneSameRoleDeps(p)
	if len(dropped) != 1 || dropped["t2"][0] != "t1" || len(p.Tasks[1].DependsOn) != 0 || len(p.Tasks[2].DependsOn) != 2 || !strings.Contains(p.Tasks[1].Goal, "Les résultats de t1 ne te sont pas transmis") || strings.Contains(p.Tasks[2].Goal, "transmis") {
		t.Fatalf("%v %+v", dropped, p.Tasks)
	}
}

func TestIncidentTriageBeforePlan(t *testing.T) {
	o, tl := newOrch(t, []string{dagPlan}, nil)
	o.Incident = true
	rep, err := o.Run(context.Background(), "le pool GPU ne démarre pas")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].TaskID != "t0" || rep.Results[0].Status != "ok" || len(rep.Results) != 5 {
		t.Fatalf("résultats: %+v", rep.Results)
	}
	for _, id := range []string{"t1", "t2", "t3"} {
		if tl.start[id].Before(tl.end["t0"]) {
			t.Errorf("%s démarré avant la fin du tri", id)
		}
		if !strings.Contains(tl.input[id], "t0 vu") {
			t.Errorf("%s ne reçoit pas le résultat du tri: %q", id, tl.input[id])
		}
	}
	if !strings.Contains(tl.input["planner"], "Résultat du tri d'incident") || !strings.Contains(tl.input["planner"], "t0 vu") {
		t.Fatalf("entrée du planner: %q", tl.input["planner"])
	}
	if !strings.Contains(tl.input["t0"], "Tri d'incident") {
		t.Fatalf("objectif du tri: %q", tl.input["t0"])
	}
}

func TestIncidentPlanReservesTriageID(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	o.triaged = &Result{TaskID: triageID, Status: "ok"}
	if err := o.Validate(&Plan{Tasks: []Task{{ID: "t0", Role: "collector", Goal: "g"}}}); err == nil {
		t.Fatal("id t0 accepté")
	}
	p := &Plan{Tasks: []Task{{ID: "t1", Role: "collector", Goal: "g", DependsOn: []string{"t0"}}}}
	if err := o.Validate(p); err != nil || len(p.Tasks[0].DependsOn) != 0 {
		t.Fatalf("dépendance vers le tri: %v %v", err, p.Tasks[0].DependsOn)
	}
}

func TestLimitToTriageAfterEstablishedCause(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	for _, n := range []string{"used_list", "other_list", "mcp_a"} {
		o.Tools.Add(testutil.FakeTool{ToolName: n})
	}
	o.Tools.AddGroup("used_")
	o.Tools.AddGroup("other_")
	ev := &recEvents{}
	o.Events = ev
	o.triaged = &Result{TaskID: triageID, Status: "ok", Used: []string{"used_list", "mcp_a"}}
	plan := func() *Plan {
		return &Plan{Tasks: []Task{
			{ID: "t1", Tools: []string{"used_list", "other_list", "mcp_a"}},
			{ID: "t2", Tools: []string{"other_list", "mcp_a"}},
			{ID: "t3", Tools: []string{"mcp_a"}},
			{ID: "t4", DependsOn: []string{"t1", "t2"}},
		}}
	}
	p := plan()
	o.limitToTriage(p)
	if len(p.Tasks) != 4 || len(ev.events) != 0 {
		t.Fatalf("sans cause établie: %+v", p.Tasks)
	}
	if _, err := o.Memory.Put(memory.Entry{Key: "c", Content: "cause", Kind: lead.Kind, Task: triageID, Tags: []string{lead.Established}}); err != nil {
		t.Fatal(err)
	}
	p = plan()
	o.limitToTriage(p)
	ids := []string{}
	for _, task := range p.Tasks {
		ids = append(ids, task.ID)
	}
	if strings.Join(ids, ",") != "t1,t3,t4" || strings.Join(p.Tasks[0].Tools, ",") != "used_list,mcp_a" || strings.Join(p.Tasks[2].DependsOn, ",") != "t1" {
		t.Fatalf("plan limité: %+v", p.Tasks)
	}
	if len(ev.events) != 1 || ev.events[0].Kind != "plan_limited" || !strings.Contains(ev.events[0].Detail, "used") || !strings.Contains(ev.events[0].Detail, "t2") {
		t.Fatalf("événements: %+v", ev.events)
	}
	if in := o.planInput("demande"); !strings.Contains(in, "restent utilisables : used.") {
		t.Fatalf("entrée du planner: %q", in)
	}
	o.triaged.Used = []string{"mcp_a"}
	p = plan()
	o.limitToTriage(p)
	if len(p.Tasks) != 4 {
		t.Fatalf("tri sans instance: %+v", p.Tasks)
	}
	o.triaged.Used = []string{"used_list"}
	p = &Plan{Tasks: []Task{{ID: "t1", Tools: []string{"other_list"}}}}
	o.limitToTriage(p)
	if res := o.Execute(context.Background(), "demande", p); len(p.Tasks) != 0 || len(res) != 0 {
		t.Fatalf("plan vide: %+v %+v", p.Tasks, res)
	}
}

func TestConcludeNowSkipsPendingTasks(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	o.Cfg.Limits.MaxAgents = 1
	go func() {
		time.Sleep(workDelay / 2)
		o.ConcludeNow()
	}()
	rep, err := o.Run(context.Background(), "analyse")
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, r := range rep.Results {
		status[r.TaskID] = r.Status
	}
	ran := 0
	for _, id := range []string{"t1", "t2", "t3"} {
		if status[id] == "ok" {
			ran++
		}
	}
	if ran != 1 || status["t4"] != "skipped" || rep.Markdown == "" {
		t.Fatalf("statuts %v, rapport %q", status, rep.Markdown)
	}
}

func TestTriageEndsOnEstablishedCause(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	if o.causeEstablished() != "" {
		t.Fatal("tri terminé sans cause")
	}
	_, _ = o.Memory.Put(memory.Entry{Key: "cause/t0/1", Content: "c", Kind: "lead", Task: "t0", Tags: []string{"cause", "probable"}})
	_, _ = o.Memory.Put(memory.Entry{Key: "cause/t1/1", Content: "c", Kind: "lead", Task: "t1", Tags: []string{"cause", "established"}})
	if o.causeEstablished() != "" {
		t.Fatal("tri terminé sur une cause probable ou d'une autre tâche")
	}
	_, _ = o.Memory.Put(memory.Entry{Key: "cause/t0/2", Content: "c", Kind: "lead", Task: "t0", Tags: []string{"cause", "established"}})
	if o.causeEstablished() != triageDone {
		t.Fatal("tri non terminé sur une cause établie")
	}
}

func TestAccessRuleAndDNSToolWithTasks(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	if strings.Contains(o.workerPrompt("collector"), "chaîne d'accès") {
		t.Fatal("consigne d'accès sans outil DNS")
	}
	o.Tools.Add(dns.New())
	if !strings.Contains(o.workerPrompt("collector"), "chaîne d'accès de bout en bout") || !strings.Contains(o.directPrompt("collector"), dns.ToolName) {
		t.Fatal("consigne d'accès absente")
	}
	if strings.Contains(o.workerPrompt("collector"), "_ssh_resolve") {
		t.Fatal("ssh_resolve cité sans instance SSH")
	}
	o.Tools.Add(testutil.FakeTool{ToolName: "lab_ssh_resolve", Fn: func(context.Context, json.RawMessage) (string, error) { return "", nil }})
	if !strings.Contains(o.workerPrompt("collector"), "<instance>_ssh_resolve depuis un hôte du réseau") {
		t.Fatal("ssh_resolve absent de la consigne")
	}
	p := &Plan{Tasks: []Task{{ID: "t1", Role: "collector", Goal: "g", Tools: []string{"k8s"}}}}
	if err := o.Validate(p); err != nil || !slices.Contains(p.Tasks[0].Tools, dns.ToolName) {
		t.Fatalf("outil DNS non ajouté: %v %v", p.Tasks[0].Tools, err)
	}
}

type recEvents struct {
	mu     sync.Mutex
	events []progress.Event
}

func (r *recEvents) Emit(e progress.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func TestJournalShowsFindingsWhenTaskEnds(t *testing.T) {
	for _, journal := range []bool{false, true} {
		o, _ := newOrch(t, []string{dagPlan}, nil)
		ev := &recEvents{}
		o.Events, o.Journal = ev, journal
		if _, err := o.Run(context.Background(), "analyse"); err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for i, e := range ev.events {
			if e.Kind != "finding" {
				continue
			}
			found[e.Task] = true
			next := slices.IndexFunc(ev.events[i+1:], func(n progress.Event) bool { return n.Task == e.Task })
			if e.Detail != "[INFO] "+e.Task+" vu" || next < 0 || ev.events[i+1+next].Kind != "done" {
				t.Fatalf("constat %d %+v, suivi de %+v", i, e, ev.events[i+1:])
			}
		}
		if journal != (len(found) == 4) || (!journal && len(found) != 0) {
			t.Fatalf("journal=%v, constats affichés pour %v", journal, found)
		}
	}
}

func TestIncidentShowsFindingsAndSavesEachResult(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	ev := &recEvents{}
	o.Events, o.Incident = ev, true
	var mu sync.Mutex
	saved := map[string]bool{}
	o.OnResult = func(r Result) {
		mu.Lock()
		defer mu.Unlock()
		saved[r.TaskID] = r.Status == "ok"
	}
	report, err := o.Run(context.Background(), "analyse")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, e := range ev.events {
		if e.Kind == "gap" {
			t.Fatalf("lacune affichée sans journal: %+v", e)
		}
		if e.Kind == "finding" {
			found[e.Task] = true
		}
	}
	if len(saved) != len(report.Results) || len(found) != len(report.Results) {
		t.Fatalf("résultats %d, sauvés %v, affichés %v", len(report.Results), saved, found)
	}
}

func TestTriageTools(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	web := testutil.FakeTool{ToolName: "mcp_web_search", Fn: func(context.Context, json.RawMessage) (string, error) { return "ok", nil }}
	o.Tools.Add(web)
	o.WebTools = []string{web.ToolName, "absent_du_registre"}
	all := o.Tools.Names()
	if got := o.triageTools(); !slices.Equal(got, all) {
		t.Fatalf("tri d'incident: %v, attendu %v", got, all)
	}
	ev := evidence.Open(t.TempDir(), 1)
	o.CVE = cve.New([]string{"CVE-2026-0001"}, o.Memory, ev, audit.Nop())
	o.Tools.Add(o.CVE.Tools()...)
	got := o.triageTools()
	for _, want := range []string{web.ToolName, cve.AdvisoryTool} {
		if !slices.Contains(got, want) {
			t.Fatalf("%s absent: %v", want, got)
		}
	}
	for _, no := range []string{"k8s_list", "fs_read", cve.ReportTool, "absent_du_registre"} {
		if slices.Contains(got, no) {
			t.Fatalf("%s offert au tri CVE: %v", no, got)
		}
	}
}

func TestCVEMode(t *testing.T) {
	o, tl := newOrch(t, []string{dagPlan}, nil)
	ev := evidence.Open(t.TempDir(), 1)
	src := ev.Add("t0", "web", "{}", "fixed in 8.2.27", nil)
	o.CVE = cve.New([]string{"CVE-2026-0001"}, o.Memory, ev, audit.Nop())
	o.Tools.Add(o.CVE.Tools()...)
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t0"})
	if _, err := o.CVE.Tools()[0].Call(ctx, json.RawMessage(`{"cve":"CVE-2026-0001","product":"PHP","affected":"< 8.2.27","fixed":"8.2.27","score":"CVSS 3.1 9.8 CRITICAL","summary":"s","mitigation":"aucun contournement publié","remediation":"PHP 8.2.27","host_component":false,"platforms":["linux"],"detection":"php -v","commands":["php -v"],"evidence":["`+src+`"]}`)); err != nil {
		t.Fatal(err)
	}
	if o.advisoriesDone() == "" {
		t.Fatal("fiches complètes non détectées")
	}
	if _, err := o.CVE.Tools()[1].Call(ctx, json.RawMessage(`{"cve":"CVE-2026-0001","asset":"k8s/prod/web","asset_type":"workload","status":"vulnerable","entry_point":"active","access":"public","conditions":"ingress public","detail":"8.2.4","evidence":["`+src+`"]}`)); err != nil {
		t.Fatal(err)
	}
	defer i18n.SetReport(i18n.Report())
	rep, err := o.Run(context.Background(), "CVE-2026-0001 sur prod")
	if err != nil {
		t.Fatal(err)
	}
	if r := rep.Results[0]; r.TaskID != "t0" || r.Role != cve.ClotrModel || tl.input["t0"] != "" || len(r.Findings) != 1 {
		t.Fatalf("t0 relancé alors que toutes les fiches existent: %+v %q", r, tl.input["t0"])
	}
	if !strings.Contains(tl.input["planner"], "Fiches CVE établies") || !strings.Contains(tl.input["planner"], "CVE-2026-0001 : PHP") {
		t.Fatalf("planner: %q", tl.input["planner"])
	}
	if !slices.Contains(rep.Plan.Tasks[1].Tools, cve.ReportTool) {
		t.Fatalf("outils: %v", rep.Plan.Tasks[1].Tools)
	}
	if !strings.Contains(tl.system["synthesizer"], "{{cve.<ID>.positives}}") || strings.Contains(tl.system["synthesizer"], "1. Conclusion (5 lignes max)") {
		t.Fatalf("modèle CVE absent du synthétiseur")
	}
	if !strings.Contains(tl.input["synthesizer"], "{{cve.CVE-2026-0001.positives}}") {
		t.Fatalf("blocs absents de l'entrée du synthétiseur: %q", tl.input["synthesizer"])
	}
	if !strings.HasPrefix(rep.Markdown, "# Rapport") || !strings.Contains(rep.Markdown, "## Données CVE") || !strings.Contains(rep.Markdown, "**🚨 k8s/prod/web** (workload)") {
		t.Fatalf("rapport: %s", rep.Markdown)
	}
	if !strings.Contains(o.incidentRule(), "Mode CVE") {
		t.Fatal("consigne CVE absente")
	}

	o2, tl2 := newOrch(t, []string{dagPlan}, nil)
	o2.CVE = cve.New([]string{"CVE-2026-0002"}, o2.Memory, evidence.Open(t.TempDir(), 1), audit.Nop())
	o2.Tools.Add(o2.CVE.Tools()...)
	if _, err := o2.Run(context.Background(), "CVE-2026-0002 sur prod"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tl2.input["t0"], "Fiches, avant toute planification") || !strings.Contains(tl2.input["t0"], "CVE-2026-0002") {
		t.Fatalf("t0: %q", tl2.input["t0"])
	}
}

func TestContinuationLeavesOtherTasksAlone(t *testing.T) {
	long := strings.Repeat("é", 300)
	plan := []Task{
		{ID: "t1", Goal: "décrire"},
		{ID: "t2", Goal: "matrice de compatibilité"},
		{ID: "t3", Goal: long},
		{ID: "t4", Goal: "synthèse", DependsOn: []string{"t1"}},
	}
	c := continuationTask(plan[0], 2, plan)
	if c.ID != "t1.2" || !strings.Contains(c.Goal, "- t2 : matrice de compatibilité") {
		t.Fatalf("objectif : %s", c.Goal)
	}
	if strings.Contains(c.Goal, "synthèse") || strings.Contains(c.Goal, "- t1 :") {
		t.Fatalf("tâche dépendante ou elle-même listée : %s", c.Goal)
	}
	if strings.Contains(c.Goal, long) || !strings.Contains(c.Goal, strings.Repeat("é", 200)+"…") {
		t.Fatalf("objectif non coupé : %s", c.Goal)
	}
	if c = continuationTask(plan[0], 2, plan[:1]); strings.Contains(c.Goal, "autres tâches") {
		t.Fatalf("tâche seule : %s", c.Goal)
	}
}

type ticketSource struct{}

func (ticketSource) TicketGet(_ context.Context, id string) (*template.Ticket, error) {
	return &template.Ticket{ID: id, Kind: template.TicketIncident, Title: "ancien incident"}, nil
}

func (ticketSource) TicketSearch(context.Context, template.TicketQuery) ([]template.Ticket, error) {
	return nil, nil
}

func withTickets(t *testing.T, o *Orchestrator, main *template.Ticket) {
	t.Helper()
	ev := evidence.Open(t.TempDir(), 1)
	o.Runner.Evidence = ev
	o.Tickets = ticket.New(ticketSource{}, ev, audit.Nop())
	o.Tickets.SetMain(main)
	o.Tools.Add(o.Tickets.Tools()...)
}

func TestTicketsStepBeforeTriage(t *testing.T) {
	o, tl := newOrch(t, []string{dagPlan}, nil)
	o.Incident = true
	withTickets(t, o, &template.Ticket{ID: "TCK-1", Kind: template.TicketIncident, Title: "le pool GPU ne démarre pas", Customer: "ORG-1"})
	rep, err := o.Run(context.Background(), "TCK-1")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].TaskID != ticket.TaskID || rep.Results[1].TaskID != triageID || len(rep.Results) != 6 {
		t.Fatalf("résultats: %+v", rep.Results)
	}
	if tl.start[triageID].Before(tl.end[ticket.TaskID]) {
		t.Fatal("tri démarré avant la recherche des tickets")
	}
	if in := tl.input[ticket.TaskID]; !strings.Contains(in, "Recherche des tickets liés") || !strings.Contains(in, "du ticket TCK-1") || strings.Contains(in, "state open") {
		t.Fatalf("objectif de la recherche: %q", in)
	}
	if in := tl.input["planner"]; !strings.Contains(in, "Ticket de la demande [E001]") || !strings.Contains(in, "le pool GPU ne démarre pas") {
		t.Fatalf("entrée du planner: %q", in)
	}
	if sys := tl.system["synthesizer"]; !strings.Contains(sys, "l'analyse de l'incident") || strings.Contains(sys, "{{") || !strings.Contains(sys, "Ce rapport ne cite aucune preuve") {
		t.Fatalf("modèle de rapport: %q", sys)
	}
	if in := tl.input["synthesizer"]; strings.Contains(in, "{{ticket}}") || !strings.Contains(in, "Ticket de la demande [E001]") || strings.Contains(in, "Aucun ticket") {
		t.Fatalf("ticket transmis au synthétiseur: %q", in)
	}
	if !strings.Contains(o.modeRule(), "Ticket de la demande") {
		t.Fatal("ticket absent de la consigne des tâches")
	}
}

func TestIncidentWithoutTicketLooksForOpenTicket(t *testing.T) {
	o, _ := newOrch(t, nil, nil)
	o.Incident = true
	withTickets(t, o, nil)
	if goal := o.ticketGoal(); !strings.Contains(goal, "state open") || !strings.Contains(goal, "incidents passés") {
		t.Fatalf("objectif: %q", goal)
	}
	if got := o.fillReport("# Incident\n\n{{ticket}}\n\n## 1. Synthèse\n"); strings.Contains(got, "{{") {
		t.Fatalf("lignes de blocs restées: %q", got)
	}
}

func TestChangeModeSkipsTriage(t *testing.T) {
	o, tl := newOrch(t, []string{dagPlan}, nil)
	o.Change = true
	withTickets(t, o, &template.Ticket{ID: "TCK-2", Kind: template.TicketChange, Title: "ouvrir le port 443"})
	rep, err := o.Run(context.Background(), "TCK-2")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.TaskID == triageID {
			t.Fatal("tri d'incident lancé en mode demande de changement")
		}
	}
	if rep.Results[0].TaskID != ticket.TaskID || !strings.Contains(tl.input[ticket.TaskID], "demandes de changement passés") {
		t.Fatalf("recherche des tickets: %+v", rep.Results[0])
	}
	if in := tl.input["planner"]; !strings.Contains(in, "rien n'est modifié par ce run") || !strings.Contains(in, "La réponse attendue est courte") {
		t.Fatalf("entrée du planner: %q", in)
	}
	if sys := tl.system["synthesizer"]; !strings.Contains(sys, "l'analyse de la demande de changement") {
		t.Fatalf("modèle de rapport: %q", sys)
	}
	if rule := o.modeRule(); !strings.Contains(rule, "Mode demande de changement") || strings.Contains(rule, "Mode incident") {
		t.Fatalf("consigne des tâches: %q", rule)
	}
	if o.reportMode() != report.ModeChange {
		t.Fatal(o.reportMode())
	}
}

func TestReportLeavesRelatedTicketsOut(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  bool
		model   string
		related bool
	}{
		{"change", true, "", false},
		{"change, modèle avec le bloc", true, "# D\n\n{{ticket}}\n\n{{tickets.related}}\n", true},
		{"incident", false, "", false},
		{"incident, modèle avec le bloc", false, "# I\n\n{{ticket}}\n\n{{tickets.related}}\n", true},
	} {
		o, _ := newOrch(t, nil, nil)
		o.Change, o.Incident = tc.change, !tc.change
		withTickets(t, o, &template.Ticket{ID: "TCK-2", Kind: template.TicketChange, Title: "ouvrir le port 443"})
		if tc.model != "" {
			path := filepath.Join(t.TempDir(), "m.md")
			if err := os.WriteFile(path, []byte(tc.model), 0o600); err != nil {
				t.Fatal(err)
			}
			o.Cfg.ReportModels = map[string]string{o.reportMode(): path}
		}
		id := o.Runner.Evidence.Add(ticket.TaskID, ticket.GetTool, "{}", "TCK-9", nil)
		for _, call := range [][2]string{
			{ticket.GetTool, `{"id":"TCK-9"}`},
			{ticket.RelatedTool, `{"id":"TCK-9","relation":"similar","summary":"même port","evidence":["` + id + `"]}`},
		} {
			ts := o.Tickets.Tools()
			i := slices.IndexFunc(ts, func(tl tools.Tool) bool { return tl.Name() == call[0] })
			if _, err := ts[i].Call(context.Background(), json.RawMessage(call[1])); err != nil {
				t.Fatal(err)
			}
		}
		_, order, _ := o.reportBlocks()
		if slices.Contains(order, ticket.BlockRelated) != tc.related {
			t.Fatalf("%s : blocs %v", tc.name, order)
		}
		md := "# T\n\n{{ticket}}\n"
		if strings.Contains(o.reportModel(), "{{tickets.related}}") {
			md += "\n{{tickets.related}}\n"
		}
		got := o.fillReport(md)
		if strings.Contains(got, "TCK-9") != tc.related || strings.Contains(got, "\n---\n") {
			t.Fatalf("%s :\n%s", tc.name, got)
		}
		if !strings.Contains(o.Tickets.Brief(), "TCK-9") {
			t.Fatalf("%s : ticket lié absent du contexte", tc.name)
		}
	}
}

func TestCVEPlanCoversEveryAssetInstance(t *testing.T) {
	o, _ := newOrch(t, []string{dagPlan}, nil)
	for _, n := range []string{"cdp_hosts", "vm_ssh", "win_ps", "tickets_get"} {
		o.Tools.Add(testutil.FakeTool{ToolName: n, Fn: func(context.Context, json.RawMessage) (string, error) { return "ok", nil }})
	}
	for _, g := range []string{"k8s_", "cdp_", "vm_", "win_", "tickets_", "absent_"} {
		o.Tools.AddGroup(g)
	}
	o.Platforms = map[string][]string{"k8s": {"linux"}, "cdp": {"linux"}, "vm": {"linux"}, "win": {"windows"}, "absent": {"linux"}}
	ev := evidence.Open(t.TempDir(), 1)
	src := ev.Add("t0", "web", "{}", "fixed in 1.2.1", nil)
	o.CVE = cve.New([]string{"CVE-2026-0001"}, o.Memory, ev, audit.Nop())
	o.Tools.Add(o.CVE.Tools()...)
	ctx := tools.WithCaller(context.Background(), tools.Caller{Task: "t0"})
	if _, err := o.CVE.Tools()[0].Call(ctx, json.RawMessage(`{"cve":"CVE-2026-0001","product":"lib","affected":"< 1.2.1","fixed":"1.2.1","score":"non publié","summary":"s","mitigation":"aucun contournement publié","host_component":false,"platforms":["linux"],"detection":"rpm -q lib","commands":["rpm -q lib"],"remediation":"1.2.1","evidence":["`+src+`"]}`)); err != nil {
		t.Fatal(err)
	}
	p := &Plan{Tasks: []Task{{ID: "t1", Role: "collector", Goal: "g1", Tools: []string{"k8s"}}, {ID: "t2", Role: "collector", Goal: "g2", Tools: []string{"vm_ssh"}}}}
	if err := o.validatePlan(p); err != nil {
		t.Fatal(err)
	}
	if len(p.Tasks) != 3 || p.Tasks[2].ID != "t3" || !slices.Contains(p.Tasks[2].Tools, "cdp_hosts") || !strings.Contains(p.Tasks[2].Goal, "instance cdp") || !strings.Contains(p.Tasks[2].Goal, "CVE-2026-0001") {
		t.Fatalf("instance cdp non couverte : %+v", p.Tasks)
	}
	for _, task := range p.Tasks {
		if slices.Contains(task.Tools, "win_ps") || slices.Contains(task.Tools, "tickets_get") {
			t.Fatalf("instance hors plateformes de la fiche ou sans actif couverte : %+v", task)
		}
	}
	all := &Plan{Tasks: []Task{{ID: "t1", Role: "collector", Goal: "tout"}}}
	if err := o.validatePlan(all); err != nil || len(all.Tasks) != 1 {
		t.Fatalf("tâche sans outils déjà couvrante : %+v %v", all.Tasks, err)
	}
	o.History = "tour précédent"
	refine := &Plan{Tasks: []Task{{ID: "t1", Role: "collector", Goal: "g1", Tools: []string{"k8s"}}}}
	if err := o.validatePlan(refine); err != nil || len(refine.Tasks) != 1 {
		t.Fatalf("affinage complété : %+v %v", refine.Tasks, err)
	}
}
