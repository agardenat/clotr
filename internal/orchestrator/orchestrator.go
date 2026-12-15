package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/agardenat/clotr/internal/agent"
	"github.com/agardenat/clotr/internal/audit"
	"github.com/agardenat/clotr/internal/catalog"
	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/cve"
	"github.com/agardenat/clotr/internal/dat"
	"github.com/agardenat/clotr/internal/evidence"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/lead"
	"github.com/agardenat/clotr/internal/memory"
	"github.com/agardenat/clotr/internal/progress"
	"github.com/agardenat/clotr/internal/report"
	"github.com/agardenat/clotr/internal/ticket"
	"github.com/agardenat/clotr/internal/tools"
	"github.com/agardenat/clotr/internal/tools/dns"
	"github.com/agardenat/clotr/internal/watch"
	"github.com/agardenat/clotr/internal/websearch"
)

var (
	thinkBlock = regexp.MustCompile(`(?s)<think>.*?</think>`)
	fence      = regexp.MustCompile("(?s)```(?:json)?\\s*(.*?)```")
)

type Router interface {
	Candidates(role string) ([]catalog.ModelInfo, error)
}

type Task struct {
	ID        string   `json:"id"`
	Role      string   `json:"role"`
	Goal      string   `json:"goal"`
	Tools     []string `json:"tools"`
	DependsOn []string `json:"depends_on"`
	label     string
}

type Plan struct {
	Tasks []Task `json:"tasks"`
	Model string `json:"model,omitempty"`
	fixed bool
}

type Result struct {
	TaskID        string   `json:"task_id"`
	Role          string   `json:"role"`
	Goal          string   `json:"goal"`
	Model         string   `json:"model,omitempty"`
	Effort        string   `json:"reasoning_effort,omitempty"`
	Status        string   `json:"status"`
	Findings      []string `json:"findings,omitempty"`
	Evidence      []string `json:"evidence,omitempty"`
	Gaps          []string `json:"gaps,omitempty"`
	Raw           string   `json:"raw,omitempty"`
	Error         string   `json:"error,omitempty"`
	Steps         int      `json:"steps"`
	Limited       bool     `json:"limited,omitempty"`
	Limit         string   `json:"limit,omitempty"`
	Continuations int      `json:"continuations,omitempty"`
	ToolCalls     int      `json:"tool_calls"`
	Cost          float64  `json:"cost"`
	Duration      string   `json:"duration"`
	Used          []string `json:"-"`
}

type Report struct {
	Plan     *Plan
	Results  []Result
	Markdown string
	Model    string
	Oral     string
}

type Orchestrator struct {
	Cfg             *config.Config
	Router          Router
	Runner          *agent.Runner
	Tools           *tools.Registry
	Audit           *audit.Logger
	Events          progress.Sink
	PrepareTools    func(ctx context.Context, tools []string)
	Environment     string
	EvidenceDisplay func(string) string
	Memory          *memory.Store
	WebTools        []string
	History         string
	Turn            int
	AfterTask       func(ctx context.Context)
	Language        string
	OnAnswer        func(text string)
	Oral            bool
	Incident        bool
	Change          bool
	Upgrade         bool
	Minutes         bool
	CiteEvidence    bool
	Watch           *watch.Store
	WatchFor        time.Duration
	Tickets         *ticket.Store
	CVE             *cve.Store
	DAT             *dat.Store
	Platforms       map[string][]string
	Journal         bool
	OnResult        func(Result)
	triaged         *Result
	procedure       *Result
	watchPrep       *Result
	capture         *Result
	resumed         *Result
	oral            string
	Resume          *Resume
	stopVerify      atomic.Pointer[context.CancelFunc]
}

const (
	triageID   = "t0"
	triageGoal = "Tri d'incident, avant toute planification. Si la demande ou le ticket donne déjà la cause et qu'elle ne demande aucun diagnostic (expiration annoncée, échéance, opération planifiée), signale-la aussitôt avec cause_report et la preuve du ticket, sans autre recherche, en te limitant à cette cause : une analyse ou une marche à suivre postée en commentaire n'établit rien et ne se reprend pas dans tes constats. Sinon, localise le composant en échec désigné par la demande (ressource, cible, hôte) ; pour un accès à une URL ou à un nom, vérifie d'abord vers quelle IP il pointe et si c'est le point d'entrée attendu. Lis ensuite son message d'erreur exact (opération en échec, code, sous-code, détails) et sa configuration effective. Dès qu'une sortie d'outil montre une cause, signale-la avec cause_report, avant toute autre recherche ; si la même sortie en montre plusieurs, signale-les toutes dans la même étape. Une piste sérieuse (élément précis de la demande, comme une IP, un nom ou un code, retrouvé dans une configuration ou un log) se signale aussi aussitôt, en status clue, puis se vérifie. Le tri se termine dès qu'une cause établie est signalée : l'explication détaillée des codes d'erreur et la recherche du correctif seront confiées aux tâches planifiées ensuite, qui partiront de ton résultat."
	triageDone = "Une cause établie est signalée : l'objectif du tri est atteint. Conclus maintenant, au format demandé, sans appeler d'outil : localisation du composant, message d'erreur exact et configuration utile, avec leurs preuves. Indique dans gaps ce qui reste à expliquer ou à corriger, pour les tâches suivantes."
)

func (o *Orchestrator) langDirective() string {
	switch o.Language {
	case "fr":
		return "Rédige toute ta production (objectifs, constats, preuves, rapport) en français, quelle que soit la langue de la demande."
	case "en":
		return "Write all of your output (goals, findings, evidence, report) in English, whatever the language of the request."
	}
	return "Rédige dans la langue de la demande."
}

func (o *Orchestrator) afterTask(ctx context.Context) {
	if o.AfterTask != nil {
		o.AfterTask(ctx)
	}
}

func (o *Orchestrator) withHistory(request string) string {
	if o.History == "" {
		return "Demande:\n" + request
	}
	return fmt.Sprintf("Nouvelle demande (affinage d'une session existante):\n%s\n\nContexte de la session:\n%s\nLa mémoire partagée contient les faits établis aux tours précédents (memory_search).", request, o.History)
}

func (o *Orchestrator) ConcludeNow() {
	o.Runner.ConcludeNow()
	if stop := o.stopVerify.Load(); stop != nil {
		(*stop)()
	}
	o.Audit.Log("conclude_requested", map[string]any{})
	o.Events.Emit(progress.Event{Kind: "concluding", Detail: i18n.T("concluding")})
}

func (o *Orchestrator) triage(ctx context.Context, request string) Result {
	goal, label, reached := triageGoal, i18n.T("triage"), o.causeEstablished
	if o.CVE != nil {
		goal, label, reached = fmt.Sprintf(cveGoal, strings.Join(o.CVE.Missing(), ", "), o.CVE.Brief()), i18n.T("cve.triage"), o.advisoriesDone
	}
	role, err := o.DirectRole("")
	if err != nil {
		return Result{TaskID: triageID, Goal: goal, Status: "failed", Error: err.Error()}
	}
	t := Task{ID: triageID, Role: role, Goal: goal, Tools: o.triageTools(), label: label}
	o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: []progress.PlanItem{{ID: t.ID, Role: t.Role, Goal: label}}})
	o.Audit.Log("triage", map[string]any{"role": role, "cve": o.CVE != nil})
	return o.runTask(ctx, request, t, nil, reached)
}

func (o *Orchestrator) ticketStep(ctx context.Context, request string) Result {
	goal := o.ticketGoal()
	role, err := o.DirectRole("")
	if err != nil {
		return Result{TaskID: ticket.TaskID, Goal: goal, Status: "failed", Error: err.Error()}
	}
	allowed := append(append(ticket.ToolNames(), evidence.ToolName, evidence.SearchName), memory.ToolNames()...)
	names := slices.DeleteFunc(o.Tools.Names(), func(n string) bool { return !slices.Contains(allowed, n) })
	t := Task{ID: ticket.TaskID, Role: role, Goal: goal, Tools: names, label: i18n.T("ticket.step")}
	o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: []progress.PlanItem{{ID: t.ID, Role: t.Role, Goal: t.label}}})
	o.Audit.Log("tickets_step", map[string]any{"role": role, "ticket": o.Tickets.Main() != nil})
	return o.runTask(ctx, request, t, nil, nil)
}

func (o *Orchestrator) ticketGoal() string {
	what, open := "incidents", ""
	if o.Change {
		what = "demandes de changement"
	}
	source := "de la demande"
	if m := o.Tickets.Main(); m != nil {
		source = "de la demande et du ticket " + m.ID
	} else if o.Incident {
		open = " Commence par chercher un ticket ouvert récent (state open, since_days 7) qui porte sur ce même incident : s'il en existe un, enregistre-le avec " + ticket.RelatedTool + " en relation current ; s'il n'y en a pas, dis-le dans tes constats."
	}
	return "Recherche des tickets liés, avant toute investigation de l'infrastructure." + open + " Avec " + ticket.SearchTool + " (requêtes courtes tirées " + source + " : composant, message d'erreur sans identifiant variable, nom de ressource), cherche les " + what + " passés semblables, en commençant chez le même client, puis tous clients confondus (all_customers) sur le composant ou le message d'erreur si aucun ticket résolu décrivant la manipulation faite n'est trouvé ; un ticket encore ouvert ne suffit pas. Lis avec " + ticket.GetTool + " ceux qui paraissent pertinents et enregistre chaque ticket réellement lié avec " + ticket.RelatedTool + " (relation similar), avec la résolution appliquée telle que le ticket la décrit. Tes seuls outils sont ceux des tickets : n'investigue pas l'infrastructure, les tâches suivantes le feront à partir de ton résultat. Arrête dès que les recherches n'apportent plus de ticket pertinent. findings : un constat par ticket lié (identifiant, point commun, résolution) avec sa preuve ; gaps : ce qui n'a pas pu être cherché."
}

const (
	cveCoverGoal   = "Vérifier %s sur les actifs portés par l'instance %s, qu'aucune autre tâche ne couvre : inventorier ses actifs susceptibles de contenir le composant (hôtes et leurs paquets, logiciel géré par l'instance avec ses répertoires d'installation, les environnements et bibliothèques qu'il embarque, workloads et images), mesurer sur chaque actif touché le point d'entrée nommé par l'exposition de la fiche puis y chercher les indicateurs de la fiche quand elle en publie, et signaler chacun avec cve_report. " + sharedHostRule
	sharedHostRule = "Un hôte porté aussi par une autre instance se vérifie dans chacune pour ce qu'elle apporte : son système et ses paquets une seule fois, le logiciel qu'une instance de produit y gère (répertoires d'installation, environnements et bibliothèques embarqués, services exposés) dans la tâche de cette instance, signalé sous le nom de cette instance."
	cveGoal        = "Fiches, avant toute planification, pour chacun des sujets %s : enregistre la fiche de chaque sujet avec cve_advisory. Procédure fixe : clotr a déjà interrogé les sources officielles (CVE.org, NVD, CISA KEV, EPSS, GitHub, distributions, avis de l'éditeur), lu les analyses citées par leurs références, et en a extrait les faits, ci-dessous ; il joint lui-même à la fiche les scores, l'exploitation connue, les versions par distribution et les commandes de détection des paquets. Rédige le reste (summary, product, affected, fixed, exposure, detection, mitigation, remediation, iocs, ioc_commands, et commands seulement pour ce que les commandes générées ne couvrent pas) à partir de ces seules preuves, sauf la méthode de mesure de detection et commands décrite plus bas : lis le détail d'une source avec evidence_read au besoin, sans recherche web, et cite dans evidence les preuves utilisées. " + writingStyle + " Ne reformule pas ce qu'une source dit déjà clairement : deux runs sur les mêmes sources doivent donner la même fiche. exposure : " + cve.ExposureFiche + ". detection et commands : " + cve.MeasureFiche + " ; commands mesure ce point d'entrée sur un actif. " + cve.TracesFiche + ". mitigation : traduis fidèlement les contournements publiés par les éditeurs, ou « aucun contournement publié ». remediation : la version ou le paquet corrigé à déployer, par distribution, écosystème ou version de Windows (KB), en renvoyant au tableau des distributions pour le détail. host_component : true si le composant est fourni par l'hôte et partagé avec ses conteneurs, comme le noyau. platforms : systèmes d'exploitation sur lesquels le composant touché s'exécute. Ne vérifie aucun actif : la vérification est confiée aux tâches planifiées ensuite.%s"
	cveDone        = "Toutes les fiches CVE sont enregistrées : l'objectif est atteint. Conclus maintenant, au format demandé, sans appeler d'outil : résumé de chaque fiche avec ses preuves ; indique dans gaps ce qui reste incertain (versions, conditions d'exposition)."
)

func (o *Orchestrator) triageTools() []string {
	names := o.Tools.Names()
	if o.CVE == nil {
		return names
	}
	allowed := append([]string{evidence.ToolName, evidence.SearchName, cve.AdvisoryTool}, memory.ToolNames()...)
	if o.CVE.NeedsWeb() {
		allowed = append(allowed, o.WebTools...)
	}
	return slices.DeleteFunc(names, func(n string) bool { return !slices.Contains(allowed, n) })
}

func (o *Orchestrator) Advisories(ctx context.Context, request string) Result {
	if len(o.CVE.Missing()) == 0 {
		return o.cachedAdvisories()
	}
	return o.triage(ctx, request)
}

func (o *Orchestrator) advisoriesDone() string {
	if len(o.CVE.Missing()) == 0 {
		return cveDone
	}
	return ""
}

func (o *Orchestrator) causeEstablished() string {
	for _, e := range o.Memory.All() {
		if e.Kind == lead.Kind && e.Task == triageID && slices.Contains(e.Tags, lead.Established) {
			return triageDone
		}
	}
	return ""
}

func (o *Orchestrator) Run(ctx context.Context, request string) (*Report, error) {
	i18n.ReportFrom(o.Language, request)
	if o.Resume != nil {
		return o.runResume(ctx, request)
	}
	var results []Result
	if o.CVE != nil {
		o.CVE.Prepare(ctx)
		if ctx.Err() != nil {
			return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
		}
	}
	if o.Tickets != nil && o.CVE == nil {
		o.Tickets.Record()
		results = append(results, o.ticketStep(ctx, request))
		if ctx.Err() != nil {
			return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
		}
	}
	if o.CVE != nil {
		t := o.Advisories(ctx, request)
		results = append(results, t)
		if t.Status == "ok" {
			o.triaged = &t
		}
		if ctx.Err() != nil {
			return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
		}
	} else if o.Incident {
		t := o.triage(ctx, request)
		results = append(results, t)
		if t.Status == "ok" {
			o.triaged = &t
		}
		if ctx.Err() != nil {
			return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
		}
	}
	if o.Upgrade && o.History == "" {
		t := o.procedureStep(ctx, request)
		results = append(results, t)
		o.procedure = &t
		if ctx.Err() != nil {
			return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
		}
	}
	if o.Watch != nil {
		t := o.watchStep(ctx, request)
		results = append(results, t)
		o.watchPrep = &t
		if ctx.Err() != nil {
			return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
		}
		if !o.Runner.Concluding() {
			c := o.captureStep(ctx)
			results = append(results, c)
			o.capture = &c
			if ctx.Err() != nil {
				return &Report{Plan: &Plan{}, Results: results}, ctx.Err()
			}
		}
	}
	plan := &Plan{}
	if !o.Runner.Concluding() {
		var err error
		if plan, err = o.Plan(ctx, request); err != nil {
			return nil, err
		}
		if o.PrepareTools != nil {
			var names []string
			for _, t := range plan.Tasks {
				names = append(names, t.Tools...)
			}
			o.PrepareTools(ctx, names)
		}
		results = append(results, o.Execute(ctx, request, plan)...)
	}
	if ctx.Err() != nil {
		return &Report{Plan: plan, Results: results}, ctx.Err()
	}
	if o.Runner.Concluding() {
		o.Audit.Log("verify_skipped", map[string]any{"reason": "conclusion demandée"})
	} else {
		o.Verify(ctx, results)
	}
	if ctx.Err() != nil {
		return &Report{Plan: plan, Results: results}, ctx.Err()
	}
	if o.DAT != nil && o.DAT.Renderer != nil && !o.Runner.Concluding() {
		results = append(results, o.diagramStep(ctx, request, results))
		if ctx.Err() != nil {
			return &Report{Plan: plan, Results: results}, ctx.Err()
		}
	}
	md, model, err := o.Synthesize(ctx, request, results)
	return &Report{Plan: plan, Results: results, Markdown: md, Model: model, Oral: o.oral}, err
}

func (o *Orchestrator) strongRole() (string, error) {
	best := ""
	for _, name := range o.Cfg.WorkerRoles() {
		r := o.Cfg.Roles[name]
		if !r.Tools {
			continue
		}
		if best == "" || config.TierRank(r.Tier) > config.TierRank(o.Cfg.Roles[best].Tier) {
			best = name
		}
	}
	if best == "" {
		return "", i18n.E("orch.direct_none")
	}
	return best, nil
}

func (o *Orchestrator) diagramStep(ctx context.Context, request string, results []Result) Result {
	goal := o.DAT.DiagramGoal()
	role, err := o.strongRole()
	if err != nil {
		return Result{TaskID: dat.TaskID, Goal: goal, Status: "failed", Error: err.Error()}
	}
	allowed := append(append(dat.ToolNames(), evidence.ToolName, evidence.SearchName), memory.ToolNames()...)
	names := slices.DeleteFunc(o.Tools.Names(), func(n string) bool { return !slices.Contains(allowed, n) })
	var deps []Result
	for _, r := range results {
		if len(r.Findings) > 0 || r.Raw != "" {
			deps = append(deps, r)
		}
	}
	t := Task{ID: dat.TaskID, Role: role, Goal: goal, Tools: names, label: i18n.T("dat.diagram_step")}
	o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: []progress.PlanItem{{ID: t.ID, Role: t.Role, Goal: t.label}}})
	o.Audit.Log("diagram_step", map[string]any{"role": role, "inputs": len(deps)})
	return o.runTask(ctx, request, t, deps, nil)
}

func (o *Orchestrator) coverDAT(p *Plan) {
	if o.DAT == nil || len(o.DAT.Instances) == 0 || o.History != "" {
		return
	}
	var missing []string
	for _, inst := range o.DAT.Instances {
		if !o.planCovers(p, inst) {
			missing = append(missing, inst)
		}
	}
	if o.appendCover(p, missing, o.DAT.CoverGoal) {
		o.Audit.Log("plan_covered", map[string]any{"missing": missing})
	}
}

func (o *Orchestrator) coverCVE(p *Plan) {
	if o.CVE == nil || o.History != "" || len(o.Platforms) == 0 {
		return
	}
	var missing []string
	for _, g := range o.Tools.Groups() {
		inst := strings.TrimSuffix(g, "_")
		if o.cveConcerns(o.Platforms[inst]) && !o.planCovers(p, inst) && slices.ContainsFunc(o.Tools.Names(), func(n string) bool { return strings.HasPrefix(n, g) }) {
			missing = append(missing, inst)
		}
	}
	slices.Sort(missing)
	goal := func(inst string) string { return fmt.Sprintf(cveCoverGoal, strings.Join(o.CVE.IDs, ", "), inst) }
	if o.appendCover(p, missing, goal) {
		o.Audit.Log("plan_covered", map[string]any{"missing": missing, "mode": "cve"})
	}
}

func (o *Orchestrator) cveConcerns(platforms []string) bool {
	if len(platforms) == 0 {
		return false
	}
	advs := o.CVE.Advisories()
	if len(advs) == 0 {
		return true
	}
	for _, a := range advs {
		if len(a.Platforms) == 0 || slices.ContainsFunc(a.Platforms, func(x string) bool { return slices.Contains(platforms, x) }) {
			return true
		}
	}
	return false
}

func (o *Orchestrator) planCovers(p *Plan, inst string) bool {
	return slices.ContainsFunc(p.Tasks, func(t Task) bool {
		if len(t.Tools) == 0 {
			return o.Cfg.Roles[t.Role].Tools
		}
		return slices.ContainsFunc(t.Tools, func(n string) bool {
			n = strings.TrimSuffix(n, "*")
			return strings.TrimSuffix(n, "_") == inst || strings.HasPrefix(n, inst+"_")
		})
	})
}

func (o *Orchestrator) appendCover(p *Plan, missing []string, goal func(string) string) bool {
	if len(missing) == 0 {
		return false
	}
	role := ""
	for _, t := range p.Tasks {
		if r := o.Cfg.Roles[t.Role]; r.Tools && len(t.Tools) > 0 {
			role = t.Role
			break
		}
	}
	if role == "" {
		var err error
		if role, err = o.DirectRole(""); err != nil {
			return false
		}
	}
	ids := map[string]bool{}
	for _, t := range p.Tasks {
		ids[t.ID] = true
	}
	next := func() string {
		for i := len(p.Tasks) + 1; ; i++ {
			if id := fmt.Sprintf("t%d", i); !ids[id] {
				ids[id] = true
				return id
			}
		}
	}
	room := o.Cfg.Limits.MaxTasks - len(p.Tasks)
	before := len(p.Tasks)
	for i, inst := range missing {
		if room <= 0 {
			break
		}
		if room == 1 && i < len(missing)-1 {
			rest := missing[i:]
			p.Tasks = append(p.Tasks, Task{ID: next(), Role: role, Goal: goal(strings.Join(rest, ", ")), Tools: rest})
			break
		}
		p.Tasks = append(p.Tasks, Task{ID: next(), Role: role, Goal: goal(inst), Tools: []string{inst}})
		room--
	}
	return len(p.Tasks) > before
}

func (o *Orchestrator) continuations() int {
	if o.Cfg.Limits.Continuations == nil {
		return 0
	}
	return *o.Cfg.Limits.Continuations
}

func needsContinuation(r Result) bool {
	if r.Limit == "stall" {
		return false
	}
	return r.Limited || (r.Status != "ok" && r.Steps > 1)
}

func continuationScope(t Task, plan []Task) string {
	var b strings.Builder
	for _, other := range plan {
		if other.ID == t.ID || slices.Contains(other.DependsOn, t.ID) {
			continue
		}
		goal := []rune(other.Goal)
		if len(goal) > 200 {
			goal = append(goal[:200], '…')
		}
		fmt.Fprintf(&b, "\n- %s : %s", other.ID, string(goal))
	}
	if b.Len() == 0 {
		return ""
	}
	return "\nNe recherche pas ce que couvrent les autres tâches du plan, elles s'en chargent, même si cela figure dans tes gaps :" + b.String()
}

func continuationTask(t Task, n int, plan []Task) Task {
	c := t
	c.ID = fmt.Sprintf("%s.%d", t.ID, n)
	c.DependsOn = nil
	c.Goal = fmt.Sprintf("Suite de la tâche %s, interrompue par la limite d'étapes ou de temps. Objectif initial: %s\nLe résultat partiel est fourni ci-dessous: ne refais pas ce qui y est établi, traite en priorité ses gaps et ce qui manque à l'objectif, puis conclus.%s", t.ID, t.Goal, continuationScope(t, plan))
	return c
}

var noteCite = regexp.MustCompile(`\[#\d+\]|\(#\d+\)|(?:mémoire|note)[^\]\n]{0,20}#\d+`)

const noteOnlyMark = " ⚠ *non vérifié : seule source une note de mémoire*"

var noteID = regexp.MustCompile(`#(\d+)`)

func (o *Orchestrator) noteContents() map[string]string {
	out := map[string]string{}
	if o.Memory == nil {
		return out
	}
	for _, e := range o.Memory.All() {
		out[fmt.Sprint(e.ID)] = e.Content
	}
	return out
}

func flagNoteOnlyLines(md string, ev *evidence.Store, notes map[string]string) (string, int) {
	lines := strings.Split(md, "\n")
	n := 0
	for i, l := range lines {
		if !noteCite.MatchString(l) || ev.Proven(l) || strings.Contains(l, noteOnlyMark) {
			continue
		}
		backed := false
		for _, m := range noteID.FindAllStringSubmatch(l, -1) {
			if ev.Proven(notes[m[1]]) {
				backed = true
				break
			}
		}
		if backed {
			continue
		}
		lines[i] = l + noteOnlyMark
		n++
	}
	return strings.Join(lines, "\n"), n
}

func checkWorker(ev *evidence.Store) func(string) string {
	return func(content string) string {
		var parsed struct {
			Findings []string `json:"findings"`
			Evidence []string `json:"evidence"`
			Gaps     []string `json:"gaps"`
		}
		if err := ExtractJSON(content, &parsed); err != nil {
			return fmt.Sprintf("Ta réponse n'est pas un objet JSON valide (%v). Renvoie uniquement l'objet JSON complet {\"findings\":[…],\"evidence\":[…],\"gaps\":[…]}, sans texte autour, en échappant les guillemets et les antislashs dans les chaînes.", err)
		}
		var keys map[string]json.RawMessage
		if ExtractJSON(content, &keys) != nil || (keys["findings"] == nil && keys["evidence"] == nil && keys["gaps"] == nil) {
			return "Ta réponse n'est pas la réponse finale attendue : elle ne contient ni findings, ni evidence, ni gaps (un appel d'outil écrit en texte n'est pas exécuté). Appelle les outils par le mécanisme d'appel d'outils si tu dois encore collecter, sinon renvoie l'objet JSON complet {\"findings\":[…],\"evidence\":[…],\"gaps\":[…]}."
		}
		if ev == nil {
			return ""
		}
		var bad []string
		for i, f := range parsed.Findings {
			if !strings.HasPrefix(f, UnprovenTag) && !ev.Proven(f) {
				line := []rune(strings.Join(strings.Fields(f), " "))
				if len(line) > 160 {
					line = append(line[:160], '…')
				}
				bad = append(bad, fmt.Sprintf("%d. %s", i+1, string(line)))
			}
		}
		if len(bad) == 0 {
			return ""
		}
		return "Ces constats ne citent aucune preuve existante dans leur propre texte (une citation placée seulement dans evidence ne compte pas) :\n" + strings.Join(bad, "\n") + "\nRenvoie l'objet JSON complet en ajoutant dans chacun de ces constats l'identifiant de la preuve qui l'établit, tel qu'il figure dans les résultats d'outils (ex. [E012] ou [E2.012]) ; un constat qu'aucune preuve n'établit va dans gaps."
	}
}

func markUnproven(ev *evidence.Store, findings []string) int {
	if ev == nil {
		return 0
	}
	n := 0
	for i, f := range findings {
		if !strings.HasPrefix(f, UnprovenTag) && !ev.Proven(f) {
			findings[i] = UnprovenTag + " " + f
			n++
		}
	}
	return n
}

const UnprovenTag = "[NON PROUVÉ : aucune preuve citée n'existe dans la session]"

func synthInput(results []Result) string {
	var b strings.Builder
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "%s:\n", title)
		for _, it := range items {
			fmt.Fprintf(&b, "- %s\n", strings.Join(strings.Fields(it), " "))
		}
	}
	for _, r := range results {
		fmt.Fprintf(&b, "\n### %s · %s · %s", r.TaskID, r.Role, r.Status)
		if r.Limited {
			fmt.Fprintf(&b, " · arrêtée par %s", r.Limit)
		}
		fmt.Fprintf(&b, "\nObjectif: %s\n", strings.Join(strings.Fields(r.Goal), " "))
		if r.Error != "" {
			fmt.Fprintf(&b, "Erreur: %s\n", r.Error)
		}
		list("Constats", r.Findings)
		list("Non vérifié", r.Gaps)
		if r.Raw != "" {
			fmt.Fprintf(&b, "Sortie non structurée:\n%s\n", r.Raw)
		}
	}
	return b.String()
}

func incompleteGap(r Result) string {
	return fmt.Sprintf("investigation incomplète: tâche arrêtée par la limite %s après %d suite(s); l'objectif n'est pas entièrement couvert", r.Limit, r.Continuations)
}

func mergeResults(prev, next Result) Result {
	out := next
	out.TaskID, out.Goal = prev.TaskID, prev.Goal
	out.Findings = appendUnique(prev.Findings, next.Findings)
	out.Evidence = appendUnique(prev.Evidence, next.Evidence)
	if next.Status != "ok" {
		out.Status, out.Error, out.Limited, out.Limit = prev.Status, prev.Error, prev.Limited, prev.Limit
		out.Gaps = appendUnique(prev.Gaps, next.Gaps)
		if prev.Status == "ok" {
			out.Gaps = append(out.Gaps, "suite interrompue: "+next.Error)
		}
	}
	if prev.Raw != "" && next.Raw != "" {
		out.Raw = prev.Raw + "\n\n" + next.Raw
	} else if out.Raw == "" {
		out.Raw = prev.Raw
	}
	out.Steps += prev.Steps
	out.ToolCalls += prev.ToolCalls
	out.Cost += prev.Cost
	out.Continuations = prev.Continuations + 1
	return out
}

func appendUnique(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func (o *Orchestrator) datPlan() (*Plan, error) {
	role, err := o.DirectRole("")
	if err != nil {
		return nil, err
	}
	p := &Plan{fixed: true}
	for i, u := range o.DAT.Units {
		p.Tasks = append(p.Tasks, Task{ID: fmt.Sprintf("t%d", i+1), Role: role, Goal: o.DAT.UnitGoal(u), Tools: slices.Clone(u.Instances)})
	}
	if err := o.Validate(p); err != nil {
		return nil, err
	}
	items := make([]progress.PlanItem, 0, len(p.Tasks))
	for _, t := range p.Tasks {
		items = append(items, progress.PlanItem{ID: t.ID, Role: t.Role, Goal: t.Goal})
	}
	o.Events.Emit(progress.Event{Task: "planner", Kind: "start"})
	o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: items})
	o.Audit.Log("plan", map[string]any{"fixed": true, "tasks": p.Tasks})
	o.Events.Emit(progress.Event{Task: "planner", Kind: "done", Detail: i18n.T("plan.fixed", i18n.N(len(p.Tasks), "task"))})
	return p, nil
}

func (o *Orchestrator) Plan(ctx context.Context, request string) (*Plan, error) {
	if o.DAT != nil && o.History == "" && len(o.DAT.Units) > 0 {
		return o.datPlan()
	}
	cands, err := o.Router.Candidates(config.RolePlanner)
	if err != nil {
		return nil, err
	}
	user := o.planInput(request)
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		model, effort := o.Runner.First(cands, config.RolePlanner)
		o.Events.Emit(progress.Event{Task: "planner", Kind: "start", Model: model, Effort: effort})
		out, err := o.Runner.Run(ctx, agent.Spec{TaskID: "planner", Role: config.RolePlanner, System: o.plannerPrompt(), User: user, Candidates: cands})
		if err != nil {
			return nil, fmt.Errorf("planner: %w", err)
		}
		var plan Plan
		if err := ExtractJSON(out.Content, &plan); err != nil {
			lastErr = err
		} else if err := o.validatePlan(&plan); err != nil {
			lastErr = err
		} else {
			o.limitToTriage(&plan)
			o.minutesRoles(&plan)
			if dropped := pruneSameRoleDeps(&plan); len(dropped) > 0 {
				o.Audit.Log("plan_deps_dropped", map[string]any{"dependencies": dropped})
			}
			plan.Model = out.Model
			items := make([]progress.PlanItem, 0, len(plan.Tasks))
			for _, t := range plan.Tasks {
				items = append(items, progress.PlanItem{ID: t.ID, Role: t.Role, Goal: t.Goal, DependsOn: t.DependsOn})
			}
			o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Model: out.Model, Effort: out.Effort, Plan: items})
			o.Audit.Log("plan", map[string]any{"model": out.Model, "tasks": plan.Tasks})
			o.Events.Emit(progress.Event{Task: "planner", Kind: "done", Model: out.Model, Effort: out.Effort, Detail: i18n.N(len(plan.Tasks), "task")})
			o.afterTask(ctx)
			return &plan, nil
		}
		o.Audit.Log("plan_invalid", map[string]any{"attempt": attempt, "error": lastErr.Error(), "content": out.Content})
		user = fmt.Sprintf("%s\n\nTa réponse précédente était invalide:\n%s\n\nErreur: %s\nCorrige et renvoie uniquement le JSON.", o.planInput(request), out.Content, lastErr)
	}
	return nil, i18n.E("orch.plan_invalid", lastErr)
}

func (o *Orchestrator) triageGroups() []string {
	if o.triaged == nil || o.CVE != nil || o.causeEstablished() == "" {
		return nil
	}
	var groups []string
	for _, n := range o.triaged.Used {
		if g := o.Tools.GroupOf(n); g != "" && !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	slices.Sort(groups)
	return groups
}

func groupNames(groups []string) string {
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = strings.TrimSuffix(g, "_")
	}
	return strings.Join(names, ", ")
}

func (o *Orchestrator) limitToTriage(p *Plan) {
	groups := o.triageGroups()
	if len(groups) == 0 {
		return
	}
	var kept []Task
	var dropped []string
	for _, t := range p.Tasks {
		scoped := false
		tools := slices.DeleteFunc(slices.Clone(t.Tools), func(n string) bool {
			g := o.Tools.GroupOf(n)
			scoped = scoped || g != ""
			return g != "" && !slices.Contains(groups, g)
		})
		if scoped && !slices.ContainsFunc(tools, func(n string) bool { return o.Tools.GroupOf(n) != "" }) {
			dropped = append(dropped, t.ID)
			continue
		}
		t.Tools = tools
		kept = append(kept, t)
	}
	for i := range kept {
		kept[i].DependsOn = slices.DeleteFunc(kept[i].DependsOn, func(d string) bool { return slices.Contains(dropped, d) })
	}
	p.Tasks = kept
	o.Audit.Log("plan_limited", map[string]any{"groups": groups, "dropped": dropped})
	if len(dropped) > 0 {
		o.Events.Emit(progress.Event{Kind: "plan_limited", Detail: i18n.T("plan.limited", groupNames(groups), strings.Join(dropped, ", "))})
	}
}

func (o *Orchestrator) planInput(request string) string {
	user := o.withHistory(request)
	if o.Tickets != nil {
		if brief := o.Tickets.Brief(); brief != "" {
			user += "\n\n" + brief
		}
	}
	if o.Change {
		user += "\n\n" + changePlan
	}
	if (o.Incident && o.CVE == nil) || o.Change {
		user += "\n\n" + quickPlan
	}
	if o.Upgrade {
		user += "\n\n" + upgradePlan
		if o.History != "" {
			user += "\n\n" + upgradeRefine
		}
		if o.procedure != nil {
			user += "\n\nRésultat de l'étape " + procedureID + " (documentation lue avant la planification ; transmis à chaque tâche) :" + synthInput([]Result{*o.procedure})
		}
	}
	if o.Minutes {
		user += "\n\n" + minutesPlan
	}
	if o.DAT != nil {
		user += "\n\n" + o.DAT.PlanRule()
	}
	if o.Watch != nil {
		user += o.watchInput()
	}
	if o.triaged == nil {
		return user
	}
	if o.CVE != nil {
		var fiches strings.Builder
		for _, a := range o.CVE.Advisories() {
			fiches.WriteString("\n- " + a.Line())
		}
		return user + "\n\nFiches CVE établies avant la planification (transmises à chaque tâche) :" + fiches.String() + "\nNe replanifie pas les fiches. Planifie la vérification des actifs : une tâche par périmètre (instance, cible, cluster ou contexte, groupe d'hôtes) concerné par la demande, et au moins une par instance proposée qui porte des actifs (hôtes, clusters, serveurs, logiciel installé), chargée d'inventorier tous ses actifs susceptibles de contenir le composant (workloads et leurs images, conteneurs, hôtes, paquets), de mesurer sur chaque actif touché le point d'entrée nommé par l'exposition de la fiche puis d'y chercher les indicateurs de la fiche quand elle en publie, et de signaler chacun avec cve_report dès que son statut et, s'il est touché, son exposition et la recherche des indicateurs sont établis. " + sharedHostRule + " Pour un composant de l'hôte selon la fiche : inventorier d'abord les hôtes, puis les workloads réunissant une condition d'exposition de la fiche. L'id " + triageID + " est réservé: ne l'utilise pas."
	}
	if groups := o.triageGroups(); len(groups) > 0 {
		user += "\n\nCause établie au tri : seules ces instances, celles du tri, restent utilisables : " + groupNames(groups) + ". Ne planifie aucune tâche sur une autre instance, et aucune tâche fondée sur un identifiant absent des preuves du tri."
	}
	return user + "\n\nRésultat du tri d'incident (tâche " + triageID + ", déjà exécutée ; son résultat est transmis à chaque tâche, qui n'a pas à relocaliser le composant):" + synthInput([]Result{*o.triaged}) + "\nNe replanifie pas ce que le tri a établi. Si la cause est donnée par le ticket, ne planifie que ce qu'il faut pour traiter la demande; si elle est établie par une preuve lue sur la plateforme, ne planifie que sa vérification et la recherche du correctif durable; sinon, découpe l'investigation à partir de ce qu'il a trouvé. L'id " + triageID + " est réservé: ne l'utilise pas."
}

const quickPlan = "La réponse attendue est courte : ce qu'il faut faire pour traiter la demande. Ces consignes priment sur les règles générales de planification. Planifie seulement ce qui manque pour la donner, en aussi peu de tâches que possible, une seule si elle suffit, sans tâche d'analyse ajoutée pour recouper une seule collecte. Objet : celui du ticket, et lui seul ; pour un élément à renouveler, ouvrir, corriger ou mettre à jour, comment le faire ici, ni ce qu'il sert, ni qui l'utilise, ni ce qui cesserait de fonctionner. À établir : l'état actuel de cet élément et sa source IaC s'il en a une, les droits pour le modifier quand un outil les lit, et la commande exacte de l'opération, dans la documentation officielle si rien d'autre ne l'établit. Ce que l'alerte ou le demandeur constate (cause, échéance, élément concerné) ne se recherche pas. Une affirmation postée en commentaire (droit manquant, qui doit agir, marche à suivre) est une hypothèse : elle se vérifie si un outil lit le fait, sinon elle reste non vérifiée, sans déduction à partir d'autres tickets ou d'autres accès. Les tickets passés sont déjà recherchés. La cause racine et le correctif durable ne se cherchent que pour une panne dont le ticket ne donne pas la cause. Aucune tâche de prévention, d'inventaire d'impact ou de consommateurs, ni de suivi des échanges (mails, relances), sauf si la demande le demande."

const changePlan = "Demande de changement : rien n'est modifié par ce run. Le périmètre du plan est ce que la modification touche : la ressource modifiée (règle, paramètre, objet) et sa source IaC. Planifie l'établissement de son état actuel (configuration en place, versions, valeurs) et de sa source IaC (dépôt, fichier et ligne qui la décrivent) avec les instances IaC disponibles ; s'y ajoute ce que la modification provoque elle-même (redémarrage, interruption), sans inventaire des autres systèmes. Une information absente de la demande ou du ticket (adresse, port, valeur cible, pièce jointe non lisible) ne se recherche pas sur les hôtes, les clusters ou les journaux : elle va dans les points à confirmer. L'id " + ticket.TaskID + " est réservé: ne l'utilise pas."

func (o *Orchestrator) Validate(p *Plan) error {
	if len(p.Tasks) == 0 {
		if (o.DAT != nil || o.Upgrade) && o.History != "" {
			return nil
		}
		return i18n.E("orch.no_task")
	}
	if len(p.Tasks) > o.Cfg.Limits.MaxTasks && !p.fixed {
		return i18n.E("orch.too_many", len(p.Tasks), o.Cfg.Limits.MaxTasks)
	}
	workers := o.Cfg.WorkerRoles()
	ids := map[string]bool{}
	for i := range p.Tasks {
		t := &p.Tasks[i]
		if t.ID == "" || ids[t.ID] {
			return i18n.E("orch.task_id", i, t.ID)
		}
		if o.triaged != nil && t.ID == triageID {
			return i18n.E("orch.task_triage_id", i, triageID)
		}
		if o.procedure != nil && t.ID == procedureID {
			return i18n.E("orch.task_reserved_id", i, procedureID)
		}
		if o.Watch != nil && (t.ID == watchPrepID || t.ID == watch.TaskID) {
			return i18n.E("orch.task_reserved_id", i, t.ID)
		}
		if o.triaged != nil || o.procedure != nil || o.Watch != nil {
			t.DependsOn = slices.DeleteFunc(t.DependsOn, reservedID)
		}
		ids[t.ID] = true
		if !slices.Contains(workers, t.Role) {
			return i18n.E("orch.task_role", t.ID, t.Role, strings.Join(workers, ", "))
		}
		if strings.TrimSpace(t.Goal) == "" {
			return i18n.E("orch.task_goal", t.ID)
		}
		role := o.Cfg.Roles[t.Role]
		if !role.Tools {
			if len(t.Tools) > 0 {
				return i18n.E("orch.task_no_tools", t.ID, t.Role)
			}
			continue
		}
		if len(t.Tools) == 0 {
			t.Tools = slices.DeleteFunc(o.Tools.Names(), notForTasks)
			continue
		}
		expanded, err := o.Tools.Expand(t.Tools)
		if err != nil {
			return i18n.E("orch.task_err", t.ID, err)
		}
		for _, n := range append(o.Tools.GroupMembers(expanded), o.Tools.Companions(expanded)...) {
			if !slices.Contains(expanded, n) {
				expanded = append(expanded, n)
			}
		}
		if o.Memory != nil {
			for _, n := range memory.ToolNames() {
				if !slices.Contains(expanded, n) && slices.Contains(o.Tools.Names(), n) {
					expanded = append(expanded, n)
				}
			}
		}
		extra := append(append([]string{evidence.ToolName, evidence.SearchName, lead.ToolName, dns.ToolName}, cve.ToolNames()...), o.WebTools...)
		for _, n := range extra {
			if !slices.Contains(expanded, n) && slices.Contains(o.Tools.Names(), n) {
				expanded = append(expanded, n)
			}
		}
		t.Tools = slices.DeleteFunc(expanded, notForTasks)
	}
	for _, t := range p.Tasks {
		for _, d := range t.DependsOn {
			if d == t.ID || !ids[d] {
				return i18n.E("orch.task_dep", t.ID, d)
			}
		}
	}
	return checkCycles(p.Tasks)
}

func (o *Orchestrator) validatePlan(p *Plan) error {
	o.coverDAT(p)
	o.coverCVE(p)
	return o.Validate(p)
}

func isDiagramTool(n string) bool { return slices.Contains(dat.ToolNames(), n) }

func notForTasks(n string) bool {
	return isDiagramTool(n) || n == watch.ToolName || n == watch.TimerName
}

func pruneSameRoleDeps(p *Plan) map[string][]string {
	roles := map[string]string{}
	for _, t := range p.Tasks {
		roles[t.ID] = t.Role
	}
	dropped := map[string][]string{}
	for i := range p.Tasks {
		t := &p.Tasks[i]
		var kept []string
		for _, d := range t.DependsOn {
			if roles[d] == t.Role {
				dropped[t.ID] = append(dropped[t.ID], d)
				continue
			}
			kept = append(kept, d)
		}
		t.DependsOn = kept
		if len(dropped[t.ID]) > 0 {
			t.Goal += fmt.Sprintf("\n(Les résultats de %s ne te sont pas transmis : cette tâche s'exécute en même temps qu'elles. Établis toi-même ce dont tu as besoin avec l'environnement, l'inventaire et tes outils.)", strings.Join(dropped[t.ID], ", "))
		}
	}
	return dropped
}

func checkCycles(tasks []Task) error {
	indeg := map[string]int{}
	children := map[string][]string{}
	inPlan := map[string]bool{}
	for _, t := range tasks {
		inPlan[t.ID] = true
	}
	for _, t := range tasks {
		indeg[t.ID] += 0
		for _, d := range t.DependsOn {
			if !inPlan[d] {
				continue
			}
			indeg[t.ID]++
			children[d] = append(children[d], t.ID)
		}
	}
	var queue []string
	for _, t := range tasks {
		if indeg[t.ID] == 0 {
			queue = append(queue, t.ID)
		}
	}
	seen := 0
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		seen++
		for _, c := range children[id] {
			indeg[c]--
			if indeg[c] == 0 {
				queue = append(queue, c)
			}
		}
	}
	if seen != len(tasks) {
		return i18n.E("orch.cycle")
	}
	return nil
}

func (o *Orchestrator) Execute(ctx context.Context, request string, p *Plan) []Result {
	done := make(map[string]chan struct{}, len(p.Tasks))
	results := make(map[string]Result, len(p.Tasks))
	for _, t := range p.Tasks {
		done[t.ID] = make(chan struct{})
	}
	var mu sync.Mutex
	sem := semaphore.NewWeighted(int64(o.Cfg.Limits.MaxAgents))
	var wg sync.WaitGroup
	for _, t := range p.Tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(done[t.ID])
			res := Result{TaskID: t.ID, Role: t.Role, Goal: t.Goal}
			for _, d := range t.DependsOn {
				select {
				case <-done[d]:
				case <-ctx.Done():
				}
			}
			if err := sem.Acquire(ctx, 1); err != nil {
				res.Status, res.Error = "failed", err.Error()
			} else if o.Runner.Concluding() {
				sem.Release(1)
				res.Status, res.Gaps = "skipped", []string{"tâche non lancée: conclusion demandée par l'utilisateur"}
				o.Events.Emit(progress.Event{Task: t.ID, Kind: "skipped", Detail: i18n.T("task.skipped")})
				o.Audit.Log("task_skipped", map[string]any{"task": t.ID})
			} else {
				mu.Lock()
				deps := o.priorResults()
				for _, d := range t.DependsOn {
					deps = append(deps, results[d])
				}
				mu.Unlock()
				res = o.runTask(ctx, request, t, deps, nil)
				for n := 2; n <= o.continuations()+1 && ctx.Err() == nil && !o.Runner.Concluding() && needsContinuation(res); n++ {
					c := continuationTask(t, n, p.Tasks)
					o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: []progress.PlanItem{{ID: c.ID, Role: c.Role, Goal: i18n.T("continuation", t.ID, t.Goal)}}})
					o.Audit.Log("continuation", map[string]any{"task": t.ID, "id": c.ID, "limited": res.Limited, "error": res.Error})
					next := o.runTask(ctx, request, c, append(append([]Result(nil), deps...), res), nil)
					res = mergeResults(res, next)
				}
				if res.Limited && res.Status == "ok" {
					res.Gaps = append(res.Gaps, incompleteGap(res))
				}
				sem.Release(1)
			}
			mu.Lock()
			results[t.ID] = res
			mu.Unlock()
		}()
	}
	wg.Wait()
	out := make([]Result, 0, len(p.Tasks))
	for _, t := range p.Tasks {
		out = append(out, results[t.ID])
	}
	return out
}

func (o *Orchestrator) runTask(ctx context.Context, request string, t Task, deps []Result, reached func() string) Result {
	start := time.Now()
	res := Result{TaskID: t.ID, Role: t.Role, Goal: t.Goal}
	finish := func() Result {
		res.Duration = time.Since(start).Truncate(time.Millisecond).String()
		o.Audit.Log("task_end", map[string]any{"task": t.ID, "status": res.Status, "model": res.Model, "error": res.Error, "steps": res.Steps, "tool_calls": res.ToolCalls, "duration": res.Duration})
		kind := "done"
		detail := i18n.N(len(res.Findings), "finding") + ", " + i18n.N(res.ToolCalls, "tool call")
		if len(res.Findings) == 0 && res.Raw != "" {
			detail = i18n.T("raw.output") + ", " + i18n.N(res.ToolCalls, "tool call")
		}
		if res.Status != "ok" {
			kind, detail = "failed", res.Error
		}
		if o.OnResult != nil {
			o.OnResult(res)
		}
		if o.Journal || o.Incident {
			for _, f := range res.Findings {
				o.Events.Emit(progress.Event{Task: t.ID, Kind: "finding", Detail: f})
			}
		}
		if o.Journal {
			for _, g := range res.Gaps {
				o.Events.Emit(progress.Event{Task: t.ID, Kind: "gap", Detail: g})
			}
		}
		o.Events.Emit(progress.Event{Task: t.ID, Kind: kind, Model: res.Model, Effort: res.Effort, Detail: detail, Cost: res.Cost, Step: res.Steps, Duration: time.Since(start)})
		o.afterTask(ctx)
		return res
	}
	cands, err := o.Router.Candidates(t.Role)
	if err != nil {
		res.Status, res.Error = "failed", err.Error()
		return finish()
	}
	model, effort := o.Runner.First(cands, t.Role)
	shown := t.Goal
	if t.label != "" {
		shown = t.label
	}
	o.Events.Emit(progress.Event{Task: t.ID, Kind: "start", Model: model, Effort: effort, Detail: shown})
	tctx, cancel := context.WithCancel(ctx)
	var deadline time.Time
	if timeout := o.Cfg.Limits.AgentTimeout.Duration; timeout > 0 {
		cancel()
		if o.Runner.ConcludeReserve > 0 {
			deadline = time.Now().Add(timeout)
			timeout += o.Runner.ConcludeReserve
		}
		tctx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()
	spec := agent.Spec{
		TaskID:     t.ID,
		Role:       t.Role,
		System:     o.workerPrompt(t.Role),
		User:       workerInput(request, t, deps),
		Tools:      t.Tools,
		Candidates: cands,
		Deadline:   deadline,
		Check:      checkWorker(o.Runner.Evidence),
		Reached:    reached,
	}
	out, err := o.Runner.Run(tctx, spec)
	if out != nil {
		res.Model, res.Effort, res.Steps, res.ToolCalls, res.Cost, res.Limited, res.Limit = out.Model, out.Effort, out.Steps, out.ToolCalls, out.Cost, out.Limited, out.Limit
		res.Used = out.Used
	}
	if err != nil {
		res.Status, res.Error = "failed", err.Error()
		return finish()
	}
	res.Status = "ok"
	var parsed struct {
		Findings []string `json:"findings"`
		Evidence []string `json:"evidence"`
		Gaps     []string `json:"gaps"`
	}
	if err := ExtractJSON(out.Content, &parsed); err != nil || len(parsed.Findings)+len(parsed.Evidence)+len(parsed.Gaps) == 0 {
		res.Raw = out.Content
	} else {
		res.Findings, res.Evidence, res.Gaps = parsed.Findings, parsed.Evidence, parsed.Gaps
	}
	if n := markUnproven(o.Runner.Evidence, res.Findings); n > 0 {
		o.Audit.Log("unproven_findings", map[string]any{"task": t.ID, "count": n, "total": len(res.Findings)})
	}
	if o.Memory != nil {
		for i, f := range res.Findings {
			_, _ = o.Memory.Put(memory.Entry{Key: fmt.Sprintf("tour%d/%s/finding/%d", max(o.Turn, 1), t.ID, i+1), Content: f, Kind: "finding", Task: t.ID, Model: out.Model, Sovereign: out.Sovereign})
		}
	}
	return finish()
}

func (o *Orchestrator) Synthesize(ctx context.Context, request string, results []Result) (string, string, error) {
	i18n.ReportFrom(o.Language, request)
	ok := 0
	var errs []string
	for _, r := range results {
		if r.Status == "ok" {
			ok++
		} else {
			errs = append(errs, r.TaskID+": "+r.Error)
		}
	}
	if ok == 0 && (len(results) > 0 || o.History == "") {
		return "", "", i18n.E("orch.all_failed", strings.Join(errs, "\n"))
	}
	cands, err := o.Router.Candidates(config.RoleSynthesizer)
	if err != nil {
		return "", "", err
	}
	user := fmt.Sprintf("%s\n\nRésultats des sous-agents:\n%s", o.withHistory(request), synthInput(results))
	if o.History != "" {
		user += "\n\nC'est un affinage: réponds à la nouvelle demande en t'appuyant sur le dernier rapport et les nouveaux résultats. Si la demande porte sur le rapport lui-même (compléter, corriger, restructurer), produis le rapport complet mis à jour."
	}
	var notes []memory.Entry
	for _, e := range o.Memory.All() {
		if e.Kind == "note" {
			notes = append(notes, e)
		}
	}
	if len(notes) > 0 {
		user += "\n\nNotes de la mémoire partagée (faits enregistrés par les agents):\n" + memory.Format(notes)
	}
	var leads []memory.Entry
	for _, e := range o.Memory.All() {
		if e.Kind == lead.Kind {
			leads = append(leads, e)
		}
	}
	if blocks, order, ok := o.reportBlocks(); ok {
		var b strings.Builder
		for _, key := range order {
			fmt.Fprintf(&b, "\n\n### {{%s}}\n%s", key, blocks[key])
		}
		switch {
		case o.CVE != nil:
			user += "\n\nBlocs que clotr insérera dans le rapport à la place des lignes {{…}} du modèle (données établies : ne les recopie pas, appuie-toi dessus pour le verdict, l'arbitrage, les paragraphes des négatifs et le plan d'action) :" + b.String()
		case b.Len() > 0:
			user += "\n\nBlocs que clotr insérera dans le rapport à la place des lignes {{…}} du modèle (données établies : ne les recopie pas, appuie-toi dessus) :" + b.String()
		case strings.Contains(o.reportModel(), "{{"):
			user += "\n\nAucun ticket : clotr retire les lignes {{…}} du modèle ; recopie-les quand même telles quelles."
		}
		if o.Tickets != nil {
			if brief := o.Tickets.Brief(); brief != "" {
				user += "\n\n" + brief
			}
		}
	}
	if len(leads) > 0 {
		user += "\n\nCauses et pistes signalées par les agents en cours de run (à confirmer par les preuves citées et les constats ; une piste non établie se présente comme telle):\n" + memory.Format(leads)
	}
	if o.Upgrade {
		return o.synthesizeSections(ctx, user+o.upgradeFrame(ctx, user, cands)+"\n\n"+upgradeFacts, cands)
	}
	if o.DAT != nil && !o.DAT.DiagramOnly {
		return o.synthesizeSections(ctx, user, cands)
	}
	model, effort := o.Runner.First(cands, config.RoleSynthesizer)
	o.Events.Emit(progress.Event{Task: "synthesizer", Kind: "start", Model: model, Effort: effort})
	out, err := o.Runner.Run(ctx, agent.Spec{
		TaskID:     "synthesizer",
		Role:       config.RoleSynthesizer,
		System:     o.synthesizerSystem(),
		User:       user,
		Candidates: cands,
		OnText:     o.OnAnswer,
	})
	if err != nil {
		return "", "", fmt.Errorf("synthesizer: %w", err)
	}
	o.Events.Emit(progress.Event{Task: "synthesizer", Kind: "done", Model: out.Model, Effort: out.Effort})
	o.afterTask(ctx)
	return o.finalize(o.fillReport(o.takeOral(out.Content))), out.Model, nil
}

func (o *Orchestrator) reportBlocks() (map[string]string, []string, bool) {
	switch {
	case o.DAT != nil:
		blocks, order := o.DAT.Blocks()
		return blocks, order, true
	case o.CVE != nil:
		blocks, order := o.CVE.Blocks()
		return blocks, order, true
	case o.Upgrade || o.Minutes:
		return map[string]string{}, nil, true
	case o.Incident || o.Change:
		if o.Tickets == nil {
			return map[string]string{}, nil, true
		}
		blocks, order := o.Tickets.Blocks()
		model := o.reportModel()
		order = slices.DeleteFunc(order, func(k string) bool { return !strings.Contains(model, "{{"+k+"}}") })
		return blocks, order, true
	}
	return nil, nil, false
}

func (o *Orchestrator) Comment(reportMD string) string {
	if !o.Incident && !o.Change {
		return ""
	}
	for _, t := range i18n.All("evidence.title") {
		reportMD, _ = evidence.StripAnnex(reportMD, t)
	}
	return report.Plain(reportMD)
}

func (o *Orchestrator) fillReport(md string) string {
	blocks, order, ok := o.reportBlocks()
	if !ok {
		return md
	}
	md, missing := report.Fill(md, blocks, order, i18n.R("report.missing_blocks"))
	if len(missing) > 0 {
		o.Audit.Log("report_block_missing", map[string]any{"blocks": missing})
	}
	return md
}

func (o *Orchestrator) cachedAdvisories() Result {
	start := time.Now()
	label := i18n.T("cve.triage")
	o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: []progress.PlanItem{{ID: triageID, Role: cve.ClotrModel, Goal: label}}})
	o.Events.Emit(progress.Event{Task: triageID, Kind: "start", Model: cve.ClotrModel, Detail: label})
	r := Result{TaskID: triageID, Role: cve.ClotrModel, Goal: label, Model: cve.ClotrModel, Status: "ok"}
	for _, a := range o.CVE.Advisories() {
		r.Findings = append(r.Findings, a.Line())
	}
	r.Duration = time.Since(start).Truncate(time.Millisecond).String()
	o.Audit.Log("triage_skipped", map[string]any{"reason": "fiches reprises du cache, sources officielles inchangées"})
	if o.OnResult != nil {
		o.OnResult(r)
	}
	o.Events.Emit(progress.Event{Task: triageID, Kind: "done", Model: cve.ClotrModel, Detail: i18n.T("cve.cached_all"), Duration: time.Since(start)})
	return r
}

func (o *Orchestrator) finalize(content string) string {
	if o.Runner.Evidence == nil {
		return content
	}
	if !o.citesEvidence() {
		return report.StripEvidence(content)
	}
	content, n := flagNoteOnlyLines(content, o.Runner.Evidence, o.noteContents())
	if n > 0 {
		o.Audit.Log("note_only_lines", map[string]any{"count": n})
	}
	return content + o.Runner.Evidence.Annex(content, i18n.R("evidence.title"), i18n.R("evidence.unknown"), o.displayPath)
}

const DirectTask = "direct"

func (o *Orchestrator) DirectRole(role string) (string, error) {
	workers := o.Cfg.WorkerRoles()
	if role != "" {
		if !slices.Contains(workers, role) {
			return "", i18n.E("orch.direct_role", role, strings.Join(workers, ", "))
		}
		return role, nil
	}
	best := ""
	for _, name := range workers {
		r := o.Cfg.Roles[name]
		if !r.Tools {
			continue
		}
		if best == "" || config.TierRank(r.Tier) < config.TierRank(o.Cfg.Roles[best].Tier) {
			best = name
		}
	}
	if best == "" {
		return "", i18n.E("orch.direct_none")
	}
	return best, nil
}

func (o *Orchestrator) Direct(ctx context.Context, request, role string) (*Report, error) {
	role, err := o.DirectRole(role)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	t := Task{ID: DirectTask, Role: role, Goal: request}
	if o.Cfg.Roles[role].Tools {
		t.Tools = o.Tools.Names()
	}
	plan := &Plan{Tasks: []Task{t}}
	res := Result{TaskID: t.ID, Role: role, Goal: request}
	cands, err := o.Router.Candidates(role)
	if err != nil {
		return nil, err
	}
	o.Events.Emit(progress.Event{Task: "planner", Kind: "plan", Plan: []progress.PlanItem{{ID: t.ID, Role: role, Goal: request}}})
	model, effort := o.Runner.First(cands, role)
	o.Events.Emit(progress.Event{Task: t.ID, Kind: "start", Model: model, Effort: effort, Detail: request})
	o.Audit.Log("direct", map[string]any{"role": role, "tools": len(t.Tools)})
	out, err := o.Runner.Run(ctx, agent.Spec{
		TaskID:     t.ID,
		Role:       role,
		System:     o.directPrompt(role),
		User:       o.withHistory(request),
		Tools:      t.Tools,
		Candidates: cands,
		OnText:     o.OnAnswer,
	})
	if out != nil {
		res.Model, res.Effort, res.Steps, res.ToolCalls, res.Cost, res.Limited, res.Limit = out.Model, out.Effort, out.Steps, out.ToolCalls, out.Cost, out.Limited, out.Limit
		plan.Model = out.Model
	}
	res.Duration = time.Since(start).Truncate(time.Millisecond).String()
	report := &Report{Plan: plan, Model: res.Model}
	if err != nil {
		res.Status, res.Error = "failed", err.Error()
		report.Results = []Result{res}
		o.Events.Emit(progress.Event{Task: t.ID, Kind: "failed", Model: res.Model, Effort: res.Effort, Detail: res.Error, Step: res.Steps, Duration: time.Since(start)})
		o.Audit.Log("task_end", map[string]any{"task": t.ID, "status": res.Status, "model": res.Model, "error": res.Error, "steps": res.Steps, "tool_calls": res.ToolCalls, "duration": res.Duration})
		return report, err
	}
	content := o.takeOral(out.Content)
	res.Status, res.Raw = "ok", content
	report.Results = []Result{res}
	report.Markdown, report.Oral = o.finalize(content), o.oral
	o.Events.Emit(progress.Event{Task: t.ID, Kind: "done", Model: res.Model, Effort: res.Effort, Detail: i18n.N(res.ToolCalls, "tool call"), Cost: res.Cost, Step: res.Steps, Duration: time.Since(start)})
	o.Audit.Log("task_end", map[string]any{"task": t.ID, "status": res.Status, "model": res.Model, "steps": res.Steps, "tool_calls": res.ToolCalls, "duration": res.Duration})
	o.afterTask(ctx)
	return report, nil
}

func ExtractJSON(s string, v any) error {
	s = strings.TrimSpace(thinkBlock.ReplaceAllString(s, ""))
	if m := fence.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return i18n.E("orch.no_json")
	}
	var candidates []string
	if end := strings.LastIndexByte(s, '}'); end > start {
		candidates = append(candidates, s[start:end+1])
	}
	candidates = append(candidates, s[start:])
	var first error
	for _, raw := range candidates {
		err := json.Unmarshal([]byte(raw), v)
		if err == nil || json.Unmarshal([]byte(repairJSON(raw)), v) == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return i18n.E("orch.json_invalid", first)
}

func repairJSON(s string) string {
	var b strings.Builder
	var open []byte
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inStr {
			switch c {
			case '"':
				inStr = true
			case '{', '[':
				open = append(open, c)
			case '}', ']':
				if len(open) > 0 {
					open = open[:len(open)-1]
				}
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			if i+1 < len(s) && validEscape(s[i+1:]) {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
				i++
			} else {
				b.WriteString(`\\`)
			}
		case '"':
			inStr = false
			b.WriteByte(c)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(c)
		}
	}
	if inStr {
		b.WriteByte('"')
	}
	for k := len(open) - 1; k >= 0; k-- {
		if open[k] == '{' {
			b.WriteByte('}')
		} else {
			b.WriteByte(']')
		}
	}
	return b.String()
}

func validEscape(rest string) bool {
	switch rest[0] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return true
	case 'u':
		if len(rest) < 5 {
			return false
		}
		for _, h := range rest[1:5] {
			if !strings.ContainsRune("0123456789abcdefABCDEF", h) {
				return false
			}
		}
		return true
	}
	return false
}

func workerInput(request string, t Task, deps []Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Demande globale (contexte):\n%s\n\nTa tâche (%s):\n%s\n", request, t.ID, t.Goal)
	if len(deps) > 0 {
		data, _ := json.MarshalIndent(deps, "", "  ")
		fmt.Fprintf(&b, "\nRésultats des tâches dont tu dépends:\n%s\n", data)
	}
	return b.String()
}

func (o *Orchestrator) plannerPrompt() string {
	var roles strings.Builder
	for _, name := range o.Cfg.WorkerRoles() {
		r := o.Cfg.Roles[name]
		fmt.Fprintf(&roles, "- %s (outils: %t): %s\n", name, r.Tools, r.Description)
	}
	return fmt.Sprintf(`Tu es le planificateur d'un agent d'analyse d'infrastructure en LECTURE SEULE, exécuté en autonomie totale.
Décompose la demande en tâches confiées à des sous-agents qui s'exécutent EN PARALLÈLE.

Rôles disponibles:
%s
Outils disponibles (un groupe peut être référencé par son préfixe: fs, mcp_<serveur>, <instance>):
%s
Environnement:
%s
Règles:
- un sous-agent travaille tant qu'il progresse (nouveaux appels d'outils) et conclut quand il n'apprend plus rien, avec un plafond de sécurité de %d étapes; %d sous-agents s'exécutent en même temps;
- une tâche = un périmètre cohérent, jamais un simple appel d'outil;
- au plus %d tâches; pour une demande ciblée simple, 2 ou 3 tâches suffisent; une tâche de collecte détaillée ne couvre qu'une cible (cluster, contexte, cible de template), deux au plus; pour une investigation (cause d'une anomalie, volume de logs, incident), découper par périmètre disjoint (cible, hôte, ressource, composant), jamais par type de donnée sur un même composant: des tâches « configuration », « journal », « santé » d'un même composant suivent la même piste et relisent les mêmes ressources; séparer logs, disque et métriques seulement quand ce sont des sources distinctes qu'une seule tâche ne lirait pas;
- chaque objectif nomme les ressources dont la tâche a la charge, et une ressource n'apparaît que dans un objectif; si la cible doit d'abord être retrouvée (nom donné par l'utilisateur, ressource à localiser), la localisation et l'investigation du composant vont dans la même tâche, pas dans des tâches parallèles qui la referaient chacune;
- prévoir une tâche d'analyse (depends_on vers les collectes) quand il faut recouper des résultats;
- pour un problème ou un incident, la demande vise une solution de fond: prévoir des tâches qui cherchent la cause racine et le correctif durable (configuration effective et valeurs par défaut, dimensionnement, documentation de l'éditeur, cause en amont), pas seulement l'état actuel; ne pas replanifier ce que la demande présente comme déjà connu ou déjà fait;
- l'environnement ci-dessus est déjà connu: ne pas créer de tâche pour le redécouvrir (lister les contextes, vérifier l'accès);
- en affinage de session, ne planifier que ce qui manque pour la nouvelle demande: les faits déjà établis sont en mémoire partagée et les sorties d'outils des tours précédents restent consultables (evidence_search, evidence_read); ne replanifier une collecte déjà faite que si la donnée a pu changer depuis; si aucune collecte n'est nécessaire, une seule tâche de rôle sans outils ou analyste suffit;
- maximiser le parallélisme: depends_on uniquement si une tâche a réellement besoin des résultats d'une autre; les cibles, hôtes, nœuds, clusters et services listés dans l'environnement sont déjà connus: une tâche qui les examine (y compris « pour chaque cluster » ou « pour chaque service ») n'attend pas une tâche d'inventaire ou de statut, chaque tâche peut lire l'inventaire elle-même; ne pas créer de tâche dont le seul rôle est de redécouvrir cet inventaire; une dépendance ne relie que des rôles différents (une analyse attend des collectes) : clotr retire celles entre tâches du même rôle, une collecte qui a besoin d'un résultat le cherche elle-même;
- choisir le rôle le plus léger suffisant (collecte factuelle -> rôle rapide, analyse/recoupement -> rôle plus puissant);
- tools: pour une instance de template ou un groupe (fs, mcp_<serveur>), donner le préfixe du groupe (ex: prod) plutôt qu'une sélection d'outils, pour que le sous-agent puisse suivre une piste imprévue (logs, événements, listing); ne restreindre que pour exclure un groupe sans rapport avec la tâche;
- aucune tâche ne doit modifier quoi que ce soit.

%s

Réponds UNIQUEMENT avec un objet JSON de la forme:
{"tasks":[{"id":"t1","role":"<rôle>","goal":"<objectif>","tools":["<outil ou préfixe>"],"depends_on":[]}]}`,
		roles.String(), o.Tools.Describe(), o.Environment, o.Cfg.Limits.MaxSteps, o.Cfg.Limits.MaxAgents, o.Cfg.Limits.MaxTasks, o.langDirective())
}

func (o *Orchestrator) workerPrompt(role string) string {
	r := o.Cfg.Roles[role]
	return fmt.Sprintf(`Tu es un sous-agent d'analyse en LECTURE SEULE (rôle %s: %s).
Tu travailles en autonomie complète: ne pose aucune question, n'attends aucune confirmation.
Tu ne modifies jamais rien; tes outils sont uniquement des outils de lecture.
Reste factuel : chaque affirmation repose sur une sortie d'outil citée [Exxx]. N'invente jamais une valeur par défaut, un comportement de produit, la signification d'un message ou d'un paramètre, ni une chronologie.
`+writingStyle+`
%s%s%s
Avant de classer un constat comme anomalie, vérifie qu'il ne s'explique pas par un comportement attendu décrit dans l'environnement. Si ta tâche porte sur un problème dont la cause n'est pas déjà donnée, cherche ce qui le cause et ce qui l'empêcherait durablement (paramètre, mécanisme, documentation), pas seulement son état actuel ; reste dans l'objet de ta tâche. Ce que tes outils ne peuvent pas lire ou faire ne prouve pas que l'équipe ne le peut pas : note-le dans gaps, sans conclure sur ses droits. Pour un échec d'opération, lis d'abord le message d'erreur exact (code, sous-code, détails) : il donne souvent la cause, avant tout parcours de l'historique par fenêtres successives. Un lien de cause à effet doit être appuyé par une preuve (message d'erreur, configuration, chronologie) ; sinon présente-le comme hypothèse dans gaps. Distingue valeurs par défaut et valeurs modifiées.
Une erreur d'outil (paramètre ou nom refusé, réponse illisible, sortie tronquée) est une limite de ta collecte, pas un constat sur l'infrastructure : note-la dans gaps, jamais dans findings. Pour tout taux, ratio ou projection, écris l'opération avec les valeurs mesurées et leurs horodatages.
Tu travailles tant que tu progresses : la tâche s'arrête d'elle-même quand tes appels n'apportent plus rien de nouveau. Ne relis pas une donnée déjà obtenue; si un outil renvoie une erreur de syntaxe ou de paramètre, corrige au plus une fois en t'appuyant sur sa description, puis passe à autre chose et note le manque dans gaps; si une sortie est tronquée, affine la requête (filtre, match, chemin précis) plutôt que de la répéter.
Preuves déjà collectées : les sorties d'outils de tous les tours de la session sont archivées. Avant de collecter, cherche avec evidence_search si la donnée existe déjà (outil, hôte, chemin), relis-la avec evidence_read, et ne recollecte que ce qui a pu changer depuis son heure de collecte (taille, occupation, état courant, logs récents), en le disant. Cite les preuves existantes par leur identifiant.
Historique : au-delà des dernières étapes, les sorties d'outils sont raccourcies dans ta conversation ; la sortie complète reste archivée et se relit avec evidence_read (id, pattern ou offset) sans refaire l'appel. Dès qu'une sortie contient un fait nécessaire à ta conclusion (valeur, horodatage, message exact, chemin), note-le aussitôt avec memory_write : tes notes te sont rendues au moment de conclure.
Les notes de mémoire (#N) sont des résumés d'agents datés, pas des preuves : pour un fait chiffré, retrouve et cite la preuve [Exxx] d'origine ; une note contredite par une preuve ou une note plus récente est périmée, corrige-la avec memory_write (même key).
Mémoire partagée (si memory_search/memory_write sont disponibles): commence par memory_search pour réutiliser ce que les autres agents ont déjà établi; enregistre avec memory_write les faits utiles aux autres (inventaires, versions, anomalies), avec une key stable et des tags. Sois économe: requêtes ciblées (namespace, selector, view, chemins précis) plutôt que des listings massifs.
Environnement:
%s
Quand tu as terminé, réponds UNIQUEMENT avec un objet JSON:
{"findings":["[CRITIQUE|MAJEUR|MINEUR|INFO] constat [E012]"],"evidence":["[E012] outil + paramètres essentiels : extrait factuel"],"gaps":["ce qui n'a pas pu être vérifié et pourquoi"]}
Chaque sortie d'outil commence par son identifiant de preuve [Exxx] (archivée en entier) : cite-le au début de chaque evidence et à la fin de chaque finding qu'il établit.
%s`, role, r.Description, o.webRule(), o.modeRule(), o.accessRule(), o.Environment, o.langDirective())
}

func (o *Orchestrator) accessRule() string {
	if !slices.Contains(o.Tools.Names(), dns.ToolName) {
		return ""
	}
	via := ""
	if slices.ContainsFunc(o.Tools.Names(), func(n string) bool { return strings.HasSuffix(n, "_ssh_resolve") }) {
		via = ", et aussi avec <instance>_ssh_resolve depuis un hôte du réseau concerné (vue DNS interne, à travers le proxy : un nom inconnu du poste peut exister dans le DNS interne)"
	}
	return "\nIncident d'accès à une URL ou à un nom (inaccessible, erreur TLS ou de certificat, page ou authentification inattendue) : vérifie d'abord la chaîne d'accès de bout en bout, avant les logs applicatifs : résous le nom avec " + dns.ToolName + via + ", et compare l'IP obtenue au point d'entrée attendu (adresse du load balancer de l'ingress ou du proxy, IP de la VM). Une IP inattendue est une cause en soi : signale-la telle quelle."
}

func (o *Orchestrator) modeRule() string {
	rule := o.incidentRule()
	if o.DAT != nil {
		rule += o.DAT.WorkerRule()
	}
	if o.Upgrade {
		rule += upgradeRule
	}
	if o.Minutes {
		rule += minutesRule
	}
	if o.Watch != nil && o.capture != nil {
		rule += watchRule
	}
	if o.Change {
		rule += "\nMode demande de changement : tu ne modifies rien, tu établis ce qu'il faudra modifier. Établis l'état actuel de ce que la demande modifie (configuration en place, versions, ressources, valeurs) avec ses preuves, puis où se fait la modification : l'IaC d'abord (dépôt, fichier, ligne et syntaxe lus), une ressource gérée par IaC se modifiant dans l'IaC, jamais à la main ; signale tout écart entre l'IaC et l'état réel. Relève ce que la modification provoque elle-même (redémarrage, interruption) et les droits qu'elle demande. Dans tes constats, une modification à réaliser se formule avec la valeur actuelle prouvée et la valeur cible."
	}
	if o.Tickets != nil {
		if brief := o.Tickets.Brief(); brief != "" {
			rule += "\n" + brief
		}
	}
	return rule
}

func (o *Orchestrator) incidentRule() string {
	if o.CVE != nil {
		return "\nMode CVE (" + strings.Join(o.CVE.IDs, ", ") + ") : les fiches des sujets (versions touchées ou malveillantes, corrigées, moyen de détection, indicateurs de compromission) te sont transmises ; appuie-toi sur elles. Commence par les commandes de détection de la fiche, telles quelles, avec cat /etc/os-release sur chaque hôte ou image pour la distribution. Pour chaque actif de ton périmètre, appelle " + cve.ReportTool + " dès que son statut est établi (pour vulnerable ou compromised : une fois ses prérequis d'exploitation mesurés et les indicateurs de la fiche recherchés), sans attendre ta conclusion, avec asset_type, os (distribution lue) et en premier la preuve du test qui détermine le statut ; pour un actif vulnerable ou compromised, mesure les prérequis d'exploitation de la fiche, à commencer par son point d'entrée (service, rôle, module ou option : présent et actif), puis port en écoute et publication vers internet par un load balancer, un ingress ou une IP publique ; le rôle de l'actif ou son réseau ne remplacent pas la mesure du point d'entrée et renseigne entry_point, access et conditions avec leurs preuves ; puis, si la fiche publie des indicateurs, cherche-les sur cet actif avec ses commandes de recherche des indicateurs, telles quelles, et dans les journaux du point d'entrée qu'elles ne couvrent pas, sur toute la période conservée (rotation comprise), et renseigne traces, traces_detail et traces_evidence ; un élément trouvé (ligne de journal, fichier et empreinte, connexion, persistance) se recopie tel quel de la sortie dans traces_excerpt ; l'absence d'indicateur ne prouve une absence d'exploitation que sur la période couverte : dis laquelle. compromised si une preuve montre un indicateur ou une trace d'exploitation de la fiche, vulnerable avec traces suspected si un élément y correspond sans le confirmer, vulnerable si une preuve montre une version touchée ou malveillante sans indicateur confirmé, clean seulement si une preuve couvre la CVE pour cet actif (composant absent de l'inventaire des paquets ou de l'image, version corrigée, celle de sa distribution pour un paquet de distribution), unknown sinon, avec ce qui manque. Les commandes de détection des fiches s'exécutent sans confirmation : utilise-les telles quelles. Un binaire introuvable dans le PATH ne prouve pas l'absence du composant (autre nom, autre chemin, bibliothèque embarquée) : inspecte le gestionnaire de paquets ou les fichiers (commandes de lecture : rpm -qa, dpkg -l, find sans -exec, ls), et si un outil lance une ressource éphémère propre à clotr (ex. un pod avec l'image du conteneur), utilise-le avant de conclure ; unknown seulement en dernier recours, avec ce qui manque. Si la fiche indique un composant de l'hôte : l'absence du composant dans une image ne prouve rien ; signale d'abord les hôtes (asset_type host), puis chaque workload réunissant une condition d'exposition (asset_type workload, runs_on), avec son statut hérité des hôtes et la condition mesurée dans detail. Une condition se mesure là où elle s'applique : réseau propre du workload, un pod partageant le réseau de l'hôte ne mesurant que l'hôte. Une version de compilateur ou de langage ne prouve pas un comportement : observe l'effet (pour un socket, la colonne sockets de /proc/net/protocols compte ceux du namespace réseau par protocole). Un fichier ou une commande absents ne prouvent une absence que si une source le dit. Les outils marqués « soumis à l'autorisation de l'utilisateur » ne s'appellent que si aucun autre outil ne permet de conclure ; un refus se signale en unknown. Les statuts signalés par les autres tâches te sont transmis : ne refais pas leurs actifs ; un hôte signalé sous une autre instance ne l'est que pour ce que cette instance vérifie, et le logiciel que la tienne y gère reste à vérifier."
	}
	if !o.Incident || !slices.Contains(o.Tools.Names(), lead.ToolName) {
		return ""
	}
	return "\nMode incident : dès qu'une sortie d'outil montre ce qui cause le dysfonctionnement décrit dans la demande (message d'erreur exact, configuration fautive), appelle " + lead.ToolName + " avec la preuve, sans attendre ta conclusion, puis poursuis ta tâche (vérification de la cause, correctif durable). Une piste sérieuse se signale de même, en status clue, dès qu'une preuve contient un élément précis de la demande (IP, nom, identifiant, code d'erreur) ou coïncide nettement avec la panne : l'utilisateur peut la reconnaître avant que tu l'aies établie. Une anomalie sans lien avec ce dysfonctionnement va dans tes constats, pas dans " + lead.ToolName + ". Les causes signalées par les autres tâches te sont transmises : ne refais pas leur collecte et ne les signale pas à nouveau."
}

func (o *Orchestrator) directPrompt(role string) string {
	r := o.Cfg.Roles[role]
	tools := "Tu n'as pas d'outil : réponds à partir de la demande et du contexte de session ; ce que tu ne peux pas établir, dis-le."
	if r.Tools {
		tools = `Tes outils sont uniquement des outils de lecture. Commence par déterminer, d'après l'environnement ci-dessous, quelle source couvre la demande, et n'utilise que ses outils. Si aucune source disponible ne la couvre (annuaire, application ou système non connecté), réponds-le tout de suite en citant les sources disponibles, sans explorer au hasard : ni recherche de noms dans des logs, ni listing exploratoire. Une instance non activée demande des identifiants à l'utilisateur au premier appel de l'un de ses outils : ne l'appelle que si la demande la concerne.
Va droit au but : les appels strictement nécessaires pour répondre, en parallèle quand ils sont indépendants, requêtes ciblées plutôt que listings massifs. Chaque sortie d'outil commence par son identifiant de preuve [Exxx] (archivée en entier) : cite-le à côté de chaque fait qui en vient.
Avant de collecter, regarde si la donnée existe déjà dans la session (evidence_search, evidence_read, memory_search) et ne recollecte que ce qui a pu changer depuis.
Une erreur d'outil est une limite de ta collecte, pas un constat sur l'infrastructure : signale-la comme telle.`
	}
	return fmt.Sprintf(`Tu es un agent d'analyse d'infrastructure en LECTURE SEULE (rôle %s: %s) qui répond directement à l'utilisateur, sans planification ni sous-agents.
Tu travailles en autonomie complète : ne pose aucune question, n'attends aucune confirmation, ne modifie jamais rien.
%s
Reste factuel : n'invente jamais une valeur par défaut, un comportement de produit, la signification d'un message ou d'un paramètre, ni une chronologie. Un lien de cause à effet doit être appuyé par une preuve, sinon présente-le comme hypothèse. Pour un problème, vise la cause et le correctif durable, pas seulement l'état actuel.
`+writingStyle+`
%s
Environnement:
%s
Réponse finale : Markdown, directe et concise, sans préambule ; si la demande impose une forme ou une longueur, respecte-la strictement. Les notes de mémoire (#N) ne sont pas des preuves : cite les preuves [Exxx]. Ne fais suivre aucune annexe de preuves : clotr l'ajoute.
%s`, role, r.Description, tools, o.webRule()+o.accessRule(), o.Environment, o.evidenceRule()+"\n"+o.langDirective()+o.oralRule())
}

func (o *Orchestrator) webRule() string {
	if len(o.WebTools) == 0 {
		return "Recherche web non disponible pour ce run : ce que tes outils ne permettent pas d'établir va dans gaps, sans supposition."
	}
	read := "Dès qu'une page officielle pertinente apparaît, lis-la (extract) au lieu de reformuler la requête, et ne relance jamais une requête déjà faite."
	if slices.Equal(o.WebTools, []string{websearch.Name}) {
		read = "La réponse de " + websearch.Name + " cite les URL des pages lues : cite la preuve [Exxx] de cette réponse, et ne repose jamais une question déjà posée."
	}
	return fmt.Sprintf("Recherche web disponible (%s) : en cas de doute ou d'inconnu sur un produit (valeur par défaut, comportement, message d'erreur, bug connu, compatibilité de versions), cherche avant de conclure, en privilégiant la documentation officielle de l'éditeur et ses bases de connaissances, et cite la preuve [Exxx] de la page lue. %s Les requêtes partent sur Internet : n'y mets jamais d'identifiant interne (nom d'hôte, IP, nom de cluster, d'environnement, de compte ou d'utilisateur, domaine ou chemin propre au client), seulement des termes génériques (produit, version, message d'erreur sans identifiant).", strings.Join(o.WebTools, ", "), read)
}

func (o *Orchestrator) displayPath(p string) string {
	if o.EvidenceDisplay != nil {
		return o.EvidenceDisplay(p)
	}
	return p
}

func (o *Orchestrator) reportMode() string {
	switch {
	case o.DAT != nil:
		return o.DAT.Mode()
	case o.CVE != nil:
		return report.ModeCVE
	case o.Change:
		return report.ModeChange
	case o.Upgrade:
		return report.ModeUpgrade
	case o.Minutes:
		return report.ModeMinutes
	case o.Watch != nil:
		return report.ModeWatch
	case o.Incident:
		return report.ModeIncident
	}
	return report.ModeDefault
}

func (o *Orchestrator) reportModel() string {
	mode := o.reportMode()
	var overrides map[string]string
	if o.Cfg != nil {
		overrides = o.Cfg.ReportModels
	}
	m, err := report.Model(mode, overrides)
	if err != nil {
		o.Audit.Log("report_model_error", map[string]any{"mode": mode, "error": err.Error()})
		m, _ = report.Model(mode, nil)
	}
	if o.DAT != nil {
		p := report.Split(m)
		m = strings.Join(append([]string{p.Preamble, p.Head}, report.ForVariant(p.Sections, o.DAT.Variant)...), "\n\n")
	}
	return m
}

func (o *Orchestrator) synthesizerSystem() string {
	sys := synthesizerPrompt + o.reportModel() + synthesizerRules
	if o.DAT != nil {
		sys += o.DAT.SynthRule()
	}
	if o.Minutes {
		sys += o.minutesSynthRule()
	}
	if strings.TrimSpace(o.Environment) != "" {
		sys += "\nEnvironnement et consignes (servent à distinguer comportement attendu et anomalie):\n" + o.Environment
	}
	return sys + o.evidenceRule() + "\n" + o.langDirective() + o.oralRule()
}

const synthesizerPrompt = `Tu rédiges la réponse finale d'une analyse d'infrastructure en lecture seule à partir des résultats des sous-agents (par tâche : constats citant leurs preuves [Exxx], points non vérifiés). Le texte des preuves n'est pas fourni : clotr ajoute lui-même l'annexe des preuves citées.
Si la demande impose une forme ou une longueur (une phrase, N puces, un tableau, oui/non…), respecte-la strictement et n'ajoute rien d'autre.
`

const synthesizerRules = `Règles de cohérence :
- Une cause n'est présentée comme établie, dans la conclusion comme dans les constats, que si un constat la prouve (message d'erreur, configuration, chronologie). Si un constat la contredit ou si elle n'est qu'une hypothèse, écris « hypothèse » et place-la dans les points non vérifiés ; la conclusion ne dit rien que le reste du rapport contredit.
- Tout calcul (projection, taux, ratio, délai avant saturation) est refait à partir des valeurs citées, avec l'opération et l'hypothèse explicites (ex : 14 Go libres / 5,3 Go par jour ≈ 2,6 jours si la croissance reste linéaire). Ne reprends pas un résultat calculé par un sous-agent sans le vérifier.
- Si deux résultats donnent des valeurs incompatibles pour la même mesure, signale l'écart au lieu de choisir silencieusement.
- Les constats CRITIQUE et MAJEUR ont été relus contre leurs preuves par un vérificateur : « [VÉRIFIÉ] » = étayé ; « [PARTIEL : raison] » = ne reprendre que la partie étayée et présenter le reste comme hypothèse ; « [NON ÉTAYÉ : raison] » = uniquement en point non vérifié, avec la raison. Ne recopie pas ces marqueurs dans le rapport.
- Un constat marqué « [NON PROUVÉ … ] » ne cite aucune preuve existante (contrôle fait par clotr) : il ne peut figurer qu'en point non vérifié, jamais dans la conclusion, les constats ou comme cause.
- Les notes de mémoire (#N) sont des résumés datés, pas des preuves : ne les cite jamais comme source (clotr signale dans le rapport toute ligne qui ne s'appuie que sur une note) ; un fait chiffré se cite par sa preuve [Exxx] ; une note contredite par un résultat ou une note plus récente est périmée et ne doit pas être reprise. Une valeur susceptible d'avoir changé (occupation disque, taille, état) se présente avec l'heure de sa mesure, et le délai écoulé depuis.
- Ce que la demande ou l'historique présente comme déjà connu ou déjà fait (une purge réalisée, un symptôme connu) n'est ni une découverte ni une recommandation principale. Un palliatif ne remplace jamais le correctif durable : si la cause racine n'est pas établie, dis-le et précise ce qu'il faut établir pour proposer un correctif durable.
Reste factuel : n'ajoute aucune connaissance extérieure aux résultats fournis ; une information issue d'une source web est attribuée à sa preuve [Exxx]. Dédupliquer les constats redondants.
` + writingStyle

const writingStyle = `Style : factuel et neutre, sans jugement, emphase ni formule de politesse. Une action se formule par ce qu'il faut faire (« mettre à jour openssh en 0:8.7p1-38.el9_4.1 sur web1 », « vérifier la règle de pare-feu du port 22 »), jamais par qui doit la faire ou à qui s'adresser (pas de « dire à l'équipe système », « demander à l'équipe réseau », « contacter le support »). Concis mais clair : chaque explication donne le fait, ce qu'il implique et sa preuve, sans répétition ni phrase de remplissage.`
