package i18n

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

var (
	ui, report = "en", "en"
	uiSet      bool
	uiAuto     bool
	uiHint     string
)

func norm(l string) string {
	if l == "fr" {
		return "fr"
	}
	return "en"
}

func SetUI(l string) {
	uiSet = true
	setUI(l)
}

func DefaultUI(l string) {
	if !uiSet {
		setUI(l)
	}
}

func setUI(l string) {
	uiAuto = l == "auto"
	if uiAuto {
		ui = uiHint
		if ui == "" {
			ui = systemLanguage()
		}
		return
	}
	ui = norm(l)
}

func systemLanguage() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "fr") {
				return "fr"
			}
			return "en"
		}
	}
	return "en"
}

func UIFrom(text string) {
	l, ok := Guess(text)
	if !ok {
		return
	}
	uiHint = l
	if uiAuto {
		ui = l
	}
}

func SetReport(l string) {
	report = norm(l)
}

var (
	frWords = []string{"le", "la", "les", "des", "du", "un", "une", "sur", "dans", "pour", "avec", "est", "sont", "et", "ou", "que", "qui", "quel", "quels", "quelle", "nous", "pas", "touche", "vérifie", "vérifier"}
	enWords = []string{"the", "a", "an", "of", "on", "in", "for", "with", "is", "are", "and", "or", "that", "which", "what", "does", "do", "check", "affected", "affect", "our", "not"}
)

func Guess(text string) (string, bool) {
	fr, en := 0, 0
	for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'à' && r <= 'ÿ')
	}) {
		switch {
		case strings.ContainsAny(w, "àâçéèêëîïôûùüÿœ"):
			fr++
		case slices.Contains(frWords, w):
			fr++
		case slices.Contains(enWords, w):
			en++
		}
	}
	switch {
	case fr > en:
		return "fr", true
	case en > fr:
		return "en", true
	}
	return "", false
}

func ReportFrom(setting, text string) {
	if setting == "fr" || setting == "en" {
		return
	}
	if l, ok := Guess(text); ok {
		SetReport(l)
	}
}

func UI() string {
	return ui
}

func Report() string {
	return report
}

type msg struct{ en, fr string }

func add(m map[string]msg) {
	for k, v := range m {
		if _, dup := msgs[k]; dup {
			panic("i18n: duplicate key " + k)
		}
		msgs[k] = v
	}
}

var msgs = map[string]msg{
	"state.running":        {"running", "en cours"},
	"state.done":           {"done", "terminé"},
	"header.tasks":         {"tasks %d/%d", "tâches %d/%d"},
	"header.failed":        {" (%d failed)", " (%d en échec)"},
	"step.n":               {"step %d", "étape %d"},
	"thinking":             {"thinking…", "réflexion…"},
	"thinking.after_tools": {"%d tool call(s) done, waiting for the model…", "%d appel(s) d'outil terminé(s), attente du modèle…"},
	"tool":                 {"tool %s", "outil %s"},
	"waiting":              {"waiting for %s", "attend %s"},
	"rows.hidden":          {"… not shown (screen height): %s", "… non affichées (hauteur de l'écran) : %s"},
	"fallback":             {"fallback to %s (%s)", "bascule vers %s (%s)"},
	"fallback.after":       {"after error on %s: %s", "après erreur sur %s : %s"},
	"fallback.exhausted":   {"%s used its whole output limit without answering", "%s a épuisé sa limite de sortie sans répondre"},
	"fallback.effort":      {"%s used its whole output limit reasoning at effort %s: retried at effort %s", "%s a épuisé sa limite de sortie en raisonnant en effort %s : relancé en effort %s"},
	"limit":                {"%d-step limit reached, forced conclusion", "limite de %d étapes atteinte, conclusion forcée"},
	"evidence.line":        {"evidence: %d tool outputs archived in %s (clotr session %s --evidence <id>)", "preuves : %d sorties d'outils archivées dans %s (clotr session %s --evidence <id>)"},
	"stopped.steps":        {"step limit", "limite d'étapes"},
	"stopped.stall":        {"no more progress", "plus de progression"},
	"limit.stall":          {"no new tool call for %d steps, conclusion", "aucun appel nouveau depuis %d étapes, conclusion"},
	"stopped.time":         {"time limit", "limite de temps"},
	"limit.time":           {"time almost up, forced conclusion", "temps presque écoulé, conclusion forcée"},
	"stopped.user":         {"conclusion requested", "conclusion demandée"},
	"limit.user":           {"conclusion requested by the user", "conclusion demandée par l'utilisateur"},
	"plan.limited":         {"cause established: tasks limited to the instances used by triage (%s); dropped: %s", "cause établie : tâches limitées aux instances du tri (%s) ; écartées : %s"},
	"plan.fixed":           {"%s, one per instance or infrastructure-as-code repository (fixed plan, no planner)", "%s, une par instance ou dépôt IaC (plan fixe, sans planner)"},
	"concluding":           {"conclusion requested: running tasks conclude with what they have, tasks not yet started are skipped (ctrl+c again to interrupt)", "conclusion demandée : les tâches en cours concluent avec ce qu'elles ont, celles pas encore lancées sont abandonnées (ctrl+c à nouveau pour interrompre)"},
	"task.skipped":         {"not started: conclusion requested", "non lancée : conclusion demandée"},
	"lead.established":     {"established cause #%d: %s", "cause établie #%d : %s"},
	"lead.probable":        {"probable cause #%d: %s", "cause probable #%d : %s"},
	"lead.clue":            {"serious lead #%d: %s", "piste sérieuse #%d : %s"},
	"journal.dir":          {"panic mode: each tool output is archived as it comes in %s/<id>.txt", "mode panique : chaque sortie d'outil est archivée au fil du run dans %s/<id>.txt"},
	"journal.evidence":     {"%s %s %s → %d bytes, %s", "%s %s %s → %d octets, %s"},
	"journal.error":        {"%s %s %s → error: %s", "%s %s %s → erreur : %s"},
	"journal.finding":      {"finding: %s", "constat : %s"},
	"journal.gap":          {"not covered: %s", "non couvert : %s"},
	"lead.replaces":        {" (replaces #%d, withdrawn)", " (corrige #%d, retirée)"},
	"triage":               {"triage: locate the failing component and read its exact error", "tri : localiser le composant en échec et lire son erreur exacte"},
	"continuation":         {"continuation of %s: %s", "suite de %s : %s"},
	"dropped":              {"dropped: unavailable for this run: %s", "écarté : indisponible pour ce run : %s"},
	"budget.dropped":       {"provider dropped for the rest of the run: %s", "provider écarté pour la suite du run : %s"},
	"budget.prefix":        {"budget: %s %s", "budget : %s %s"},
	"stream.reasoning":     {"reasoning… %s", "raisonnement… %s"},
	"stream.writing":       {"writing… %s", "rédaction… %s"},
	"stream.tools":         {"preparing %d tool call(s)… %s", "préparation de %d appel(s) d'outil… %s"},
	"models.used":          {"models used: %s", "modèles utilisés : %s"},
	"models.foreign":       {"NON-sovereign models used: %s", "modèles NON souverains utilisés : %s"},
	"models.allsov":        {"all models used are sovereign", "tous les modèles utilisés sont souverains"},
	"cost.line":            {"cost %s", "coût %s"},
	"cost.run":             {"%s: %s, run cost %.4f $", "%s : %s, coût du run %.4f $"},
	"cost.estimated":       {"%s: %s, run cost ~%.4f $ (estimated from token usage × /model/info prices)", "%s : %s, coût du run ~%.4f $ (estimé : tokens × prix /model/info)"},
	"cost.unreported":      {"%s: %s, cost not reported by provider", "%s : %s, coût non communiqué par le provider"},
	"cost.key":             {" — key %.4f / %.2f $ (%.4f $ left)", " — clé %.4f / %.2f $ (reste %.4f $)"},
	"cost.unlimited":       {" — unlimited", " — illimité"},
	"cost.dropped":         {" — DROPPED: %s", " — ÉCARTÉ : %s"},
	"memory.line":          {"memory: %s (%d sovereign), %d sovereign read by non-sovereign models", "mémoire : %s (%d souveraines), %d souveraines lues par des modèles non souverains"},
	"session.start":        {"session: %s (turn %d) · audit: %s", "session : %s (tour %d) · audit : %s"},
	"web.ask":              {"Allow web search for this run (generic queries sent to %s)? [y/N] ", "Autoriser la recherche web pour ce run (requêtes génériques envoyées à %s) ? [o/N] "},
	"web.on":               {"web search: allowed (%s)", "recherche web : autorisée (%s)"},
	"web.off":              {"web search: not allowed (%s)", "recherche web : non autorisée (%s)"},
	"web.confidential":     {"confidential session", "session confidentielle"},
	"web.denied":           {"refused", "refusée"},
	"web.notty":            {"no terminal to ask", "aucun terminal pour demander"},
	"web.flag":             {"--web no", "--web no"},
	"web.exclude":          {"excluded by -x", "exclu par -x"},
	"web.policy":           {"web_search.policy: deny", "web_search.policy : deny"},
	"web.client_policy":    {"client %s: web_search: deny", "client %s : web_search : deny"},
	"fallback.round":       {"all models failed temporarily (%s), new round in %s", "tous les modèles en échec temporaire (%s), nouveau tour dans %s"},
	"retry":                {"attempt %d on %s failed (%s), retrying in %s", "tentative %d sur %s en échec (%s), nouvel essai dans %s"},
	"raw.output":           {"unstructured output", "sortie non structurée"},
	"verify.goal":          {"verify the critical and major findings of %s against their evidence", "vérifier les constats critiques et majeurs de %s contre leurs preuves"},
	"verify.abandoned":     {"abandoned: conclusion requested", "abandonnée : conclusion demandée"},
	"verify.done":          {"%d confirmed, %d partial, %d unsupported", "%d confirmés, %d partiels, %d non étayés"},
	"answer.rejected":      {"answer rejected by the check, new attempt", "réponse refusée par le contrôle, nouvelle tentative"},
	"session.resynth":      {"session: %s (turn %d) · regenerating the report · %s", "session : %s (tour %d) · régénération du rapport · %s"},
	"session.line":         {"session: %s (turn %d) → %s", "session : %s (tour %d) → %s"},
	"session.refine":       {"refine: clotr run -s %s \"…\"", "affiner : clotr run -s %s \"…\""},
	"session.word.diagram": {"diagram", "schema"},
	"session.word.watch":   {"watch", "suivi"},
	"session.topic_failed": {"session name without summary word: %v", "nom de session sans mot de résumé : %v"},
	"session.header":       {"session %s · created %s · %d turn(s)%s", "session %s · créée %s · %d tour(s)%s"},
	"session.conf":         {" · confidential", " · confidentielle"},
	"session.turn":         {"  turn %d · %s · %s%s", "  tour %d · %s · %s%s"},
	"session.noreport":     {"(no report)", "(pas de rapport)"},
	"sessions.none":        {"no session in %s", "aucune session dans %s"},
	"sessions.head":        {"SESSION\tUPDATED\tTURNS\tCONF\tLAST REQUEST", "SESSION\tMAJ\tTOURS\tCONF\tDERNIÈRE DEMANDE"},
	"yes":                  {"yes", "oui"},
	"models.head":          {"PROVIDER\tMODEL\tTIER\tCONTEXT\tTOOLS\tSOV\tSCORE\tSOURCE", "PROVIDER\tMODÈLE\tTIER\tCONTEXTE\tOUTILS\tSOUV\tSCORE\tSOURCE"},
	"models.fetched":       {"(%s at %s)", "(%s du %s)"},
	"models.discovery":     {"discovery", "découverte"},
	"models.routing":       {"ROUTING", "ROUTAGE"},
	"models.budget":        {"BUDGET", "BUDGET"},
	"models.budget.head":   {"PROVIDER\tSPENT\tMAX\tLEFT\tPERIOD\tRESET\tTHRESHOLDS", "PROVIDER\tDÉPENSÉ\tMAX\tRESTE\tPÉRIODE\tRESET\tSEUILS"},
	"budget.unlimited":     {"unlimited", "illimité"},
	"budget.undeclared":    {"not declared", "non déclaré"},
	"budget.error":         {"ERROR: %s", "ERREUR : %s"},
	"yesno.yes":            {"yes", "oui"},
	"yesno.no":             {"no", "non"},
	"prompt.user":          {"%s — user: ", "%s — utilisateur : "},
	"prompt.user_default":  {"%s — user [%s, Enter to keep]: ", "%s — utilisateur [%s, Entrée pour le garder] : "},
	"prompt.refused":       {"⚠ previous attempt refused: %s\n", "⚠ tentative précédente refusée : %s\n"},
	"prompt.password":      {"%s — password for %s: ", "%s — mot de passe de %s : "},
	"prompt.secret":        {"%s — token: ", "%s — jeton : "},
	"prompt.vault_failed":  {"%s — Vault %s: %v\n", "%s — Vault %s : %v\n"},
	"prompt.store_failed":  {"%s — credentials cache: %v\n", "%s — cache d'identifiants : %v\n"},
	"instance.discovering": {"instance %s: activation (template %s)…", "instance %s : activation (template %s)…"},
	"templates.head":       {"TEMPLATE\tVERSION\tSOURCE\tINSTANCES\tDESCRIPTION", "TEMPLATE\tVERSION\tSOURCE\tINSTANCES\tDESCRIPTION"},
	"templates.dir":        {"templates directory: %s (clotr templates <name> prints a template)", "répertoire des templates : %s (clotr templates <nom> affiche un template)"},
	"instances.filtered":   {"warning: -t leaves out %s matching the request (instance_filtered in the audit; name with -t to use)", "avertissement : -t écarte %s correspondant à la demande (instance_filtered dans l'audit ; à nommer avec -t pour s'en servir)"},
	"instances.title":      {"INSTANCES", "INSTANCES"},
	"instances.head":       {"INSTANCE\tTEMPLATE\tSTATE", "INSTANCE\tTEMPLATE\tÉTAT"},
	"instances.enabled":    {"enabled", "active"},
	"instances.disabled":   {"disabled", "désactivée"},
	"instances.missing":    {"template not found", "template introuvable"},
	"tools.env":            {"ENVIRONMENT", "ENVIRONNEMENT"},
	"tools.exposed":        {"EXPOSED TOOLS", "OUTILS EXPOSÉS"},
	"tools.skipped":        {"MCP %s — skipped (no readOnlyHint nor allow, or denied):", "MCP %s — écartés (ni readOnlyHint ni allow, ou deny) :"},
	"plan.task":            {"%s [%s → %s]\n  goal: %s\n", "%s [%s → %s]\n  but : %s\n"},
	"plan.fallbacks":       {" (+%d fallback)", " (+%d en secours)"},
	"plan.tools":           {"  tools: %s\n", "  outils : %s\n"},
	"plan.deps":            {"  depends on: %s\n", "  dépend de : %s\n"},
	"progress.unavailable": {"progress: dynamic display unavailable: %v", "progression : affichage dynamique indisponible : %v"},
	"chat.placeholder":     {"Your request…", "Votre demande…"},
	"chat.interrupted":     {"interrupted", "interrompu"},
	"chat.interrupting":    {"interrupting… (ctrl+c again to quit)", "interruption… (ctrl+c à nouveau pour quitter)"},
	"chat.copied":          {"copied as Markdown: %d characters (%s)", "copié en Markdown : %d caractères (%s)"},
	"chat.copy.none":       {"no answer to copy", "aucune réponse à copier"},
	"chat.logs.more":       {"… %d earlier lines", "… %d lignes précédentes"},
	"chat.help.input":      {"enter send · alt+enter new line · pgup/pgdown scroll · esc cancel · ctrl+c quit", "entrée envoyer · alt+entrée nouvelle ligne · pgup/pgdown défiler · échap annuler · ctrl+c quitter"},
	"chat.help.running":    {"ctrl+c interrupt · ↑/↓ pgup/pgdown scroll", "ctrl+c interrompre · ↑/↓ pgup/pgdown défiler"},
	"chat.help.idle":       {"r reply · c copy as Markdown · q quit · ↑/↓ pgup/pgdown home/end scroll", "r répondre · c copier en Markdown · q quitter · ↑/↓ pgup/pgdown début/fin défiler"},
	"chat.report":          {"report: %s", "rapport : %s"},
}

var kinds = map[string]msg{
	"kind.budget":       {"budget", "budget"},
	"kind.concluding":   {"concluding", "conclusion"},
	"kind.plan_limited": {"plan", "plan"},
	"kind.done":         {"done", "terminé"},
	"kind.dropped":      {"dropped", "écarté"},
	"kind.failed":       {"failed", "échec"},
	"kind.fallback":     {"fallback", "bascule"},
	"kind.evidence":     {"evidence", "preuve"},
	"kind.finding":      {"finding", "constat"},
	"kind.gap":          {"not covered", "non couvert"},
	"kind.interrupted":  {"interrupted", "interrompu"},
	"kind.activation":   {"activation", "activation"},
	"kind.lead":         {"lead", "cause"},
	"kind.limit":        {"limit", "limite"},
	"kind.note":         {"note", "note"},
	"kind.notice":       {"info", "info"},
	"kind.plan":         {"plan", "plan"},
	"kind.retry":        {"retry", "relance"},
	"kind.skipped":      {"skipped", "non lancée"},
	"kind.stall_limit":  {"stall_limit", "stagnation"},
	"kind.start":        {"start", "début"},
	"kind.step":         {"step", "étape"},
	"kind.time_limit":   {"time_limit", "délai"},
	"kind.tool":         {"tool", "outil"},
	"kind.verification": {"verification", "vérification"},
}

func init() {
	add(kinds)
}

var reportMsgs = map[string]msg{
	"evidence.error":   {"error", "erreur"},
	"evidence.title":   {"Appendix — cited evidence", "Annexe — preuves citées"},
	"evidence.full":    {"Appendix — cited evidence (full outputs)", "Annexe — preuves citées (sorties complètes)"},
	"evidence.missing": {"not found in the session archive (invented identifier?)", "absente de l'archive de la session (identifiant inventé ?)"},
	"evidence.unknown": {"not found in this turn's archive (earlier turn or invented identifier)", "absente de l'archive de ce tour (tour précédent ou identifiant inventé)"},
}

var plurals = map[string]msg{
	"task":      {"task|tasks", "tâche|tâches"},
	"instance":  {"instance|instances", "instance|instances"},
	"step":      {"step|steps", "étape|étapes"},
	"tool call": {"tool call|tool calls", "appel d'outil|appels d'outils"},
	"connector": {"connector|connectors", "connecteur|connecteurs"},
	"finding":   {"finding|findings", "constat|constats"},
	"call":      {"call|calls", "appel|appels"},
	"entry":     {"entry|entries", "entrée|entrées"},
	"line":      {"line|lines", "ligne|lignes"},
	"sample":    {"sample|samples", "relevé|relevés"},
	"retained":  {"retained|retained", "retenue|retenues"},
	"alert":     {"alert|alerts", "alerte|alertes"},
	"source":    {"source|sources", "source|sources"},
}

func pick(m msg, l string) string {
	if l == "fr" {
		return m.fr
	}
	return m.en
}

func R(key string, args ...any) string {
	m, ok := reportMsgs[key]
	if !ok {
		return key
	}
	if len(args) == 0 {
		return pick(m, report)
	}
	return fmt.Sprintf(pick(m, report), args...)
}

func All(key string) []string {
	m, ok := reportMsgs[key]
	if !ok {
		return nil
	}
	return []string{m.en, m.fr}
}

func T(key string, args ...any) string {
	m, ok := msgs[key]
	if !ok {
		return key
	}
	if len(args) == 0 {
		return pick(m, ui)
	}
	return fmt.Sprintf(pick(m, ui), args...)
}

func In(lang, key string, args ...any) string {
	m, ok := msgs[key]
	if !ok {
		return key
	}
	if len(args) == 0 {
		return pick(m, norm(lang))
	}
	return fmt.Sprintf(pick(m, norm(lang)), args...)
}

func E(key string, args ...any) error {
	m, ok := msgs[key]
	if !ok {
		return errors.New(key)
	}
	return fmt.Errorf(pick(m, ui), args...)
}

type Key string

func (k Key) Error() string {
	return T(string(k))
}

func N(n int, key string) string {
	m, ok := plurals[key]
	if !ok {
		return fmt.Sprintf("%d %s", n, key)
	}
	one, many, _ := strings.Cut(pick(m, ui), "|")
	if n == 1 || (ui == "fr" && n == 0) {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
