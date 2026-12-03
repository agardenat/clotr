package progress

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/agardenat/clotr/internal/i18n"
)

func TestBoard(t *testing.T) {
	clock := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	b := newBoard(10)
	b.now = func() time.Time { return clock }
	b.start = clock
	b.width = 160
	b.apply(Event{Task: "planner", Kind: "start", Model: "local/model-l"})
	b.apply(Event{Task: "planner", Kind: "plan", Model: "local/model-l", Plan: []PlanItem{
		{ID: "t1", Role: "collector", Goal: "nodes"},
		{ID: "t2", Role: "analyst", Goal: "pods", DependsOn: []string{"t1"}},
	}})
	b.apply(Event{Task: "planner", Kind: "done", Model: "local/model-l", Detail: "2 tâches"})
	b.apply(Event{Task: "synthesizer", Kind: "start", Model: "local/model-l"})
	b.apply(Event{Task: "t1", Kind: "start", Model: "local/model-s", Detail: "nodes"})
	clock = clock.Add(3 * time.Second)
	b.apply(Event{Task: "t1", Kind: "step", Model: "local/model-s", Step: 5})
	b.apply(Event{Task: "t1", Kind: "tool", Detail: `k8s_list {"resource":"nodes"}`})
	out := ansi.Strip(b.render())
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 {
		t.Fatalf("lignes: %d\n%s", len(lines), out)
	}
	ids := []string{"planner", "t1", "t2", "synthesizer"}
	for i, id := range ids {
		if !strings.Contains(lines[i+1], id) {
			t.Errorf("ligne %d sans %s: %s", i+1, id, lines[i+1])
		}
	}
	if !strings.Contains(lines[0], "tasks 0/2") || !strings.Contains(lines[0], "1 tool call") {
		t.Errorf("entête: %s", lines[0])
	}
	if !strings.Contains(lines[1], "✓") || !strings.Contains(lines[2], "█████░░░░░") || !strings.Contains(lines[2], "step 5") || !strings.Contains(lines[2], "tool k8s_list") {
		t.Errorf("lignes: %s\n%s", lines[1], lines[2])
	}
	if !strings.Contains(lines[3], "waiting for t1") || !strings.Contains(lines[3], "·") {
		t.Errorf("attente: %s", lines[3])
	}
	b.apply(Event{Task: "t1", Kind: "done", Detail: "3 constats", Cost: 0.0123, Step: 6})
	if l := ansi.Strip(b.line(b.idx["t1"])); !strings.Contains(l, "6 steps") || strings.Count(l, "0.0123 $") != 1 {
		t.Errorf("tâche terminée: %s", l)
	}
	b.apply(Event{Task: "t2", Kind: "start", Model: "m"})
	b.apply(Event{Task: "t2", Kind: "limit", Detail: "10-step limit reached, forced conclusion", Step: 10})
	if l := ansi.Strip(b.line(b.idx["t2"])); !strings.Contains(l, "step 10") || !strings.Contains(l, "forced conclusion") {
		t.Errorf("limite: %s", l)
	}
	b.apply(Event{Task: "t3", Kind: "start", Model: "m"})
	b.apply(Event{Task: "t3", Kind: "time_limit", Detail: "time almost up, forced conclusion", Step: 7})
	b.apply(Event{Task: "t3", Kind: "done", Detail: "4 findings", Step: 7})
	if l := ansi.Strip(b.line(b.idx["t3"])); !strings.Contains(l, "7 steps") || !strings.Contains(l, "4 findings · time limit") {
		t.Errorf("limite de temps: %s", l)
	}
	b.apply(Event{Task: "t2", Kind: "failed", Detail: "HTTP 401"})
	b.idx["t2"].limited = false
	out = ansi.Strip(b.render())
	if !strings.Contains(out, "tasks 2/3 (1 failed)") || !strings.Contains(out, "0.0123 $") || !strings.Contains(out, "✗") {
		t.Errorf("fin:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if ansi.StringWidth(l) > 160 {
			t.Errorf("ligne trop large (%d): %s", ansi.StringWidth(l), l)
		}
	}
}

func TestBoardFrench(t *testing.T) {
	i18n.SetReport("en")
	i18n.SetUI("fr")
	defer i18n.SetUI("en")
	b := newBoard(10)
	b.width = 160
	b.apply(Event{Task: "planner", Kind: "plan", Plan: []PlanItem{{ID: "t1", Role: "collector"}, {ID: "t2", Role: "analyst", DependsOn: []string{"t1"}}}})
	b.apply(Event{Task: "t1", Kind: "start", Model: "m"})
	b.apply(Event{Task: "t1", Kind: "step", Model: "m", Step: 3})
	out := ansi.Strip(b.render())
	for _, want := range []string{"en cours", "tâches 0/2", "étape 3", "réflexion…", "attend t1", "0 appel d'outil"} {
		if !strings.Contains(out, want) {
			t.Errorf("sans %q:\n%s", want, out)
		}
	}
	b.apply(Event{Task: "t1", Kind: "done", Step: 5, Detail: "x"})
	if l := ansi.Strip(b.line(b.idx["t1"])); !strings.Contains(l, "5 étapes") {
		t.Errorf("terminé: %s", l)
	}
}

func TestBoardHoldsLinesUntilFirstFrame(t *testing.T) {
	b := newBoard(10)
	if _, cmd := b.Update(logMsg("session: x")); cmd != nil {
		t.Fatal("ligne imprimée avant le premier rendu")
	}
	if _, cmd := b.Update(eventMsg(Event{Task: "budget", Model: "p/m", Detail: "d"})); cmd != nil {
		t.Fatal("avertissement imprimé avant le premier rendu")
	}
	if len(b.pending) != 2 {
		t.Fatalf("pending = %d, attendu 2", len(b.pending))
	}
	if _, cmd := b.Update(tickMsg(time.Now())); cmd == nil || !b.ready || b.pending != nil {
		t.Fatal("lignes en attente non imprimées au premier tick")
	}
	if _, cmd := b.Update(logMsg("après")); cmd == nil {
		t.Fatal("ligne non imprimée après le premier rendu")
	}
}

func TestBoardTrailingLineOnlyWhenFinished(t *testing.T) {
	b := newBoard(10)
	b.apply(Event{Task: "planner", Kind: "start", Model: "p/m"})
	if strings.HasSuffix(b.render(), "\n") {
		t.Fatal("ligne vide en bas du tableau pendant le run")
	}
	b.finished = true
	if !strings.HasSuffix(b.render(), "\n") {
		t.Fatal("ligne finale absente : la sortie suivante écraserait la dernière ligne")
	}
}

func TestBoardFitsScreenHeight(t *testing.T) {
	b := newBoard(10)
	b.width, b.height = 120, 13
	for i := 1; i <= 20; i++ {
		id := "t" + string(rune('a'+i))
		b.apply(Event{Task: id, Kind: "start", Model: "m"})
		if i <= 15 {
			b.apply(Event{Task: id, Kind: "done", Detail: "x"})
		}
	}
	b.ask = promptMsg{question: "question\nsur deux lignes", active: true}
	out := ansi.Strip(b.render())
	lines := strings.Split(out, "\n")
	if len(lines) > b.height-1 {
		t.Fatalf("%d lignes pour un écran de %d :\n%s", len(lines), b.height, out)
	}
	for _, id := range []string{"tq", "tr", "ts", "tt", "tu"} {
		if !strings.Contains(out, " "+id+" ") {
			t.Errorf("tâche en cours %s masquée :\n%s", id, out)
		}
	}
	if !strings.Contains(out, "not shown (screen height): ") || !strings.Contains(out, "question") {
		t.Errorf("résumé ou question absents :\n%s", out)
	}
	b.ask = promptMsg{}
	b.finished = true
	if got := strings.Count(ansi.Strip(b.render()), "\n"); got != 21 {
		t.Errorf("tableau final tronqué : %d lignes", got)
	}
}

func TestBoardPrintsJournalLines(t *testing.T) {
	b := newBoard(10)
	b.Update(tickMsg(time.Now()))
	for _, kind := range []string{"evidence", "finding", "gap"} {
		if _, cmd := b.Update(eventMsg(Event{Task: "t1", Kind: kind, Detail: "d"})); cmd == nil {
			t.Fatalf("%s : ligne non imprimée", kind)
		}
	}
	if r, ok := b.idx["t1"]; ok && r.tools != 0 {
		t.Fatal("ligne de journal comptée comme appel d'outil")
	}
}

func TestBoardHighlightsAdvisoryAndActivation(t *testing.T) {
	b := newBoard(10)
	b.Update(tickMsg(time.Now()))
	for _, e := range []Event{{Task: "t0", Kind: "cve", Status: "advisory", Detail: "fiche CVE-1"}, {Task: "vm1", Kind: "activation", Detail: "instance vm1 : activation"}, {Task: "t9", Kind: "notice", Detail: "document trouvé"}} {
		if _, cmd := b.Update(eventMsg(e)); cmd == nil {
			t.Fatalf("%s : ligne non imprimée", e.Kind)
		}
	}
	if _, ok := b.idx["vm1"]; ok {
		t.Fatal("activation comptée comme tâche")
	}
	if _, ok := b.idx["t9"]; ok {
		t.Fatal("message de template compté comme tâche")
	}
}

func TestBoardHighlightsSessionName(t *testing.T) {
	b := newBoard(10)
	b.title = "brave-otter"
	head := b.header()
	if Session("brave-otter") == "brave-otter" || !strings.Contains(head, Session("brave-otter")) {
		t.Fatalf("nom de session non surligné : %q", head)
	}
	if got := ansi.Strip(head); !strings.HasPrefix(got, "clotr · brave-otter · ") {
		t.Fatalf("entête : %q", got)
	}
}

func TestBoardPromptBox(t *testing.T) {
	b := newBoard(10)
	b.Update(promptMsg{question: "\n[clotr] cm — mot de passe de bob : ", input: "hunter2", secret: true, active: true})
	out := ansi.Strip(b.render())
	if !strings.Contains(out, "╭") || !strings.Contains(out, "[clotr] cm — mot de passe de bob :") || strings.Contains(out, "hunter2") {
		t.Fatalf("cadre de saisie : %s", out)
	}
	b.Update(promptMsg{question: "user", input: "bob", active: true})
	if out := ansi.Strip(b.render()); !strings.Contains(out, "› bob") {
		t.Fatalf("saisie non affichée : %s", out)
	}
	b.Update(promptMsg{})
	if out := ansi.Strip(b.render()); strings.Contains(out, "╭") {
		t.Fatalf("cadre resté après la saisie : %s", out)
	}
}

func TestCardRender(t *testing.T) {
	c := &Card{Title: "CVE-1", Score: "CVSS 3.1 7.8 HIGH", Fields: []CardField{
		{Label: "Produit", Lines: []string{"Noyau Linux, composant réseau avec un libellé assez long pour passer à la ligne"}},
		{Label: "Versions touchées", Lines: []string{"< 6.6.159"}},
		{Label: "Commandes", Lines: []string{"uname -r", "rpm -q kernel"}, Code: true},
	}}
	lines := strings.Split(ansi.Strip(c.render(60)), "\n")
	if !strings.HasPrefix(lines[0], "── CVE-1 · CVSS 3.1 7.8 HIGH ─") {
		t.Fatalf("titre: %q", lines[0])
	}
	col := len([]rune("Versions touchées")) + 2
	var seen []string
	for _, l := range lines[1:] {
		if w := ansi.StringWidth(l); w > 60 {
			t.Fatalf("ligne de %d colonnes: %q", w, l)
		}
		seen = append(seen, strings.TrimSpace(string([]rune(l)[col:])))
	}
	if !slices.Contains(seen, "uname -r") || !slices.Contains(seen, "rpm -q kernel") || !slices.Contains(seen, "< 6.6.159") {
		t.Fatalf("valeurs mal alignées: %q", lines)
	}
	if !strings.HasPrefix(lines[2], strings.Repeat(" ", col)) {
		t.Fatalf("suite sans retrait: %q", lines[2])
	}
	if got := ansi.Strip((&Card{Title: "CVE-2"}).render(40)); !strings.HasPrefix(got, "── CVE-2 ─") {
		t.Fatalf("sans score: %q", got)
	}
	long := strings.Repeat("CVSS 3.1 9.8 CRITICAL, vecteur et commentaire ", 3)
	got := strings.Split(ansi.Strip((&Card{Title: "CVE-3", Score: long}).render(60)), "\n")
	if strings.Contains(got[0], "CVSS") || !strings.HasPrefix(got[1], "Score  CVSS 3.1") {
		t.Fatalf("score long: %q", got)
	}
	for _, l := range got {
		if w := ansi.StringWidth(l); w > 60 {
			t.Fatalf("ligne de %d colonnes: %q", w, l)
		}
	}
}

func TestBoardShowsReasoningEffort(t *testing.T) {
	b := newBoard(10)
	b.width = 160
	b.apply(Event{Task: "planner", Kind: "start", Model: "local/model-l", Effort: "max"})
	b.apply(Event{Task: "t1", Kind: "start", Model: "openrouter/some-vendor/a-very-long-model-name-v2", Effort: "high"})
	b.apply(Event{Task: "t2", Kind: "start", Model: "local/model-s"})
	if l := ansi.Strip(b.line(b.idx["planner"])); !strings.Contains(l, "local/model-l (max)") {
		t.Errorf("planner: %s", l)
	}
	l := ansi.Strip(b.line(b.idx["t1"]))
	if !strings.Contains(l, "… (high)") {
		t.Errorf("modèle long: %s", l)
	}
	if l := ansi.Strip(b.line(b.idx["t2"])); strings.Contains(l, "(") {
		t.Errorf("sans niveau: %s", l)
	}
	b.apply(Event{Task: "planner", Kind: "fallback", Model: "local/model-m", Effort: "low", Detail: "x"})
	if l := ansi.Strip(b.line(b.idx["planner"])); strings.Count(l, "local/model-m (low)") != 2 {
		t.Errorf("bascule: %s", l)
	}
	if got := modelCell("a/b", "medium", 30); got != "a/b (medium)" {
		t.Errorf("cellule: %q", got)
	}
}

func TestBoardDoneWithoutStart(t *testing.T) {
	clock := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	b := newBoard(10)
	b.now = func() time.Time { return clock }
	b.start = clock
	b.width = 160
	b.apply(Event{Task: "planner", Kind: "plan", Plan: []PlanItem{{ID: "t1", Role: "collector", Goal: "g"}}})
	b.apply(Event{Task: "planner", Kind: "done", Detail: "1 tâche"})
	out := b.render()
	if strings.Contains(out, "h47m") || strings.Contains(out, "2562047") {
		t.Fatalf("durée d'une ligne terminée sans début :\n%s", out)
	}
}

func TestBoardWaitTimer(t *testing.T) {
	clock := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)
	b := newBoard(10)
	b.now = func() time.Time { return clock }
	b.width, b.height = 160, 20
	b.apply(Event{Task: "w1", Kind: "start", Model: "vm/h1"})
	b.Update(eventMsg{Kind: "waiting", Detail: "attente", Until: clock.Add(10 * time.Minute)})
	clock = clock.Add(3*time.Minute + 12*time.Second)
	out := ansi.Strip(b.render())
	for _, want := range []string{"⏱ capture 03:12 / 10:00", "6:48 left", "Ctrl-C ends the capture"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
	b.height = 3
	if lines := strings.Split(ansi.Strip(b.render()), "\n"); len(lines) > 2 || !strings.Contains(lines[len(lines)-1], "⏱") {
		t.Errorf("minuteur évincé ou tableau trop haut : %q", lines)
	}
	b.height = 20
	b.Update(eventMsg{Kind: "wait_end"})
	if strings.Contains(ansi.Strip(b.render()), "⏱") {
		t.Error("minuteur affiché après la fin de l'attente")
	}
	b.Update(eventMsg{Kind: "waiting", Detail: "attente"})
	clock = clock.Add(75 * time.Minute)
	if out := ansi.Strip(b.render()); !strings.Contains(out, "⏱ capture 1:15:00 · Ctrl-C") || strings.Contains(out, "left") {
		t.Errorf("minuteur sans durée :\n%s", out)
	}
}
