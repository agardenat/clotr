package progress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/agardenat/clotr/internal/creds"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
	"github.com/muesli/cancelreader"
)

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

var (
	stHeader  = lipgloss.NewStyle().Bold(true)
	stFaint   = lipgloss.NewStyle().Faint(true)
	stRunning = lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	stDone    = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	stFailed  = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	stWarn    = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	stLead    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("5"))
	stTicket  = lipgloss.NewStyle().Foreground(lipgloss.Color("4"))
	stAlert   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("1"))
	stAdvice  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	stActive  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	stSession = lipgloss.NewStyle().Bold(true).Reverse(true)
	stCommand = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("3"))
	stPrompt  = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("3")).Padding(0, 1)
)

func Session(name string) string { return stSession.Render(name) }

func Command(s string) string { return stCommand.Render(s) }

const (
	statusPending = "pending"
	statusRunning = "running"
	statusDone    = "done"
	statusFailed  = "failed"
	statusSkipped = "skipped"
	barWidth      = 10
)

type row struct {
	id, role, model, effort, status, detail string
	deps                                    []string
	step, tools                             int
	cost                                    float64
	warn, limited                           bool
	stop                                    string
	start, end                              time.Time
}

type eventMsg Event
type finishMsg struct{}
type promptMsg struct {
	question, input string
	secret, active  bool
}
type tickMsg time.Time
type logMsg string

type board struct {
	rows      []*row
	idx       map[string]*row
	maxSteps  int
	title     string
	start     time.Time
	width     int
	height    int
	frame     int
	toolCalls int
	finished  bool
	ready     bool
	pending   []string
	ask       promptMsg
	wait      waitTimer
	now       func() time.Time
}

type waitTimer struct {
	active       bool
	start, until time.Time
}

func newBoard(maxSteps int) *board {
	return &board{idx: map[string]*row{}, maxSteps: max(maxSteps, 1), start: time.Now(), width: 120, now: time.Now}
}

func tick() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (b *board) Init() tea.Cmd { return tick() }

func (b *board) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tickMsg:
		b.frame++
		if b.finished {
			return b, nil
		}
		if !b.ready {
			b.ready = true
			return b, tea.Batch(b.flushPending(), tick())
		}
		return b, tick()
	case tea.WindowSizeMsg:
		if m.Width > 0 {
			b.width = m.Width
		}
		if m.Height > 0 {
			b.height = m.Height
		}
	case eventMsg:
		if m.Task == "budget" {
			return b, b.println(stWarn.Render(ansi.Truncate(i18n.T("budget.prefix", m.Model, m.Detail), max(b.width-1, 20), "…")))
		}
		switch m.Kind {
		case "lead":
			return b, b.println(stLead.Render(ansi.Wrap(m.Task+" · "+m.Detail, max(b.width-1, 20), "")))
		case "ticket":
			return b, b.println(stTicket.Render(ansi.Wrap(m.Task+" · "+m.Detail, max(b.width-1, 20), "")))
		case "cve":
			if m.Card != nil {
				return b, b.println(m.Card.render(max(b.width-1, 20)) + "\n")
			}
			line := ansi.Wrap(m.Task+" · "+m.Detail, max(b.width-1, 20), "")
			switch m.Status {
			case "vulnerable", "compromised":
				line = stAlert.Render(line)
			case "advisory":
				line = stAdvice.Render(line)
			}
			return b, b.println(line)
		case "notice":
			return b, b.println(stTicket.Render(ansi.Wrap(noticeLine(Event(m)), max(b.width-1, 20), "")))
		case "activation":
			return b, b.println(stActive.Render(ansi.Wrap(m.Detail, max(b.width-1, 20), "")))
		case "captured":
			return b, b.println(stLead.Render(ansi.Wrap(m.Task+" · "+m.Detail, max(b.width-1, 20), "")))
		case "source":
			return b, b.println(stActive.Render(ansi.Wrap(m.Task+" · "+m.Detail, max(b.width-1, 20), "")))
		case "waiting":
			b.wait = waitTimer{active: true, start: b.now(), until: m.Until}
			return b, b.println(stWarn.Bold(true).Render(ansi.Wrap(m.Detail, max(b.width-1, 20), "")))
		case "wait_end":
			b.wait = waitTimer{}
			return b, nil
		case "evidence":
			return b, b.println(stFaint.Render(ansi.Wrap(m.Task+" · "+m.Detail, max(b.width-1, 20), "")))
		case "finding", "gap":
			return b, b.println(ansi.Wrap(m.Task+" · "+i18n.T("journal."+m.Kind, m.Detail), max(b.width-1, 20), ""))
		case "concluding", "plan_limited":
			return b, b.println(stWarn.Render(ansi.Wrap(m.Detail, max(b.width-1, 20), "")))
		}
		b.apply(Event(m))
	case logMsg:
		return b, b.println(ansi.Truncate(string(m), max(b.width-1, 20), "…"))
	case promptMsg:
		b.ask = m
	case finishMsg:
		b.finished = true
		if p := b.flushPending(); p != nil {
			return b, tea.Sequence(p, tea.Quit)
		}
		return b, tea.Quit
	}
	return b, nil
}

var severityStyles = []struct {
	words []string
	style lipgloss.Style
}{
	{[]string{"critical", "critique", "high", "élevé", "elevé", "haut"}, stFailed.Bold(true)},
	{[]string{"medium", "moyen", "modéré"}, stWarn.Bold(true)},
}

func scoreStyle(score string) lipgloss.Style {
	low := strings.ToLower(score)
	for _, s := range severityStyles {
		for _, w := range s.words {
			if strings.Contains(low, w) {
				return s.style
			}
		}
	}
	return stHeader
}

func (c *Card) render(width int) string {
	head := " " + c.Title + " "
	styled := stAdvice.Render(head)
	fields := c.Fields
	if c.Score != "" {
		const margin = 6
		if withScore := head + "· " + c.Score + " "; ansi.StringWidth(withScore)+margin <= width {
			head = withScore
			styled += stAdvice.Render("· ") + scoreStyle(c.Score).Render(c.Score+" ")
		} else {
			fields = append([]CardField{{Label: "Score", Lines: []string{c.Score}, score: true}}, fields...)
		}
	}
	rule := strings.Repeat("─", max(width-ansi.StringWidth(head)-2, 2))
	out := []string{stAdvice.Render("──") + styled + stAdvice.Render(rule)}
	col := 0
	for _, f := range fields {
		col = max(col, ansi.StringWidth(f.Label))
	}
	col += 2
	room := max(width-col, 20)
	for _, f := range fields {
		label := stHeader.Render(f.Label) + strings.Repeat(" ", col-ansi.StringWidth(f.Label))
		for _, value := range f.Lines {
			for _, part := range strings.Split(ansi.Wrap(value, room, ""), "\n") {
				if f.Code {
					part = stRunning.Render(part)
				}
				if f.score {
					part = scoreStyle(c.Score).Render(part)
				}
				out = append(out, label+part)
				label = strings.Repeat(" ", col)
			}
		}
	}
	return strings.Join(out, "\n")
}

func (b *board) println(line string) tea.Cmd {
	if !b.ready {
		b.pending = append(b.pending, line)
		return nil
	}
	return tea.Println(line)
}

func (b *board) flushPending() tea.Cmd {
	if len(b.pending) == 0 {
		return nil
	}
	lines := strings.Join(b.pending, "\n")
	b.pending = nil
	return tea.Println(lines)
}

func (b *board) get(id string) *row {
	if r, ok := b.idx[id]; ok {
		return r
	}
	role := ""
	if id == "planner" || id == "synthesizer" {
		role = id
	}
	r := &row{id: id, role: role, status: statusPending}
	b.idx[id] = r
	if id == "synthesizer" || len(b.rows) == 0 || b.rows[len(b.rows)-1].id != "synthesizer" {
		b.rows = append(b.rows, r)
	} else {
		b.rows = append(b.rows[:len(b.rows)-1], r, b.rows[len(b.rows)-1])
	}
	return r
}

func noticeLine(e Event) string {
	if e.Task == "" {
		return e.Detail
	}
	return e.Task + " · " + e.Detail
}

func (b *board) apply(e Event) {
	now := b.now()
	if e.Kind == "plan" {
		for _, p := range e.Plan {
			r := b.get(p.ID)
			r.role, r.deps = p.Role, p.DependsOn
			r.detail = p.Goal
		}
		return
	}
	r := b.get(e.Task)
	if e.Model != "" && e.Kind != "budget" {
		r.model, r.effort = e.Model, e.Effort
	}
	switch e.Kind {
	case "start":
		r.status, r.start = statusRunning, now
		if e.Detail != "" {
			r.detail = e.Detail
		}
	case "step":
		r.status = statusRunning
		if r.start.IsZero() {
			r.start = now
		}
		r.step = e.Step
		r.detail = i18n.T("thinking")
	case "stream":
		r.status = statusRunning
		if e.Step > 0 {
			r.step = e.Step
		}
		r.detail = e.Detail
	case "tool":
		r.tools++
		b.toolCalls++
		r.detail = i18n.T("tool", e.Detail)
	case "limit", "time_limit", "stall_limit", "interrupted":
		r.limited, r.warn = true, true
		r.detail = e.Detail
		if e.Step > 0 {
			r.step = e.Step
		}
		switch e.Kind {
		case "time_limit":
			r.stop = i18n.T("stopped.time")
		case "interrupted":
			r.stop = i18n.T("stopped.user")
		case "stall_limit":
			r.stop = i18n.T("stopped.stall")
		default:
			r.stop = i18n.T("stopped.steps")
		}
	case "fallback":
		r.warn = true
		r.detail = i18n.T("fallback", e.ModelLabel(), e.Detail)
	case "retry":
		r.warn = true
		r.detail = e.Detail
	case "dropped", "budget":
		r.warn = true
		r.detail = e.Detail
	case "done":
		r.status, r.end, r.detail = statusDone, now, e.Detail
		if r.start.IsZero() {
			r.start = now
		}
		if e.Step > 0 {
			r.step = e.Step
		}
		r.cost = e.Cost
	case "failed":
		r.status, r.end, r.detail = statusFailed, now, e.Detail
		if r.start.IsZero() {
			r.start = now
		}
	case "skipped":
		r.status, r.detail = statusSkipped, e.Detail
	}
}

func (b *board) counts() (done, failed, total int) {
	for _, r := range b.rows {
		if r.id == "planner" || r.id == "synthesizer" {
			continue
		}
		total++
		switch r.status {
		case statusDone:
			done++
		case statusFailed:
			failed++
		}
	}
	return
}

func (b *board) bar(r *row) string {
	filled := 0
	switch r.status {
	case statusDone:
		filled = barWidth
	case statusRunning, statusFailed:
		filled = min(barWidth, r.step*barWidth/b.maxSteps)
		if r.step > 0 && filled == 0 {
			filled = 1
		}
	}
	s := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)
	switch {
	case r.limited:
		return stWarn.Render(s)
	case r.status == statusDone:
		return stDone.Render(s)
	case r.status == statusFailed:
		return stFailed.Render(s)
	case r.status == statusRunning:
		return stRunning.Render(s)
	}
	return stFaint.Render(s)
}

func (b *board) line(r *row) string {
	now := b.now()
	var icon string
	switch r.status {
	case statusRunning:
		icon = stRunning.Render(spinner[b.frame%len(spinner)])
	case statusDone:
		icon = stDone.Render("✓")
	case statusFailed:
		icon = stFailed.Render("✗")
	case statusSkipped:
		icon = stFaint.Render("–")
	default:
		icon = stFaint.Render("·")
	}
	elapsed := ""
	switch {
	case !r.end.IsZero():
		elapsed = fmtDur(r.end.Sub(r.start))
	case !r.start.IsZero():
		elapsed = now.Sub(r.start).Truncate(time.Second).String()
	}
	steps := ""
	switch {
	case r.step > 0 && (r.status == statusDone || r.status == statusFailed):
		steps = i18n.N(r.step, "step")
	case r.step > 0:
		steps = i18n.T("step.n", r.step)
	}
	steps = fmt.Sprintf("%9s", steps)
	if r.limited {
		steps = stWarn.Render(steps)
	}
	detail := r.detail
	if r.status == statusPending && len(r.deps) > 0 {
		detail = i18n.T("waiting", strings.Join(r.deps, ", "))
	}
	if r.status == statusDone && r.stop != "" {
		detail += " · " + r.stop
	}
	if r.status == statusDone && r.cost > 0 {
		detail += fmt.Sprintf(" · %.4f $", r.cost)
	}
	detail = strings.Join(strings.Fields(detail), " ")
	prefix := fmt.Sprintf(" %s %-12s %-11s %-30s %s %s %7s ", icon, ansi.Truncate(r.id, 12, "…"), ansi.Truncate(r.role, 11, "…"), modelCell(r.model, r.effort, 30), b.bar(r), steps, elapsed)
	room := max(b.width-ansi.StringWidth(prefix)-1, 10)
	detail = ansi.Truncate(detail, room, "…")
	switch {
	case r.status == statusFailed:
		detail = stFailed.Render(detail)
	case r.warn && (r.status == statusRunning || r.limited):
		detail = stWarn.Render(detail)
	case r.status != statusRunning:
		detail = stFaint.Render(detail)
	}
	return ansi.Truncate(prefix+detail, max(b.width-1, 20), "…")
}

func modelCell(model, effort string, w int) string {
	if effort == "" {
		return ansi.Truncate(model, w, "…")
	}
	suffix := " (" + effort + ")"
	return ansi.Truncate(ansi.Truncate(model, max(w-ansi.StringWidth(suffix), 8), "…")+suffix, w, "…")
}

func fmtDur(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return d.Truncate(100 * time.Millisecond).String()
}

func (b *board) render() string {
	var box string
	extra := 0
	if b.ask.active {
		box = b.promptBox()
		extra = strings.Count(box, "\n") + 1
	}
	timer := ""
	if b.wait.active && !b.finished {
		timer = b.timer()
		extra++
	}
	lines := []string{b.header()}
	if room := b.height - 2 - extra; !b.finished && b.height > 0 && len(b.rows) > room {
		lines = append(lines, b.fit(room)...)
	} else {
		for _, r := range b.rows {
			lines = append(lines, b.line(r))
		}
	}
	if timer != "" {
		lines = append(lines, timer)
	}
	if b.ask.active {
		lines = append(lines, box)
	}
	out := strings.Join(lines, "\n")
	if b.finished {
		out += "\n"
	}
	return out
}

func (b *board) timer() string {
	now := b.now()
	elapsed := max(now.Sub(b.wait.start), 0)
	line := " ⏱ " + i18n.T("watch.timer", clock(elapsed))
	if !b.wait.until.IsZero() {
		total := b.wait.until.Sub(b.wait.start)
		left := max(b.wait.until.Sub(now), 0)
		filled := barWidth * 2
		if total > 0 {
			filled = min(int(int64(barWidth*2)*int64(elapsed)/int64(total)), barWidth*2)
		}
		line += " / " + clock(total) + " " + strings.Repeat("█", filled) + strings.Repeat("░", barWidth*2-filled) + " · " + i18n.T("watch.timer_left", clock(left+time.Second-1))
	}
	line += " · " + i18n.T("watch.timer_stop")
	return stWarn.Bold(true).Render(ansi.Truncate(line, max(b.width-1, 20), "…"))
}

func clock(d time.Duration) string {
	sec := int(d / time.Second)
	if sec >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", sec/3600, sec/60%60, sec%60)
	}
	return fmt.Sprintf("%02d:%02d", sec/60, sec%60)
}

func (b *board) fit(room int) []string {
	if room < 1 {
		return nil
	}
	shown := map[*row]bool{}
	for _, active := range []bool{true, false} {
		for _, r := range b.rows {
			if len(shown) == room-1 {
				break
			}
			if (r.status == statusRunning || r.status == statusFailed) == active {
				shown[r] = true
			}
		}
	}
	var lines []string
	for _, r := range b.rows {
		if shown[r] {
			lines = append(lines, b.line(r))
		}
	}
	return append(lines, stFaint.Render(ansi.Truncate(i18n.T("rows.hidden", i18n.N(len(b.rows)-len(shown), "task")), max(b.width-1, 20), "…")))
}

func (b *board) header() string {
	done, failed, total := b.counts()
	state := i18n.T("state.running")
	if b.finished {
		state = i18n.T("state.done")
	}
	head := stHeader.Render("clotr · ")
	if b.title != "" {
		head += stSession.Render(b.title) + stHeader.Render(" · ")
	}
	rest := fmt.Sprintf("%s · %s · ", state, b.now().Sub(b.start).Truncate(time.Second)) + i18n.T("header.tasks", done, total)
	if failed > 0 {
		rest += i18n.T("header.failed", failed)
	}
	rest += " · " + i18n.N(b.toolCalls, "tool call")
	return ansi.Truncate(head+stHeader.Render(rest), max(b.width-1, 20), "…")
}

func (b *board) promptBox() string {
	w := max(b.width-5, 20)
	input := []rune(b.ask.input)
	if b.ask.secret {
		input = nil
	}
	if len(input) > w-3 {
		input = append([]rune("…"), input[len(input)-(w-4):]...)
	}
	return stPrompt.Render(ansi.Wrap(strings.TrimSpace(b.ask.question), w, "") + "\n" + stCommand.Render("›") + " " + string(input) + "█")
}

func (b *board) View() tea.View {
	return tea.NewView(b.render())
}

type TUI struct {
	p       *tea.Program
	out     *os.File
	done    chan struct{}
	stop    chan struct{}
	once    sync.Once
	restore func()
	echo    func()
	drained chan struct{}
}

func NewTUI(stderr *os.File, maxSteps int, title string) *TUI {
	t := &TUI{done: make(chan struct{}), stop: make(chan struct{}), drained: make(chan struct{})}
	out, pipe, restore := captureStderr(stderr)
	t.out, t.restore, t.echo = out, restore, quietInput(os.Stdin)
	width, height, err := term.GetSize(out.Fd())
	if err != nil || width <= 0 || height <= 0 {
		width, height = 120, 40
	}
	b := newBoard(maxSteps)
	b.width, b.height, b.title = width, height, title
	t.p = tea.NewProgram(b, tea.WithOutput(out), tea.WithInput(nil), tea.WithoutSignalHandler(), tea.WithWindowSize(width, height))
	if pipe != nil {
		go func() {
			defer close(t.drained)
			sc := bufio.NewScanner(pipe)
			sc.Buffer(make([]byte, 64*1024), 1024*1024)
			for sc.Scan() {
				if line := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(line) != "" {
					t.p.Send(logMsg(line))
				}
			}
			_ = pipe.Close()
		}()
	} else {
		close(t.drained)
	}
	go watchResize(t.p, t.stop, out)
	go func() {
		defer close(t.done)
		if _, err := t.p.Run(); err != nil {
			fmt.Fprintln(out, i18n.T("progress.unavailable", err))
		}
	}()
	return t
}

func (t *TUI) Suspend() (resume func()) {
	select {
	case <-t.stop:
		return func() {}
	default:
	}
	if t.p.ReleaseTerminal() != nil {
		return func() {}
	}
	_, _ = io.WriteString(t.out, ansi.SetModeAltScreenSaveCursor+ansi.CursorHomePosition+ansi.EraseEntireScreen)
	return func() {
		_, _ = io.WriteString(t.out, ansi.ResetModeAltScreenSaveCursor)
		_ = t.p.RestoreTerminal()
	}
}

func (t *TUI) Prompt(ctx context.Context, in *os.File, question string, secret bool) (string, error) {
	select {
	case <-t.stop:
		return "", creds.ErrNoPrompter
	default:
	}
	restore, err := promptMode(in)
	if err != nil {
		return "", creds.ErrNoPrompter
	}
	defer restore()
	discardInput(in)
	r, err := cancelreader.NewReader(in)
	if err != nil {
		return "", creds.ErrNoPrompter
	}
	keys, errc, done, exited := make(chan string), make(chan error, 1), make(chan struct{}), make(chan struct{})
	defer func() {
		close(done)
		r.Cancel()
		<-exited
		_ = r.Close()
	}()
	go func() {
		defer close(exited)
		buf := make([]byte, 256)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				select {
				case keys <- string(buf[:n]):
				case <-done:
					return
				}
			}
			if err != nil {
				errc <- err
				return
			}
		}
	}()
	ask := promptMsg{question: question, secret: secret, active: true}
	t.p.Send(ask)
	defer t.p.Send(promptMsg{})
	var input []rune
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case err := <-errc:
			return "", err
		case s := <-keys:
			for _, c := range ansi.Strip(s) {
				switch c {
				case '\r', '\n', 0x04:
					return string(input), nil
				case 0x7f, 0x08:
					if len(input) > 0 {
						input = input[:len(input)-1]
					}
				case 0x15:
					input = input[:0]
				default:
					if c >= 0x20 {
						input = append(input, c)
					}
				}
			}
			ask.input = string(input)
			t.p.Send(ask)
		}
	}
}

func (t *TUI) Emit(e Event) {
	t.p.Send(eventMsg(e))
}

func (t *TUI) Close() {
	t.once.Do(func() {
		close(t.stop)
		if t.restore != nil {
			t.restore()
		}
		select {
		case <-t.drained:
		case <-time.After(2 * time.Second):
		}
		t.p.Send(finishMsg{})
		<-t.done
		t.echo()
	})
}
