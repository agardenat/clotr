package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/llm"
	"github.com/agardenat/clotr/internal/orchestrator"
	"github.com/agardenat/clotr/internal/progress"
	"github.com/agardenat/clotr/internal/report"
	"github.com/agardenat/clotr/internal/voice"
)

type speechKind int

const (
	sayStart speechKind = iota
	sayLead
	sayFinal
)

type spoken struct {
	kind speechKind
	text string
}

type speech struct {
	sp     *voice.Speaker
	warn   func(string)
	mu     sync.Mutex
	queue  []spoken
	final  bool
	busy   bool
	cancel context.CancelFunc
	idle   *sync.Cond
	wake   chan struct{}
	stop   context.CancelFunc
}

func newSpeaker(cfg *config.Config) *voice.Speaker {
	sp := voice.New(cfg.Voice)
	names := make([]string, 0, len(cfg.Clients))
	for _, cl := range cfg.Clients {
		names = append(names, cl.Name)
	}
	sp.Names(names...)
	return sp
}

func newSpeech(ctx context.Context, cfg *config.Config, confidential bool, warn func(string)) (*speech, error) {
	if cfg.Voice == nil {
		return nil, i18n.E("voice.no_config")
	}
	if confidential && !cfg.Voice.Local() {
		return nil, i18n.E("voice.confidential", cfg.Voice.TTS.URL)
	}
	wctx, stop := context.WithCancel(ctx)
	s := &speech{sp: newSpeaker(cfg), warn: warn, wake: make(chan struct{}, 1), stop: stop}
	s.idle = sync.NewCond(&s.mu)
	go func() {
		if err := <-s.sp.Warm(wctx); err != nil && wctx.Err() == nil {
			warn(err.Error())
		}
	}()
	go s.loop(wctx)
	return s, nil
}

func (s *speech) loop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			s.queue, s.busy = nil, false
			s.idle.Broadcast()
			s.mu.Unlock()
			return
		case <-s.wake:
		}
		for {
			s.mu.Lock()
			if len(s.queue) == 0 {
				s.busy = false
				s.idle.Broadcast()
				s.mu.Unlock()
				break
			}
			item := s.queue[0]
			s.queue = s.queue[1:]
			sctx, cancel := context.WithCancel(ctx)
			s.busy, s.cancel = true, cancel
			s.mu.Unlock()
			if _, err := s.sp.Say(sctx, item.text); err != nil && sctx.Err() == nil {
				s.warn(err.Error())
			}
			cancel()
		}
	}
}

func (s *speech) push(kind speechKind, text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.final {
		return
	}
	if kind == sayFinal {
		s.final = true
		s.queue = slices.DeleteFunc(s.queue, func(it spoken) bool { return it.kind == sayLead })
	}
	s.queue = append(s.queue, spoken{kind, text})
	s.busy = true
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *speech) begin() {
	s.hush()
	s.mu.Lock()
	s.final = false
	s.mu.Unlock()
}

func (s *speech) live() func(string) {
	return func(text string) {
		if oral, done := report.LiveOral(text); done {
			s.push(sayFinal, oral)
		}
	}
}

func (s *speech) finish(ctx context.Context, rep *orchestrator.Report) {
	if rep == nil || ctx.Err() != nil {
		return
	}
	text := rep.Oral
	if text == "" {
		text = report.FirstParagraph(rep.Markdown)
	}
	s.push(sayFinal, text)
}

func (s *speech) wait() {
	s.mu.Lock()
	for s.busy {
		s.idle.Wait()
	}
	s.mu.Unlock()
}

func (s *speech) hush() {
	s.mu.Lock()
	s.queue = nil
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	s.wait()
}

func (s *speech) close() {
	s.hush()
	s.stop()
	s.sp.Close()
}

type speechSink struct {
	progress.Sink
	on func(progress.Event)
}

func (k speechSink) Emit(e progress.Event) {
	k.Sink.Emit(e)
	k.on(e)
}

func (rt *app) startSpeech(ctx context.Context, s *speech, request string, events progress.Sink) progress.Sink {
	go func() { <-s.sp.Warm(ctx) }()
	go func() {
		greet := voiceGreet()
		line, err := rt.spokenLine(ctx, restatePrompt(greet, firstName(rt.cfg.Voice.Name)), "Demande reçue, à annoncer sans y répondre :\n« "+request+" »")
		if err != nil {
			rt.audit.Log("voice_line", map[string]any{"kind": "start", "error": err.Error()})
			return
		}
		if greet {
			voiceGreeted()
		}
		s.push(sayStart, line)
	}()
	return speechSink{Sink: events, on: func(e progress.Event) {
		if e.Kind != "lead" {
			return
		}
		go func() {
			line, err := rt.spokenLine(ctx, leadPrompt, "Piste affichée, à dire avec tes mots :\n« "+e.Detail+" »")
			if err != nil {
				rt.audit.Log("voice_line", map[string]any{"kind": "lead", "error": err.Error()})
				return
			}
			s.push(sayLead, line)
		}()
	}}
}

const spokenStyle = ` Tutoie l'utilisateur. Texte à dire, pas à lire : une phrase courte, ni Markdown, ni liste, ni identifiant de preuve, ni chemin, ni URL, ni commande ; nombres, unités, versions et sigles épelés écrits comme ils se prononcent (« quatre-vingt-dix-huit pour cent », « R K E deux »). Réponds par cette phrase seule.`

func restatePrompt(greet bool, name string) string {
	p := "Tu es clotr, l'assistant d'exploitation qui parle à l'utilisateur au moment où il commence l'analyse de sa demande. Tu ne réponds pas à la demande : tu ne connais pas encore la réponse. Annonce à la première personne ce que tu vas faire (« Je regarde pourquoi… », « Je vérifie… »), en reformulant la demande reçue avec tes mots, sans la répéter mot à mot ni la reprendre comme un ordre."
	if greet {
		p += " C'est votre premier échange de la journée : commence par une salutation brève et naturelle (bonjour, ou bonsoir le soir), sans rien de plus."
		if name != "" {
			p += " L'utilisateur s'appelle " + name + " : salue-le par ce prénom."
		}
	} else {
		p += " Pas de salutation."
	}
	return p + spokenStyle
}

const leadPrompt = "Tu es clotr, l'assistant d'exploitation qui parle à l'utilisateur pendant l'analyse d'un incident. Une piste vient d'apparaître : dis-la avec tes mots, sans la lire telle quelle, en précisant si elle est établie, probable ou à vérifier, sans code d'erreur long." + spokenStyle

func spokenLanguage(lang string) string {
	if lang == "en" {
		return " Écris la phrase en anglais, quelle que soit la langue du texte reçu ou de ces consignes."
	}
	return " Écris la phrase en français, quelle que soit la langue du texte reçu."
}

func (rt *app) spokenLine(ctx context.Context, system, user string) (string, error) {
	system += spokenLanguage(i18n.Report())
	cands, err := rt.router.Light(rt.fastRole())
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var last error
	for _, m := range cands[:min(2, len(cands))] {
		req := llm.Request{Model: m.ID, MaxTokens: 2000, ReasoningEffort: "low", Messages: []llm.Message{{Role: "system", Content: system}, {Role: "user", Content: user}}}
		resp, err := rt.lineCall(ctx, m.Provider, &req)
		if err != nil {
			last = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if len(resp.Choices) == 0 {
			last = i18n.E("voice.empty_line")
			continue
		}
		line := strings.TrimSpace(resp.Choices[0].Message.Content)
		rt.audit.Log("voice_line", map[string]any{"model": m.Ref(), "text": line})
		if line == "" {
			last = i18n.E("voice.empty_line")
			continue
		}
		return line, nil
	}
	return "", last
}

func (rt *app) lineCall(ctx context.Context, provider string, req *llm.Request) (*llm.Response, error) {
	var resp *llm.Response
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		resp, err = rt.pool.Chat(ctx, provider, *req)
		var api *llm.APIError
		if errors.As(err, &api) && api.Status == http.StatusBadRequest && req.ReasoningEffort != "" {
			req.ReasoningEffort = ""
			attempt--
			continue
		}
		if err == nil || !llm.Transient(err) || ctx.Err() != nil {
			return resp, err
		}
		wait := min(max(llm.RetryAfter(err), time.Second), 3*time.Second)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	return resp, err
}

func (rt *app) fastRole() string {
	roles := rt.cfg.WorkerRoles()
	slices.Sort(roles)
	best, rank := "", 0
	for _, r := range roles {
		if k := config.TierRank(rt.cfg.Roles[r].Tier); best == "" || k < rank {
			best, rank = r, k
		}
	}
	return best
}

func firstName(configured string) string {
	if n := strings.TrimSpace(configured); n != "" {
		return n
	}
	full := ""
	if u, err := user.Current(); err == nil {
		if out, err := exec.Command("getent", "passwd", u.Username).Output(); err == nil {
			if f := strings.Split(strings.TrimSpace(string(out)), ":"); len(f) >= 5 {
				full = f[4]
			}
		}
		if full == "" {
			full = u.Name
		}
	}
	full, _, _ = strings.Cut(full, ",")
	if f := strings.Fields(full); len(f) > 0 {
		return f[0]
	}
	return ""
}

func voiceStateFile() string {
	return filepath.Join(config.StateDir(), "clotr", "voice.json")
}

func voiceGreet() bool {
	data, err := os.ReadFile(voiceStateFile())
	if err != nil {
		return true
	}
	var st struct {
		Greeted string `json:"greeted"`
	}
	return json.Unmarshal(data, &st) != nil || st.Greeted != time.Now().Format(time.DateOnly)
}

func voiceGreeted() {
	data, _ := json.Marshal(map[string]string{"greeted": time.Now().Format(time.DateOnly)})
	_ = os.MkdirAll(filepath.Dir(voiceStateFile()), 0o700)
	_ = os.WriteFile(voiceStateFile(), data, 0o600)
}

func writeOral(dir string, rep *orchestrator.Report) {
	if rep == nil || rep.Oral == "" {
		return
	}
	if err := os.WriteFile(dir+string(os.PathSeparator)+"oral.txt", []byte(rep.Oral+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), err)
	}
}

func voiceCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{Use: "voice", Short: i18n.T("cli.voice.short")}
	check := &cobra.Command{
		Use:   i18n.T("cli.voice.check.use"),
		Short: i18n.T("cli.voice.check.short"),
		Long:  i18n.T("cli.voice.check.long"),
		RunE: func(c *cobra.Command, args []string) error {
			return cmdVoiceCheck(c.Context(), o, args, c.OutOrStdout())
		},
	}
	cmd.AddCommand(check)
	return cmd
}

func cmdVoiceCheck(ctx context.Context, o *options, args []string, w io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := loadConfig(o)
	if err != nil {
		return err
	}
	if cfg.Voice == nil {
		return i18n.E("voice.no_config")
	}
	sp := newSpeaker(cfg)
	defer sp.Close()
	svc, _ := cfg.Voice.For(i18n.Report())
	fmt.Fprintln(w, i18n.T("voice.check.server", svc.API, svc.URL))
	t0 := time.Now()
	if err := <-sp.Warm(ctx); err != nil {
		return err
	}
	if sp.Started() {
		fmt.Fprintln(w, i18n.T("voice.check.started", time.Since(t0).Round(100*time.Millisecond), sp.Log()))
	}
	text := i18n.R("voice.check.text")
	if len(args) > 0 {
		text = joinArgs(args)
	}
	fmt.Fprintln(w, i18n.T("voice.check.say", sp.Text(text)))
	first, err := sp.Say(ctx, text)
	if errors.Is(err, context.Canceled) {
		return err
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(w, i18n.T("voice.check.ok", first.Round(10*time.Millisecond)))
	return nil
}

func joinArgs(args []string) string {
	s := ""
	for i, a := range args {
		if i > 0 {
			s += " "
		}
		s += a
	}
	return s
}

func warnLine(msg string) {
	fmt.Fprintln(os.Stderr, i18n.T("cli.warning"), msg)
}
