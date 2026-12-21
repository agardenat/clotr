package voice

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/i18n"
	"github.com/agardenat/clotr/internal/report"
)

type unit struct {
	svc    *Service
	synth  synth
	words  Words
	french Words
}

type Speaker struct {
	conf   *config.VoiceConf
	output []string
	logDir string
	lang   func() string
	mu     sync.Mutex
	units  map[string]*unit
	names  map[string]bool
	say    sync.Mutex
}

func New(c *config.VoiceConf) *Speaker {
	output := c.Output
	if len(output) == 0 {
		output = DefaultOutput()
	}
	dir := ""
	if d, err := os.UserCacheDir(); err == nil {
		dir = filepath.Join(d, "clotr")
	}
	return &Speaker{conf: c, output: output, logDir: dir, lang: i18n.Report, units: map[string]*unit{}}
}

func (s *Speaker) Names(names ...string) {
	s.names = map[string]bool{}
	for _, n := range names {
		s.names[strings.ToLower(n)] = true
	}
}

func (s *Speaker) current() *unit {
	lang := s.lang()
	key := lang
	if _, ok := s.conf.Languages[lang]; !ok {
		key = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.units[key]; ok {
		return u
	}
	svc, pron := s.conf.For(key)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if svc.Local() {
		tr.Proxy = nil
	}
	log := ""
	if s.logDir != "" {
		name := "voice-tts.log"
		if key != "" {
			name = "voice-tts-" + key + ".log"
		}
		log = filepath.Join(s.logDir, name)
	}
	u := &unit{
		svc:    &Service{URL: svc.URL, Command: svc.Command, Ready: svc.ReadyTimeout.Duration, Idle: svc.IdleTimeout.Duration, Log: log},
		synth:  synth{svc: svc, hc: &http.Client{Transport: tr}},
		words:  Pronounce(pron),
		french: PronounceFrench(pron),
	}
	s.units[key] = u
	return u
}

func (s *Speaker) Warm(ctx context.Context) <-chan error {
	u := s.current()
	done := make(chan error, 1)
	go func() {
		err := u.svc.Acquire(ctx)
		if err == nil {
			u.svc.Release()
		}
		done <- err
	}()
	return done
}

func (s *Speaker) Text(text string) string {
	return s.text(s.current(), text)
}

func (s *Speaker) text(u *unit, text string) string {
	lang := s.lang()
	words := u.words
	if lang == "fr" {
		words = u.french
	}
	text = words.Apply(report.Spoken(text))
	text = SpellIdentifiers(text, lang, s.names)
	if lang == "fr" {
		text = SpellNumbers(text)
	}
	return text
}

func (s *Speaker) Say(ctx context.Context, text string) (time.Duration, error) {
	u := s.current()
	text = s.text(u, text)
	if strings.TrimSpace(text) == "" {
		return 0, nil
	}
	s.say.Lock()
	defer s.say.Unlock()
	if err := u.svc.Acquire(ctx); err != nil {
		return 0, err
	}
	defer u.svc.Release()
	start := time.Now()
	body, err := u.synth.stream(ctx, text)
	if err != nil {
		return 0, err
	}
	defer body.Close()
	var first time.Duration
	err = play(ctx, s.output, body, func() { first = time.Since(start) })
	return first, err
}

func (s *Speaker) Started() bool { return s.current().svc.Started() }

func (s *Speaker) Log() string { return s.current().svc.Log }

func (s *Speaker) Close() {
	s.mu.Lock()
	units := make([]*unit, 0, len(s.units))
	for _, u := range s.units {
		units = append(units, u)
	}
	s.mu.Unlock()
	for _, u := range units {
		u.svc.Close()
	}
}
