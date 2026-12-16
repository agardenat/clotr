package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/orchestrator"
)

func TestSpeechQueue(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("lecteur simulé par sh")
	}
	var mu sync.Mutex
	var said []string
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		text := r.PostForm.Get("text")
		mu.Lock()
		said = append(said, text)
		mu.Unlock()
		if strings.HasPrefix(text, "Je regarde") {
			<-gate
		}
		_, _ = w.Write([]byte("RIFF"))
	}))
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out")
	cfg := &config.Config{Voice: &config.VoiceConf{TTS: config.VoiceService{API: config.VoicePocket, URL: srv.URL}, Output: []string{"sh", "-c", "cat >> " + out}}}
	var warns []string
	s, err := newSpeech(context.Background(), cfg, false, func(m string) { warns = append(warns, m) })
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.push(sayStart, "Je regarde le cluster.")
	time.Sleep(100 * time.Millisecond)
	s.push(sayLead, "Piste une.")
	s.push(sayLead, "Piste deux.")
	live := s.live()
	live("<oral>Le clus")
	live("<oral>Le cluster est sain.</oral>\n## Con")
	s.push(sayLead, "Piste trop tardive.")
	s.finish(context.Background(), &orchestrator.Report{Oral: "Autre résumé."})
	close(gate)
	s.wait()
	mu.Lock()
	got := strings.Join(said, " | ")
	mu.Unlock()
	if got != "Je regarde le cluster. | Le cluster est sain." {
		t.Fatalf("dit : %s", got)
	}
	s.begin()
	s.finish(context.Background(), &orchestrator.Report{Markdown: "# Rapport\n\n## Conclusion\n\nRien à signaler sur **web1** [E001].\n"})
	s.wait()
	if said[len(said)-1] != "Rien à signaler sur web 1." || len(warns) != 0 {
		t.Fatalf("repli sur le premier paragraphe : %q, avertissements %v", said, warns)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal("audio envoyé au lecteur")
	}
}

func TestSpeechConfig(t *testing.T) {
	if _, err := newSpeech(context.Background(), &config.Config{}, false, nil); err == nil {
		t.Fatal("sans section voice")
	}
	cfg := &config.Config{Voice: &config.VoiceConf{TTS: config.VoiceService{URL: "https://speech.example.test/tts"}}}
	if _, err := newSpeech(context.Background(), cfg, true, nil); err == nil || !strings.Contains(err.Error(), "speech.example.test") {
		t.Fatalf("session confidentielle et serveur distant : %v", err)
	}
}

func TestRestatePrompt(t *testing.T) {
	if !strings.Contains(restatePrompt(true, "Alex"), "salue-le par ce prénom") || strings.Contains(restatePrompt(false, "Alex"), "Alex") || strings.Contains(restatePrompt(true, ""), "prénom") {
		t.Fatal("salutation et prénom seulement au premier échange du jour")
	}
	if !strings.Contains(spokenLanguage("en"), "anglais") || !strings.Contains(spokenLanguage("fr"), "français") {
		t.Fatal("langue de la phrase imposée")
	}
	if firstName(" Alex ") != "Alex" {
		t.Fatal("prénom de la configuration")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if !voiceGreet() {
		t.Fatal("premier échange")
	}
	voiceGreeted()
	if voiceGreet() {
		t.Fatal("déjà salué aujourd'hui")
	}
}
