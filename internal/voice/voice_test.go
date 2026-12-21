package voice

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/agardenat/clotr/internal/config"
)

func TestWords(t *testing.T) {
	w := Pronounce(map[string]string{"k8s": "kubernetes", "API": "a p i"})
	got := w.Apply("Clotr lit l'API de k8s ; clotr-conf et monclotr restent. CLOTR.")
	if got != "Clotair lit l'a p i de kubernetes ; Clotair-conf et monclotr restent. Clotair." {
		t.Fatalf("%q", got)
	}
	if got := Pronounce(map[string]string{"clotr": "Clotaire"}).Apply("clotr"); got != "Clotaire" {
		t.Fatalf("la conf remplace la valeur par défaut : %q", got)
	}
}

func TestDefaultFrench(t *testing.T) {
	for k, v := range DefaultFrench {
		if got := SpellIdentifiers(v, "fr", nil); got != v {
			t.Errorf("%s : %q épelé en %q", k, v, got)
		}
	}
	fr := PronounceFrench(map[string]string{"cluster": "clusteur"})
	if got := fr.Apply("clotr lit le cluster RKE2, les backups du NAS et le Cloudera exporter."); got != "Clotair lit le clusteur RKE2, les bakeupes du nasse et le Claoudéra exporteur." {
		t.Fatalf("liste française, surchargée par la conf : %q", got)
	}
}

func fileOutput(t *testing.T) ([]string, string) {
	if runtime.GOOS == "windows" {
		t.Skip("lecteur simulé par sh")
	}
	out := filepath.Join(t.TempDir(), "played.wav")
	return []string{"sh", "-c", "cat > " + out}, out
}

func TestSayPocket(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = append(got, r.PostForm.Get("text"), r.PostForm.Get("voice_url"))
		w.Header().Set("Content-Type", "audio/wav")
		_, _ = w.Write([]byte("RIFFdata"))
	}))
	defer srv.Close()
	output, played := fileOutput(t)
	s := New(&config.VoiceConf{TTS: config.VoiceService{API: config.VoicePocket, URL: srv.URL + "/tts", Voice: "estelle"}, Output: output})
	first, err := s.Say(context.Background(), "**Verdict** : clotr a fini [E001].")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "Verdict : Clotair a fini." || got[1] != "estelle" {
		t.Fatalf("requête : %q", got)
	}
	if data, _ := os.ReadFile(played); string(data) != "RIFFdata" || first <= 0 {
		t.Fatalf("lu : %q, premier son %s", data, first)
	}
	if _, err := s.Say(context.Background(), " `` "); err != nil || len(got) != 2 {
		t.Fatal("texte vide : aucune requête")
	}
}

func TestSayOpenAIAndFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("lecteur simulé par cp")
	}
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte("WAVE"))
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "copie.wav")
	s := New(&config.VoiceConf{TTS: config.VoiceService{API: config.VoiceOpenAI, URL: srv.URL + "/v1/audio/speech", Model: "m", Voice: "v"}, Output: []string{"sh", "-c", "cp '" + fileArg + "' " + dest}})
	if _, err := s.Say(context.Background(), "Bonjour."); err != nil {
		t.Fatal(err)
	}
	if body["input"] != "Bonjour." || body["model"] != "m" || body["voice"] != "v" || body["response_format"] != "wav" {
		t.Fatalf("%v", body)
	}
	if data, _ := os.ReadFile(dest); string(data) != "WAVE" {
		t.Fatalf("%q", data)
	}
}

func TestSayLanguages(t *testing.T) {
	serve := func(tag string, got *[]string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			*got = append(*got, tag+":"+r.PostForm.Get("text"))
			_, _ = w.Write([]byte("RIFF"))
		}))
	}
	var got []string
	fr, en := serve("fr", &got), serve("en", &got)
	defer fr.Close()
	defer en.Close()
	output, _ := fileOutput(t)
	s := New(&config.VoiceConf{
		TTS:       config.VoiceService{URL: fr.URL},
		Pronounce: map[string]string{"cluster": "cleusteur"},
		Languages: map[string]config.VoiceLang{"en": {TTS: config.VoiceService{URL: en.URL}}},
		Output:    output,
	})
	lang := "fr"
	s.lang = func() string { return lang }
	for _, l := range []string{"fr", "en"} {
		lang = l
		if _, err := s.Say(context.Background(), "The cluster has 12 nodes."); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || got[0] != "fr:The cleusteur has douze naudes." || got[1] != "en:The cluster has 12 nodes." {
		t.Fatalf("%q", got)
	}
}

func TestSayErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "voix inconnue", http.StatusBadRequest)
	}))
	defer srv.Close()
	output, _ := fileOutput(t)
	s := New(&config.VoiceConf{TTS: config.VoiceService{URL: srv.URL}, Output: output})
	if _, err := s.Say(context.Background(), "a"); err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "voix inconnue") {
		t.Fatalf("%v", err)
	}
	down := New(&config.VoiceConf{TTS: config.VoiceService{URL: "http://127.0.0.1:1/tts"}, Output: output})
	if _, err := down.Say(context.Background(), "a"); err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Fatalf("serveur absent sans commande : %v", err)
	}
	if err := play(context.Background(), []string{"false"}, strings.NewReader("x"), nil); err == nil {
		t.Fatal("lecteur en échec")
	}
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestHelperServer(t *testing.T) {
	addr := os.Getenv("CLOTR_VOICE_HELPER")
	if addr == "" {
		return
	}
	time.Sleep(300 * time.Millisecond)
	if os.Getenv("CLOTR_VOICE_HELPER_FAIL") != "" {
		os.Exit(3)
	}
	_ = http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("RIFF")) }))
}

func TestService(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("groupes de processus")
	}
	addr := freePort(t)
	t.Setenv("CLOTR_VOICE_HELPER", addr)
	svc := &Service{URL: "http://" + addr + "/tts", Command: []string{os.Args[0], "-test.run=TestHelperServer"}, Ready: 10 * time.Second, Log: filepath.Join(t.TempDir(), "tts.log")}
	if err := svc.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !svc.Started() || !svc.Reachable() {
		t.Fatal("serveur démarré par clotr")
	}
	if err := svc.Ensure(context.Background()); err != nil {
		t.Fatal("second appel : serveur déjà prêt")
	}
	svc.Close()
	if svc.Reachable() {
		t.Fatal("serveur arrêté à la fermeture")
	}
	if err := svc.Ensure(context.Background()); err != nil {
		t.Fatalf("serveur relancé : %v", err)
	}
	svc.Close()

	idle := &Service{URL: "http://" + addr + "/tts", Command: []string{os.Args[0], "-test.run=TestHelperServer"}, Ready: 10 * time.Second, Idle: 300 * time.Millisecond}
	if err := idle.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if !idle.Running() {
		t.Fatal("serveur gardé pendant une phrase")
	}
	idle.Release()
	if !idle.Running() {
		t.Fatal("serveur gardé jusqu'au délai d'inactivité")
	}
	deadline := time.Now().Add(5 * time.Second)
	for idle.Running() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if idle.Running() || idle.Reachable() {
		t.Fatal("serveur arrêté après le délai d'inactivité")
	}
	if err := idle.Acquire(context.Background()); err != nil || !idle.Running() {
		t.Fatalf("serveur relancé à la phrase suivante : %v", err)
	}
	idle.Release()
	idle.Close()

	t.Setenv("CLOTR_VOICE_HELPER_FAIL", "1")
	failing := &Service{URL: "http://" + freePort(t), Command: []string{os.Args[0], "-test.run=TestHelperServer"}, Ready: 10 * time.Second}
	if err := failing.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), filepath.Base(os.Args[0])) {
		t.Fatalf("serveur arrêté avant d'être prêt : %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := &Service{URL: "http://" + freePort(t), Command: []string{"sleep", "30"}}
	if err := slow.Ensure(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("contexte annulé : %v", err)
	}
	slow.Close()
}
