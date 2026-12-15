package config

import (
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/agardenat/clotr/internal/i18n"
)

type VoiceConf struct {
	TTS       VoiceService         `yaml:"tts"`
	Output    []string             `yaml:"output"`
	Pronounce map[string]string    `yaml:"pronounce"`
	Languages map[string]VoiceLang `yaml:"languages"`
	Name      string               `yaml:"name"`
}

type VoiceLang struct {
	TTS       VoiceService      `yaml:"tts"`
	Pronounce map[string]string `yaml:"pronounce"`
}

type VoiceService struct {
	API          string   `yaml:"api"`
	URL          string   `yaml:"url"`
	Command      []string `yaml:"command"`
	Model        string   `yaml:"model"`
	Voice        string   `yaml:"voice"`
	ReadyTimeout Duration `yaml:"ready_timeout"`
	IdleTimeout  Duration `yaml:"idle_timeout"`
}

const (
	VoiceOpenAI = "openai"
	VoicePocket = "pocket-tts"
)

var voiceAPIs = []string{VoicePocket, VoiceOpenAI}

func (v *VoiceConf) applyDefaults() {
	if v.TTS.API == "" {
		v.TTS.API = VoicePocket
	}
	for k, l := range v.Languages {
		if l.TTS.API == "" {
			l.TTS.API = VoicePocket
			v.Languages[k] = l
		}
	}
}

func (v *VoiceConf) validate(fail func(string)) {
	v.TTS.validate("voice.tts", fail)
	for _, k := range slices.Sorted(maps.Keys(v.Languages)) {
		if k != "fr" && k != "en" {
			fail(i18n.T("config.voice_language", k))
		}
		v.Languages[k].TTS.validate("voice.languages."+k+".tts", fail)
	}
}

func (s VoiceService) validate(at string, fail func(string)) {
	if !slices.Contains(voiceAPIs, s.API) {
		fail(i18n.T("config.voice_api", at, s.API, strings.Join(voiceAPIs, "|")))
	}
	u, err := url.Parse(s.URL)
	if s.URL == "" || err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		fail(i18n.T("config.voice_url", at, s.URL))
	}
	if s.ReadyTimeout.Duration < 0 || s.IdleTimeout.Duration < 0 {
		fail(i18n.T("config.voice_ready", at))
	}
	if len(s.Command) > 0 && strings.TrimSpace(s.Command[0]) == "" {
		fail(i18n.T("config.voice_command", at))
	}
}

func (v *VoiceConf) For(lang string) (VoiceService, map[string]string) {
	if l, ok := v.Languages[lang]; ok {
		return l.TTS, l.Pronounce
	}
	return v.TTS, v.Pronounce
}

func (v *VoiceConf) Local() bool {
	if !v.TTS.Local() {
		return false
	}
	for _, l := range v.Languages {
		if !l.TTS.Local() {
			return false
		}
	}
	return true
}

func (s VoiceService) Local() bool {
	u, err := url.Parse(s.URL)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
