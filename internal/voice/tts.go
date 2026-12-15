package voice

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/httpx"
	"github.com/agardenat/clotr/internal/i18n"
)

type synth struct {
	svc config.VoiceService
	hc  *http.Client
}

func (s synth) request(ctx context.Context, text string) (*http.Request, error) {
	if s.svc.API == config.VoiceOpenAI {
		body, _ := json.Marshal(map[string]string{"model": s.svc.Model, "input": text, "voice": s.svc.Voice, "response_format": "wav"})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.svc.URL, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, err
	}
	form := url.Values{"text": {text}}
	if s.svc.Voice != "" {
		form.Set("voice_url", s.svc.Voice)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.svc.URL, strings.NewReader(form.Encode()))
	if err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return req, err
}

func (s synth) stream(ctx context.Context, text string) (io.ReadCloser, error) {
	req, err := s.request(ctx, text)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", httpx.UserAgent)
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		return nil, i18n.E("voice.http", s.svc.URL, resp.StatusCode, httpx.Snippet(data, 300))
	}
	return resp.Body, nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
