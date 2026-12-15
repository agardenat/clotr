package voice

import (
	"context"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agardenat/clotr/internal/config"
	"github.com/agardenat/clotr/internal/i18n"
)

const defaultReady = 3 * time.Minute

type Service struct {
	URL     string
	Command []string
	Ready   time.Duration
	Idle    time.Duration
	Log     string

	mu      sync.Mutex
	cmd     *exec.Cmd
	exited  chan struct{}
	started bool
	busy    int
	timer   *time.Timer
}

const defaultIdle = time.Minute

func (s *Service) Acquire(ctx context.Context) error {
	if err := s.Ensure(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.busy++
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.mu.Unlock()
	return nil
}

func (s *Service) Release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy > 0 {
		s.busy--
	}
	if s.busy > 0 || s.cmd == nil || s.isExited() {
		return
	}
	idle := s.Idle
	if idle <= 0 {
		idle = defaultIdle
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(idle, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.busy == 0 {
			s.stop()
		}
	})
}

func (s *Service) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cmd != nil && !s.isExited()
}

func (s *Service) addr() string {
	u, err := url.Parse(s.URL)
	if err != nil {
		return ""
	}
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

func (s *Service) Reachable() bool {
	c, err := net.DialTimeout("tcp", s.addr(), 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (s *Service) Started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

func (s *Service) Ensure(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Reachable() {
		return nil
	}
	if len(s.Command) == 0 {
		return i18n.E("voice.unreachable", s.URL)
	}
	if s.cmd == nil || s.isExited() {
		if err := s.start(); err != nil {
			return err
		}
	}
	ready := s.Ready
	if ready <= 0 {
		ready = defaultReady
	}
	deadline := time.Now().Add(ready)
	for !s.Reachable() {
		if s.isExited() {
			return i18n.E("voice.exited", s.Command[0], s.Log)
		}
		if time.Now().After(deadline) {
			return i18n.E("voice.not_ready", s.URL, ready, s.Log)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil
}

func (s *Service) isExited() bool {
	if s.exited == nil {
		return true
	}
	select {
	case <-s.exited:
		return true
	default:
		return false
	}
}

func (s *Service) start() error {
	args := make([]string, len(s.Command))
	for i, a := range s.Command {
		args[i] = config.ExpandHome(os.ExpandEnv(a))
	}
	cmd := exec.Command(args[0], args[1:]...)
	ownGroup(cmd)
	if s.Log != "" {
		_ = os.MkdirAll(filepath.Dir(s.Log), 0o700)
		if f, err := os.OpenFile(s.Log, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
			cmd.Stdout, cmd.Stderr = f, f
			defer f.Close()
		}
	}
	if err := cmd.Start(); err != nil {
		return i18n.E("voice.start", strings.Join(args, " "), err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	s.cmd, s.exited, s.started = cmd, exited, true
	return nil
}

func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.stop()
}

func (s *Service) stop() {
	if s.cmd == nil || s.isExited() {
		return
	}
	signalGroup(s.cmd, false)
	select {
	case <-s.exited:
	case <-time.After(5 * time.Second):
		signalGroup(s.cmd, true)
		<-s.exited
	}
}
