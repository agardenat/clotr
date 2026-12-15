package voice

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/agardenat/clotr/internal/i18n"
)

const fileArg = "{file}"

func DefaultOutput() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"afplay", fileArg}
	case "windows":
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "(New-Object Media.SoundPlayer '" + fileArg + "').PlaySync()"}
	}
	for _, c := range [][]string{{"aplay", "-q", "-"}, {"paplay"}, {"pw-play", fileArg}} {
		if _, err := exec.LookPath(c[0]); err == nil {
			return c
		}
	}
	return nil
}

func play(ctx context.Context, output []string, audio io.Reader, first func()) error {
	if len(output) == 0 {
		return i18n.E("voice.no_output")
	}
	args := slices.Clone(output)
	var r io.Reader = &firstRead{r: audio, first: first}
	if slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, fileArg) }) {
		f, err := os.CreateTemp("", "clotr-voice-*.wav")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = io.Copy(f, r)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return ctxErr(ctx, err)
		}
		for i, a := range args {
			args[i] = strings.ReplaceAll(a, fileArg, f.Name())
		}
		r = nil
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	ownGroup(cmd)
	cmd.Cancel = func() error {
		signalGroup(cmd, true)
		return nil
	}
	cmd.Stdin = r
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return i18n.E("voice.player", args[0], strings.TrimSpace(stderr.String()))
	}
	if err != nil {
		return i18n.E("voice.player", args[0], err.Error())
	}
	return nil
}

type firstRead struct {
	r     io.Reader
	first func()
	done  bool
}

func (f *firstRead) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if n > 0 && !f.done {
		f.done = true
		if f.first != nil {
			f.first()
		}
	}
	return n, err
}
