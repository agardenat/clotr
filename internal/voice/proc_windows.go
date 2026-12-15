package voice

import "os/exec"

func ownGroup(*exec.Cmd) {}

func signalGroup(c *exec.Cmd, _ bool) {
	_ = c.Process.Kill()
}
