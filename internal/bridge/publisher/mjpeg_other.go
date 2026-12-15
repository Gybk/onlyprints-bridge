//go:build !windows

package publisher

import "os/exec"

func hideWindow(*exec.Cmd) {}
