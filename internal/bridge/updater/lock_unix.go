//go:build darwin || linux || freebsd || openbsd || netbsd

package updater

import (
	"os"
	"syscall"
)

func lockState(dir *os.File) error {
	return syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
