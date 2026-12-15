//go:build darwin || linux || freebsd || openbsd || netbsd

package rtspgeneric

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive advisory lock shared by every process using the pin store.
func lockFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }
