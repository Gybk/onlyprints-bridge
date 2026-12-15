//go:build unix

package config

import (
	"os"
	"syscall"
)

// openSecret opens non-blocking so a FIFO or device cannot stall startup; in
// strict mode a symlink as the final path component is refused.
func openSecret(path string, strict bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if strict {
		flags |= syscall.O_NOFOLLOW
	}
	return os.OpenFile(path, flags, 0)
}
