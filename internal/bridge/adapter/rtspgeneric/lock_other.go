//go:build !darwin && !linux && !freebsd && !openbsd && !netbsd

package rtspgeneric

import "os"

// lockFile: without flock only the in-process mutex serializes pin writes.
func lockFile(*os.File) error { return nil }
