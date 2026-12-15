//go:build !darwin && !linux && !freebsd && !openbsd && !netbsd && !windows

package updater

import (
	"errors"
	"os"
)

func lockState(*os.File) error { return errors.New("updater: secure locking unavailable") }
