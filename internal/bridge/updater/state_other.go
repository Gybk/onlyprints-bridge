//go:build !windows

package updater

import (
	"errors"
	"os"
)

func prepareStateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("updater: insecure state directory")
	}
	return nil
}

func openStateLock(path string) (*os.File, error) { return os.Open(path) }

func replaceState(dir *os.File, src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	return dir.Sync()
}
