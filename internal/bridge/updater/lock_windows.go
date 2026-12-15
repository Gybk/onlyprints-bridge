//go:build windows

package updater

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
)

func prepareStateDir(path string) error { return config.PreparePrivateDir(path) }

func openStateLock(path string) (*os.File, error) {
	return os.OpenFile(filepath.Join(path, "updater.lock"), os.O_CREATE|os.O_RDWR, 0600)
}

func lockState(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
}

// Directory handles do not support Sync on Windows.
func replaceState(_ *os.File, src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
