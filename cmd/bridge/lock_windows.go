//go:build windows

package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// The non-Unix pin store only serializes goroutines. Keep its lock file
// exclusively locked across setup and all subsequent adapter sessions.
func lockBridge(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "spki_pins.json.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
