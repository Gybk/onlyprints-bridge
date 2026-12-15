//go:build windows

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsUpdateLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	a, b := open(), open()
	if err := lockState(a); err != nil {
		t.Fatal(err)
	}
	if lockState(b) == nil {
		t.Fatal("second handle obtained exclusive lock")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := lockState(b); err != nil {
		t.Fatal(err)
	}
}
