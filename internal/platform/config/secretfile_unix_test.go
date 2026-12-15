//go:build unix

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadSecretStrictModeRejectsSymlink(t *testing.T) {
	target := writeSecret(t, []byte("v"), 0o600)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretPath(link, true); err == nil {
		t.Fatal("symlink accepted in strict mode")
	}
	if got, err := ReadSecretPath(link, false); err != nil || string(got) != "v" {
		t.Fatalf("symlink in lax mode: %q, %v", got, err)
	}
}

func TestReadSecretRejectsFIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	for _, strict := range []bool{true, false} {
		done := make(chan error, 1)
		go func() {
			_, err := ReadSecretPath(fifo, strict)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("FIFO accepted (strict=%v)", strict)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("ReadSecretPath blocked on FIFO (strict=%v)", strict)
		}
	}
}

func TestReadSecretStrictModeRejectsSpecialBits(t *testing.T) {
	path := writeSecret(t, []byte("v"), 0o600)
	if err := os.Chmod(path, 0o600|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSetuid == 0 {
		t.Skip("platform cleared setuid bit")
	}
	if _, err := ReadSecretPath(path, true); err == nil {
		t.Fatal("setuid secret file accepted in strict mode")
	}
}
