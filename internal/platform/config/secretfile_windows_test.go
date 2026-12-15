//go:build windows

package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"golang.org/x/sys/windows"
)

func TestStrictWindowsRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := config.PreparePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "secret")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := config.ReadSecretPath(file, true); err != nil || string(b) != "test" {
		t.Fatal(err)
	}
	t.Run("reparse", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		if err := os.Symlink(file, link); err != nil {
			t.Skip(err)
		}
		if _, err := config.ReadSecretPath(link, true); err == nil {
			t.Fatal("symlink accepted")
		}
	})
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ReadSecretPath(file, true); err == nil {
		t.Fatal("public DACL accepted")
	}
}
