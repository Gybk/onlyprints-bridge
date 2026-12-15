//go:build windows

package setupui

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestWindowsIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	id, err := LoadIdentity(dir)
	check(t, err)
	check(t, id.SaveBinding(uuid.New(), uuid.New(), nil))
	loaded, err := LoadIdentity(dir)
	check(t, err)
	if !bytes.Equal(loaded.PublicKey, id.PublicKey) || loaded.DeviceID != id.DeviceID || loaded.ChannelID != id.ChannelID {
		t.Fatal("identity did not survive restart")
	}
}
