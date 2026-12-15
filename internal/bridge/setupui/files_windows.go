//go:build windows

package setupui

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

func PrepareDir(dir string) error { return config.PreparePrivateDir(dir) }

func readConfig(path string) ([]byte, error) { return config.ReadSecretPath(path, true) }

// Use identity's normal atomic SaveBinding/RecordVerifiedHandshake writes.
// Only loading needs a Windows equivalent of the POSIX permission checks.
func LoadIdentity(dir string) (*identity.Identity, error) {
	if err := PrepareDir(dir); err != nil {
		return nil, err
	}
	key := filepath.Join(dir, "device.key")
	if _, err := os.Lstat(key); errors.Is(err, os.ErrNotExist) {
		_, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		tmp, err := os.CreateTemp(dir, ".device-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(tmp.Name())
		if _, err = tmp.Write(sk); err == nil {
			err = tmp.Sync()
		}
		if e := tmp.Close(); err == nil {
			err = e
		}
		if err != nil {
			return nil, err
		}
		if err := os.Rename(tmp.Name(), key); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	raw, err := config.ReadBinarySecretPath(key, true)
	if err != nil || len(raw) != ed25519.PrivateKeySize && len(raw) != ed25519.SeedSize {
		return nil, identity.ErrInsecureKeyPermissions
	}
	sk := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if len(raw) == ed25519.PrivateKeySize && !bytes.Equal(raw, sk) {
		return nil, identity.ErrInsecureKeyPermissions
	}
	id := &identity.Identity{StateDir: dir, PrivateKey: sk, PublicKey: sk.Public().(ed25519.PublicKey)}
	state, err := readConfig(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return id, nil
	}
	if err != nil {
		return nil, err
	}
	var st struct {
		Device   uuid.UUID              `json:"device_id"`
		Channel  uuid.UUID              `json:"channel_id"`
		Keyset   *crypto.SignedEnvelope `json:"server_keyset"`
		Version  uint64                 `json:"keyset_version"`
		Verified time.Time              `json:"last_verified_time"`
	}
	if bridgev1.DecodeStrict(state, &st) != nil {
		return nil, errors.New("invalid device state")
	}
	id.DeviceID, id.ChannelID, id.ServerKeyset, id.KeysetVersion, id.LastVerifiedTime = st.Device, st.Channel, st.Keyset, st.Version, st.Verified
	return id, nil
}
