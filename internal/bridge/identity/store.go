// Package identity manages the Bridge's local Ed25519 device keypair and pinned
// channel/keyset state with strict 0700 directory and 0600 file permission checks.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

const (
	deviceKeyFileName = "device.key"
	stateFileName     = "state.json"
	maxStateFileBytes = 128 << 10
)

var (
	// ErrInsecureKeyPermissions is returned when the Bridge state directory,
	// device.key, or state.json has permissions wider than 0700/0600, special mode
	// bits, is a symlink, or is not a regular file/directory.
	ErrInsecureKeyPermissions = errors.New("bridge/identity: insecure key or directory permissions")
	// ErrKeysetRollback is returned when an update attempts to store an older keyset version.
	ErrKeysetRollback = errors.New("bridge/identity: server keyset version rollback")
)

// Identity holds the Bridge device's Ed25519 keypair and pinned server metadata.
type Identity struct {
	mu               sync.Mutex
	StateDir         string
	PrivateKey       ed25519.PrivateKey
	PublicKey        ed25519.PublicKey
	DeviceID         uuid.UUID
	ChannelID        uuid.UUID
	ServerKeyset     *crypto.SignedEnvelope
	KeysetVersion    uint64
	LastVerifiedTime time.Time
}

type persistedState struct {
	DeviceID         uuid.UUID              `json:"device_id,omitzero"`
	ChannelID        uuid.UUID              `json:"channel_id,omitzero"`
	ServerKeyset     *crypto.SignedEnvelope `json:"server_keyset,omitempty"`
	KeysetVersion    uint64                 `json:"keyset_version,omitempty"`
	LastVerifiedTime time.Time              `json:"last_verified_time,omitempty"`
}

// LoadOrCreate loads an existing Bridge identity from stateDir or creates a new
// Ed25519 keypair atomically with 0600 permissions inside a 0700 directory.
// It refuses to start with ErrInsecureKeyPermissions if the directory or key
// file already exists with permissions wider than 0700/0600 or via a symlink.
func LoadOrCreate(stateDir string) (*Identity, error) {
	if stateDir == "" {
		return nil, errors.New("bridge/identity: stateDir is required")
	}
	cleanDir := filepath.Clean(stateDir)
	if err := ensureSecureDir(cleanDir); err != nil {
		return nil, err
	}

	keyPath := filepath.Join(cleanDir, deviceKeyFileName)
	priv, pub, err := loadOrCreateKey(cleanDir, keyPath)
	if err != nil {
		return nil, err
	}

	id := &Identity{
		StateDir:   cleanDir,
		PrivateKey: priv,
		PublicKey:  pub,
	}

	statePath := filepath.Join(cleanDir, stateFileName)
	st, err := loadStateFile(statePath)
	if err != nil {
		return nil, err
	}
	if st != nil {
		id.DeviceID = st.DeviceID
		id.ChannelID = st.ChannelID
		id.ServerKeyset = st.ServerKeyset
		id.KeysetVersion = st.KeysetVersion
		if !st.LastVerifiedTime.IsZero() {
			id.LastVerifiedTime = st.LastVerifiedTime.UTC()
		}
	}
	return id, nil
}

// KeyID returns the deterministic public-key fingerprint ("ed25519:<hex>").
func (id *Identity) KeyID() string {
	return crypto.KeyID(id.PublicKey)
}

// PinnedKeyset returns a defensive copy of the pinned server_keyset.
func (id *Identity) PinnedKeyset() *crypto.SignedEnvelope {
	id.mu.Lock()
	defer id.mu.Unlock()
	return cloneEnvelopePtr(id.ServerKeyset)
}

// PinnedState returns a consistent snapshot of the pinned server_keyset,
// monotonic keyset version floor, and monotonic last verified server time.
func (id *Identity) PinnedState() (*crypto.SignedEnvelope, uint64, time.Time) {
	id.mu.Lock()
	defer id.mu.Unlock()
	return cloneEnvelopePtr(id.ServerKeyset), id.KeysetVersion, id.LastVerifiedTime
}

// SaveBinding atomically persists the paired device_id, channel_id, and pinned
// server_keyset. In-memory state is updated only after the disk write succeeds.
func (id *Identity) SaveBinding(deviceID, channelID uuid.UUID, keyset *crypto.SignedEnvelope) error {
	id.mu.Lock()
	defer id.mu.Unlock()

	next := persistedState{
		DeviceID:         deviceID,
		ChannelID:        channelID,
		ServerKeyset:     cloneEnvelopePtr(keyset),
		KeysetVersion:    id.KeysetVersion,
		LastVerifiedTime: id.LastVerifiedTime,
	}
	if err := id.writeStateLocked(next); err != nil {
		return err
	}
	id.DeviceID = next.DeviceID
	id.ChannelID = next.ChannelID
	id.ServerKeyset = next.ServerKeyset
	return nil
}

// UpdateKeyset atomically persists a pinned server_keyset. In-memory state is
// updated only after the disk write succeeds.
func (id *Identity) UpdateKeyset(keyset *crypto.SignedEnvelope) error {
	id.mu.Lock()
	defer id.mu.Unlock()

	next := persistedState{
		DeviceID:         id.DeviceID,
		ChannelID:        id.ChannelID,
		ServerKeyset:     cloneEnvelopePtr(keyset),
		KeysetVersion:    id.KeysetVersion,
		LastVerifiedTime: id.LastVerifiedTime,
	}
	if err := id.writeStateLocked(next); err != nil {
		return err
	}
	id.ServerKeyset = next.ServerKeyset
	return nil
}

// RecordVerifiedHandshake atomically enforces keyset_version and
// last_verified_time monotonicity under the identity mutex, persists to disk
// first, and mutates in-memory state only after the atomic disk write succeeds.
func (id *Identity) RecordVerifiedHandshake(keyset *crypto.SignedEnvelope, keysetVersion uint64, verifiedServerTime time.Time) error {
	id.mu.Lock()
	defer id.mu.Unlock()

	if id.KeysetVersion > 0 && keysetVersion < id.KeysetVersion {
		return fmt.Errorf("%w: got version %d, pinned %d", ErrKeysetRollback, keysetVersion, id.KeysetVersion)
	}

	nextEnv := cloneEnvelopePtr(id.ServerKeyset)
	nextVer := id.KeysetVersion
	if keysetVersion > id.KeysetVersion {
		if keyset != nil {
			nextEnv = cloneEnvelopePtr(keyset)
		}
		nextVer = keysetVersion
	} else if nextEnv == nil && keyset != nil {
		nextEnv = cloneEnvelopePtr(keyset)
		nextVer = keysetVersion
	}

	nextTime := id.LastVerifiedTime
	vt := verifiedServerTime.UTC()
	if !vt.IsZero() && vt.After(nextTime) {
		nextTime = vt
	}

	next := persistedState{
		DeviceID:         id.DeviceID,
		ChannelID:        id.ChannelID,
		ServerKeyset:     nextEnv,
		KeysetVersion:    nextVer,
		LastVerifiedTime: nextTime,
	}
	if err := id.writeStateLocked(next); err != nil {
		return err
	}
	id.ServerKeyset = next.ServerKeyset
	id.KeysetVersion = next.KeysetVersion
	id.LastVerifiedTime = next.LastVerifiedTime
	return nil
}

func (id *Identity) writeStateLocked(st persistedState) error {
	if id.StateDir == "" {
		return nil
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("bridge/identity: marshal state: %w", err)
	}
	return writeFileAtomic0600(id.StateDir, filepath.Join(id.StateDir, stateFileName), raw)
}

func ensureSecureDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("bridge/identity: stat state dir: %w", err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("bridge/identity: create state dir: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("bridge/identity: chmod state dir: %w", err)
		}
		fi, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("bridge/identity: restat state dir: %w", err)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: state dir must be a real directory", ErrInsecureKeyPermissions)
	}
	if perm := fi.Mode().Perm(); perm&^0o700 != 0 {
		return fmt.Errorf("%w: state dir permissions %#o exceed 0700", ErrInsecureKeyPermissions, perm)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: state dir has special mode bits", ErrInsecureKeyPermissions)
	}
	return nil
}

func loadOrCreateKey(dir, keyPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	f, err := openReadNoFollow(keyPath)
	if err != nil {
		if errors.Is(err, ErrInsecureKeyPermissions) {
			return nil, nil, err
		}
		if !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("bridge/identity: open device key: %w", err)
		}
		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, nil, fmt.Errorf("bridge/identity: generate key: %w", genErr)
		}
		if err := writeFileAtomic0600(dir, keyPath, priv); err != nil {
			return nil, nil, err
		}
		return priv, pub, nil
	}
	defer f.Close()

	if err := checkSecureFile(f, deviceKeyFileName); err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, ed25519.PrivateKeySize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("bridge/identity: read device key: %w", err)
	}
	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv = ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(priv, raw) {
			return nil, nil, errors.New("bridge/identity: corrupt Ed25519 private key")
		}
	default:
		return nil, nil, fmt.Errorf("bridge/identity: invalid device key length %d", len(raw))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || crypto.ValidatePublicKey(pub) != nil {
		return nil, nil, errors.New("bridge/identity: invalid derived public key")
	}
	return priv, pub, nil
}

func loadStateFile(statePath string) (*persistedState, error) {
	f, err := openReadNoFollow(statePath)
	if err != nil {
		if errors.Is(err, ErrInsecureKeyPermissions) {
			return nil, err
		}
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("bridge/identity: open state file: %w", err)
	}
	defer f.Close()

	if err := checkSecureFile(f, stateFileName); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStateFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("bridge/identity: read state file: %w", err)
	}
	if len(raw) > maxStateFileBytes {
		return nil, errors.New("bridge/identity: state file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var st persistedState
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("bridge/identity: decode state file: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("bridge/identity: trailing data in state file")
	}
	return &st, nil
}

func checkSecureFile(f *os.File, name string) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("bridge/identity: stat %s: %w", name, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrInsecureKeyPermissions, name)
	}
	if perm := fi.Mode().Perm(); perm&^0o600 != 0 {
		return fmt.Errorf("%w: %s permissions %#o exceed 0600", ErrInsecureKeyPermissions, name, perm)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: %s has special mode bits", ErrInsecureKeyPermissions, name)
	}
	return nil
}

func writeFileAtomic0600(dir, dst string, data []byte) error {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("bridge/identity: random suffix: %w", err)
	}
	tmpPath := filepath.Join(dir, ".tmp-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("bridge/identity: create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("bridge/identity: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("bridge/identity: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("bridge/identity: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("bridge/identity: rename temp file: %w", err)
	}
	cleanup = false
	return nil
}

func cloneEnvelopePtr(env *crypto.SignedEnvelope) *crypto.SignedEnvelope {
	if env == nil {
		return nil
	}
	return &crypto.SignedEnvelope{
		KID:        env.KID,
		RawPayload: bytes.Clone(env.RawPayload),
		Sig:        bytes.Clone(env.Sig),
	}
}
