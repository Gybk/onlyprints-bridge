package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

const ModeNotify = "notify"

type Installer func(context.Context, string) error
type Config struct {
	StateDir, CurrentVersion, Channel, Mode string
	Roots                                   map[string]ed25519.PublicKey
	Installer                               Installer
}

type Updater struct{ cfg Config }

type UpdateNotice struct {
	Version string `json:"version"`
	Artifact
}

type state struct {
	HighestSeen      string `json:"highest_seen"`
	HighestSeenHash  string `json:"highest_seen_hash"`
	InstalledVersion string `json:"installed_version"`
}

func New(c Config) (*Updater, error) {
	if c.Channel == "" {
		c.Channel = "stable"
	}
	if c.Mode == "" {
		c.Mode = ModeNotify
	}
	if c.Mode != ModeNotify || (c.Channel != "stable" && c.Channel != "beta") || len(c.Roots) == 0 || !versionRE.MatchString(c.CurrentVersion) {
		return nil, errInvalid
	}
	if err := prepareStateDir(c.StateDir); err != nil {
		return nil, err
	}
	return &Updater{cfg: c}, nil
}

func (u *Updater) Check(ctx context.Context, e *crypto.SignedEnvelope, r io.Reader) (UpdateNotice, error) {
	return u.process(ctx, e, r, false)
}

func (u *Updater) ApplyConfirmed(ctx context.Context, e *crypto.SignedEnvelope, r io.Reader) error {
	_, err := u.process(ctx, e, r, true)
	return err
}

func (u *Updater) process(ctx context.Context, e *crypto.SignedEnvelope, r io.Reader, confirm bool) (UpdateNotice, error) {
	var zero UpdateNotice
	if e == nil || r == nil {
		return zero, errInvalid
	}
	m, err := crypto.VerifyAndDecode[ReleaseManifest](u.cfg.Roots[e.KID], crypto.DSTReleaseManifest, e)
	if err != nil {
		return zero, err
	}
	if err = m.Validate(time.Now()); err != nil || m.Channel != u.cfg.Channel || !newer(m.Version, u.cfg.CurrentVersion) {
		return zero, errInvalid
	}
	lock, err := openStateLock(u.cfg.StateDir)
	if err != nil {
		return zero, err
	}
	defer lock.Close()
	if err = lockState(lock); err != nil {
		return zero, err
	}
	path := filepath.Join(u.cfg.StateDir, "updater.json")
	digest := sha256.Sum256(e.RawPayload)
	hash := hex.EncodeToString(digest[:])
	s := state{InstalledVersion: u.cfg.CurrentVersion}
	data, err := config.ReadBinarySecretPath(path, true)
	if err == nil {
		if crypto.DecodeStrict(data, &s) != nil || !versionRE.MatchString(s.HighestSeen) || !newer(m.Version, s.InstalledVersion) {
			return zero, errInvalid
		}
		sameNotice := confirm && m.Version == s.HighestSeen && hash == s.HighestSeenHash
		if !sameNotice && !newer(m.Version, s.HighestSeen) {
			return zero, errInvalid
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return zero, err
	}
	a, ok := m.Artifacts[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return zero, errInvalid
	}
	f, err := os.CreateTemp(u.cfg.StateDir, ".artifact-*")
	if err != nil {
		return zero, err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, a.Size+1))
	closeErr := f.Close()
	expected, _ := hex.DecodeString(a.SHA256)
	if err != nil || closeErr != nil || n != a.Size || subtle.ConstantTimeCompare(h.Sum(nil), expected) != 1 || time.Now().Unix() > m.ExpiresAt {
		return zero, errInvalid
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	s.HighestSeen, s.HighestSeenHash = m.Version, hash
	if confirm {
		if u.cfg.Installer == nil {
			return zero, errors.New("updater: no local installer")
		}
		s.InstalledVersion = m.Version
	}
	tmp, err := os.CreateTemp(u.cfg.StateDir, ".updater-*")
	if err != nil {
		return zero, err
	}
	defer os.Remove(tmp.Name())
	if err = json.NewEncoder(tmp).Encode(s); err == nil {
		err = tmp.Sync()
	}
	closeErr = tmp.Close()
	if err != nil || closeErr != nil {
		return zero, errors.Join(err, closeErr)
	}
	if confirm {
		if err = u.cfg.Installer(ctx, f.Name()); err != nil {
			return zero, err
		}
	}
	if err = replaceState(lock, tmp.Name(), path); err != nil {
		return zero, err
	}
	return UpdateNotice{Version: m.Version, Artifact: a}, nil
}
