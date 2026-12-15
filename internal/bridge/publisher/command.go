package publisher

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/playbackv1"
)

const (
	clockSkew       = 5 * time.Second
	maxDedupEntries = 10_000
)

var (
	ErrUnknownKey   = errors.New("publisher: unknown command signing key")
	ErrWrongTarget  = errors.New("publisher: command for another device or channel")
	ErrExpired      = errors.New("publisher: command expired or not yet valid")
	ErrReplay       = errors.New("publisher: duplicate command_id")
	ErrBadPayload   = errors.New("publisher: invalid command payload")
	ErrIngestDenied = errors.New("publisher: ingest endpoint not allowed")
)

// DedupStore remembers command IDs until their validity window has passed.
type DedupStore interface {
	// CheckAndAdd returns true if id was already seen; otherwise records it until expiry.
	CheckAndAdd(id uuid.UUID, expiry time.Time) (bool, error)
}

// Command is a verified command; exactly one payload is set.
type Command struct {
	Blink *bridgev1.BlinkPayload
	Start *bridgev1.StreamStartPayload
	Stop  *bridgev1.StreamStopPayload
}

// Verifier applies the §7.1 check order before any command reaches the publisher.
type Verifier struct {
	// Keys returns the certified cmd_signing key for kid from the verified server keyset.
	Keys      func(kid string) (ed25519.PublicKey, bool)
	DeviceID  uuid.UUID
	ChannelID uuid.UUID
	// Now must be server-corrected (agent.Client.ServerNow).
	Now   func() time.Time
	Dedup DedupStore
	// IngestHosts optionally pins the RTMPS ingest host(s) locally.
	IngestHosts []string
}

// Verify checks kid -> signature (before parsing) -> strict decode -> device/channel -> TTL -> dedup.
func (v *Verifier) Verify(env *crypto.SignedEnvelope) (Command, error) {
	if env == nil || v.Keys == nil || v.Now == nil || v.Dedup == nil {
		return Command{}, ErrBadPayload
	}
	pk, ok := v.Keys(env.KID)
	if !ok {
		return Command{}, ErrUnknownKey
	}
	raw, err := crypto.VerifyAndDecode[json.RawMessage](pk, crypto.DSTCommand, env)
	if err != nil {
		return Command{}, err
	}
	hdr, err := bridgev1.PeekCommandHeader(raw)
	if err != nil {
		return Command{}, errors.Join(ErrBadPayload, err)
	}
	var cmd Command
	var id, device, channel uuid.UUID
	var issued, expires int64
	switch hdr.Action {
	case bridgev1.ActionBlink:
		var p bridgev1.BlinkPayload
		if err := bridgev1.DecodeStrict(raw, &p); err != nil || p.PrinterRef == "" || len(p.Params) == 0 {
			return Command{}, ErrBadPayload
		}
		cmd.Blink, id, device, channel, issued, expires = &p, p.CommandID, p.DeviceID, p.ChannelID, p.IssuedAtMs, p.ExpiresAtMs
	case bridgev1.ActionStreamStart:
		var p bridgev1.StreamStartPayload
		if err := bridgev1.DecodeStrict(raw, &p); err != nil || !v.validStart(&p) {
			return Command{}, ErrBadPayload
		}
		cmd.Start, id, device, channel, issued, expires = &p, p.CommandID, p.DeviceID, p.ChannelID, p.IssuedAtMs, p.ExpiresAtMs
	case bridgev1.ActionStreamStop:
		var p bridgev1.StreamStopPayload
		if err := bridgev1.DecodeStrict(raw, &p); err != nil || p.StreamID == uuid.Nil || p.Generation <= 0 {
			return Command{}, ErrBadPayload
		}
		cmd.Stop, id, device, channel, issued, expires = &p, p.CommandID, p.DeviceID, p.ChannelID, p.IssuedAtMs, p.ExpiresAtMs
	default:
		return Command{}, ErrBadPayload
	}
	if id == uuid.Nil || device != v.DeviceID || channel != v.ChannelID {
		return Command{}, ErrWrongTarget
	}
	now := v.Now().UTC()
	iat, exp := time.UnixMilli(issued), time.UnixMilli(expires)
	if !exp.After(iat) || exp.Sub(iat) > bridgev1.MaxCommandTTL || iat.After(now.Add(clockSkew)) || !now.Before(exp) {
		return Command{}, ErrExpired
	}
	seen, err := v.Dedup.CheckAndAdd(id, exp.Add(clockSkew))
	if err != nil {
		return Command{}, err
	}
	if seen {
		return Command{}, ErrReplay
	}
	return cmd, nil
}

func (v *Verifier) validStart(p *bridgev1.StreamStartPayload) bool {
	if p.StreamID == uuid.Nil || p.Generation <= 0 || p.PrinterRef == "" || !playbackv1.MediaPathPattern.MatchString(p.MediaPath) {
		return false
	}
	if tok, err := base64.RawURLEncoding.Strict().DecodeString(p.IngestToken); err != nil || len(tok) != 32 {
		return false
	}
	u, err := url.Parse(p.IngestEndpoint)
	if err != nil || u.Scheme != "rtmps" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || strings.Trim(u.Path, "/") != "" {
		return false
	}
	if len(v.IngestHosts) == 0 {
		return true
	}
	for _, h := range v.IngestHosts {
		if strings.EqualFold(h, u.Hostname()) {
			return true
		}
	}
	return false
}

// FileDedup persists command IDs so replays are rejected across Bridge restarts.
type FileDedup struct {
	path string
	now  func() time.Time
	mu   sync.Mutex
	seen map[uuid.UUID]int64
}

// NewFileDedup loads <stateDir>/command_dedup.json.
func NewFileDedup(stateDir string, now func() time.Time) (*FileDedup, error) {
	if !filepath.IsAbs(stateDir) {
		return nil, errors.New("publisher: state dir must be absolute")
	}
	if now == nil {
		now = time.Now
	}
	d := &FileDedup{path: filepath.Join(stateDir, "command_dedup.json"), now: now, seen: map[uuid.UUID]int64{}}
	b, err := os.ReadFile(d.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil && (json.Unmarshal(b, &d.seen) != nil || d.seen == nil) {
		return nil, errors.New("publisher: corrupt dedup state")
	}
	return d, nil
}

func (d *FileDedup) CheckAndAdd(id uuid.UUID, expiry time.Time) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UnixMilli()
	for k, exp := range d.seen {
		if exp <= now {
			delete(d.seen, k)
		}
	}
	if _, ok := d.seen[id]; ok {
		return true, nil
	}
	if len(d.seen) >= maxDedupEntries {
		return false, errors.New("publisher: dedup store full")
	}
	d.seen[id] = expiry.UnixMilli()
	b, err := json.Marshal(d.seen)
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(d.path), ".dedup-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0o600); err == nil {
		if _, err = tmp.Write(b); err == nil {
			err = tmp.Sync()
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), d.path)
	}
	if err != nil {
		delete(d.seen, id)
		return false, err
	}
	return false, nil
}
