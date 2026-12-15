// Package rtspgeneric adapts any local H.264 RTSP/RTSPS camera. The camera URL
// and credentials never leave the Bridge; RTSPS peers are TOFU-pinned by the
// SHA-256 of their SPKI (T15).
package rtspgeneric

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// ErrSPKIMismatch stops streaming until the owner confirms the new key locally.
var ErrSPKIMismatch = fmt.Errorf("%w: rtspgeneric camera TLS key changed", adapter.ErrConfirmationRequired)

var (
	refPattern    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	vendorPattern = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
)

const (
	defaultRTSPSPort = "322"
	defaultRTSPPort  = "554"
)

// PinStore persists SPKI pins per printer local_ref.
type PinStore interface {
	// Get returns an error when the store exists but cannot be read or parsed;
	// callers must fail closed instead of treating that as a first run.
	Get(localRef string) (string, bool, error)
	Put(localRef, pinHex string) error
	// GetOrPut atomically returns the stored pin or stores pinHex on first use (TOFU).
	GetOrPut(localRef, pinHex string) (stored string, created bool, err error)
}

// ErrPinStoreCorrupt means the pin file is unreadable; publishing stops until the owner repairs it locally.
var ErrPinStoreCorrupt = fmt.Errorf("%w: rtspgeneric SPKI pin store unreadable", adapter.ErrConfirmationRequired)

// Config describes one local camera; RTSPURL is strictly local.
type Config struct {
	LocalRef string
	Vendor   string
	Model    string
	RTSPURL  string
	Pins     PinStore
}

// Adapter is a video-only PrinterAdapter.
type Adapter struct {
	cfg  Config
	url  *url.URL
	addr string

	mu       sync.Mutex
	observed string
}

// New validates cfg; RTSPS cameras require a pin store.
func New(cfg Config) (*Adapter, error) {
	if !refPattern.MatchString(cfg.LocalRef) || !vendorPattern.MatchString(cfg.Vendor) || len(cfg.Model) > 80 {
		return nil, errors.New("rtspgeneric: invalid local_ref, vendor or model")
	}
	u, err := url.Parse(cfg.RTSPURL)
	if err != nil || (u.Scheme != "rtsp" && u.Scheme != "rtsps") || u.Hostname() == "" {
		return nil, errors.New("rtspgeneric: camera URL must be rtsp:// or rtsps://")
	}
	if !lan.ValidHost(u.Hostname()) {
		return nil, errors.New("rtspgeneric: camera host must be local")
	}
	if u.Scheme == "rtsps" && cfg.Pins == nil {
		return nil, errors.New("rtspgeneric: RTSPS requires a SPKI pin store")
	}
	port := u.Port()
	if port == "" {
		port = defaultRTSPPort
		if u.Scheme == "rtsps" {
			port = defaultRTSPSPort
		}
	}
	return &Adapter{cfg: cfg, url: u, addr: net.JoinHostPort(u.Hostname(), port)}, nil
}

func (a *Adapter) LocalRef() string       { return a.cfg.LocalRef }
func (a *Adapter) Vendor() string         { return a.cfg.Vendor }
func (a *Adapter) Model() string          { return a.cfg.Model }
func (a *Adapter) Capabilities() []string { return []string{"video_h264"} }

// String never prints the camera URL or its credentials.
func (a *Adapter) String() string { return "rtspgeneric(" + a.cfg.LocalRef + ")" }

// SPKIPin returns hex(SHA-256(SubjectPublicKeyInfo)) of a certificate chain leaf.
func SPKIPin(cs tls.ConnectionState) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", errors.New("rtspgeneric: no peer certificate")
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

func (a *Adapter) verifyPin(cs tls.ConnectionState) error {
	return a.checkPin(cs, pinPreflight)
}

type pinPhase int

const (
	pinPreflight pinPhase = iota
	pinCommit
	pinRequired
)

// Only a completed handshake proves possession of the private key.
func (a *Adapter) checkPin(cs tls.ConnectionState, phase pinPhase) error {
	pin, err := SPKIPin(cs)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var known string
	if phase == pinCommit {
		known, _, err = a.cfg.Pins.GetOrPut(a.cfg.LocalRef, pin)
	} else {
		var found bool
		known, found, err = a.cfg.Pins.Get(a.cfg.LocalRef)
		if err == nil && !found {
			if phase == pinRequired {
				return ErrPinStoreCorrupt
			}
			return nil
		}
	}
	if err != nil {
		return ErrPinStoreCorrupt
	}
	if subtle.ConstantTimeCompare([]byte(known), []byte(pin)) != 1 {
		a.observed = pin
		return ErrSPKIMismatch
	}
	return nil
}

// TLSConfig replaces WebPKI (cameras use self-signed certificates) with the TOFU SPKI pin.
func (a *Adapter) TLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- verified by VerifyConnection against the TOFU SPKI pin.
		MinVersion:         tls.VersionTLS12,
		VerifyConnection:   a.verifyPin,
	}
}

// Verify performs a TLS handshake to the camera and enforces the pin.
func (a *Adapter) Verify(ctx context.Context) error {
	if a.url.Scheme != "rtsps" {
		return nil
	}
	d := &tls.Dialer{NetDialer: lan.Dialer(), Config: a.TLSConfig()}
	conn, err := d.DialContext(ctx, "tcp", a.addr)
	if err != nil {
		if errors.Is(err, ErrSPKIMismatch) {
			return ErrSPKIMismatch
		}
		if errors.Is(err, ErrPinStoreCorrupt) {
			return ErrPinStoreCorrupt
		}
		return fmt.Errorf("rtspgeneric: camera TLS handshake failed")
	}
	defer conn.Close()
	return a.checkPin(conn.(*tls.Conn).ConnectionState(), pinCommit)
}

// PendingSPKI returns the observed pin that caused ErrSPKIMismatch, for local display.
func (a *Adapter) PendingSPKI() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.observed
}

// ConfirmSPKI is called only from the local console/UI after the owner checks
// the new key; it accepts only the key currently pending confirmation.
func (a *Adapter) ConfirmSPKI(pinHex string) error {
	if b, err := hex.DecodeString(pinHex); err != nil || len(b) != sha256.Size {
		return errors.New("rtspgeneric: invalid pin")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.observed == "" || subtle.ConstantTimeCompare([]byte(a.observed), []byte(pinHex)) != 1 {
		return errors.New("rtspgeneric: pin is not the pending key")
	}
	a.observed = ""
	return a.cfg.Pins.Put(a.cfg.LocalRef, pinHex)
}

// VideoSource verifies the pin before returning the local source.
func (a *Adapter) VideoSource(ctx context.Context) (adapter.VideoSource, error) {
	src := adapter.VideoSource{URL: a.cfg.RTSPURL, Codec: "h264", Container: adapter.ContainerRTSP}
	if a.url.Scheme == "rtsps" {
		if err := a.Verify(ctx); err != nil {
			return adapter.VideoSource{}, err
		}
		src.TLSConfig = a.TLSConfig()
		src.TLSConfig.VerifyConnection = func(cs tls.ConnectionState) error { return a.checkPin(cs, pinRequired) }
	}
	return src, nil
}

func (a *Adapter) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	return nil, adapter.ErrUnsupported
}

func (a *Adapter) ExecuteAction(_ context.Context, _ adapter.ActionRequest) (*adapter.ActionResult, error) {
	return &adapter.ActionResult{Status: "rejected", Code: "unsupported"}, nil
}

// FilePinStore keeps pins in a 0600 JSON file inside the Bridge state directory.
type FilePinStore struct {
	path string
	mu   sync.Mutex
}

// NewFilePinStore uses <stateDir>/spki_pins.json.
func NewFilePinStore(stateDir string) (*FilePinStore, error) {
	if !filepath.IsAbs(stateDir) {
		return nil, errors.New("rtspgeneric: state dir must be absolute")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	return &FilePinStore{path: filepath.Join(stateDir, "spki_pins.json")}, nil
}

// load distinguishes a missing file (first run, empty store) from a damaged one.
func (s *FilePinStore) load() (map[string]string, error) {
	pins := map[string]string{}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return pins, nil
	}
	if err != nil {
		return nil, ErrPinStoreCorrupt
	}
	if err := json.Unmarshal(b, &pins); err != nil || pins == nil {
		return nil, ErrPinStoreCorrupt
	}
	for ref, pin := range pins {
		if raw, err := hex.DecodeString(pin); err != nil || len(raw) != sha256.Size || !refPattern.MatchString(ref) {
			return nil, ErrPinStoreCorrupt
		}
	}
	return pins, nil
}

// locked serializes pin-store access in-process (mutex) and across processes (flock on a 0600 lock file).
func (s *FilePinStore) locked(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return ErrPinStoreCorrupt
	}
	defer f.Close() // releases the flock
	if lockFile(f) != nil {
		return ErrPinStoreCorrupt
	}
	return fn()
}

func (s *FilePinStore) Get(localRef string) (pin string, ok bool, err error) {
	err = s.locked(func() error {
		pins, err := s.load()
		if err == nil {
			pin, ok = pins[localRef]
		}
		return err
	})
	return pin, ok, err
}

func (s *FilePinStore) Put(localRef, pinHex string) error {
	return s.locked(func() error {
		pins, err := s.load()
		if err != nil {
			return err
		}
		pins[localRef] = pinHex
		return s.write(pins)
	})
}

// GetOrPut is the atomic TOFU step: it returns the stored pin, or stores pinHex
// when the key is new, so two adapters on one endpoint cannot overwrite a first pin.
func (s *FilePinStore) GetOrPut(localRef, pinHex string) (stored string, created bool, err error) {
	err = s.locked(func() error {
		pins, err := s.load()
		if err != nil {
			return err
		}
		if pin, ok := pins[localRef]; ok {
			stored = pin
			return nil
		}
		pins[localRef] = pinHex
		if err := s.write(pins); err != nil {
			return err
		}
		stored, created = pinHex, true
		return nil
	})
	return stored, created, err
}

func (s *FilePinStore) write(pins map[string]string) error {
	b, err := json.Marshal(pins)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".spki-*")
	if err != nil {
		return err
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
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}
