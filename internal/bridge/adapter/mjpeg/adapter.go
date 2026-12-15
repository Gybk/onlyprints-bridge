// Package mjpeg adapts any local HTTP(S) MJPEG webcam (Creality, Klipper
// ustreamer/crowsnest, OctoPrint, standalone IP cameras). URLs and credentials
// never leave the Bridge; dialing is restricted to local LAN peers.
package mjpeg

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const (
	probeTimeout  = 2500 * time.Millisecond
	probeReadCap  = 256 << 10
	maxStreamLen  = 2048
)

var (
	refPattern    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	vendorPattern = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
	jpegSOI       = []byte{0xff, 0xd8, 0xff}
)

// Config describes one local HTTP MJPEG stream; StreamURL stays strictly local.
type Config struct {
	LocalRef  string
	Vendor    string
	Model     string
	StreamURL string
}

// ParseStreamURL validates that raw is a local http:// or https:// URL without
// fragments or control characters. Path and query parameters are preserved.
func ParseStreamURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxStreamLen || strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("mjpeg: invalid stream URL")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Fragment != "" || u.Hostname() == "" {
		return "", errors.New("mjpeg: camera URL must be http:// or https://")
	}
	if !lan.ValidHost(u.Hostname()) {
		return "", errors.New("mjpeg: camera host must be local")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", errors.New("mjpeg: invalid camera port")
		}
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// Adapter is a video-only PrinterAdapter for HTTP MJPEG webcams.
type Adapter struct {
	cfg Config
	url string
}

// New validates cfg and returns a local MJPEG video adapter.
func New(cfg Config) (*Adapter, error) {
	if !refPattern.MatchString(cfg.LocalRef) || !vendorPattern.MatchString(cfg.Vendor) || len(cfg.Model) > 80 {
		return nil, errors.New("mjpeg: invalid local_ref, vendor or model")
	}
	clean, err := ParseStreamURL(cfg.StreamURL)
	if err != nil {
		return nil, err
	}
	return &Adapter{cfg: cfg, url: clean}, nil
}

func (a *Adapter) LocalRef() string       { return a.cfg.LocalRef }
func (a *Adapter) Vendor() string         { return a.cfg.Vendor }
func (a *Adapter) Model() string          { return a.cfg.Model }
func (a *Adapter) Capabilities() []string { return []string{"video_h264"} }

// String and LogValue never print the stream URL or embedded credentials.
func (a *Adapter) String() string       { return "mjpeg(" + a.cfg.LocalRef + ")" }
func (a *Adapter) LogValue() slog.Value { return slog.StringValue(a.String()) }

func (a *Adapter) VideoSource(context.Context) (adapter.VideoSource, error) {
	return adapter.VideoSource{URL: a.url, Codec: "mjpeg", Container: adapter.ContainerMJPEG}, nil
}

func (a *Adapter) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	return &bridgev1.TelemetryV1{Online: true, Status: "unknown"}, nil
}

func (a *Adapter) ExecuteAction(context.Context, adapter.ActionRequest) (*adapter.ActionResult, error) {
	return nil, adapter.ErrUnsupported
}

// Probe checks that rawURL is a reachable local MJPEG or JPEG endpoint returning
// a valid JPEG SOI marker within probeReadCap bytes.
func Probe(ctx context.Context, rawURL string) error {
	clean, err := ParseStreamURL(rawURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clean, nil)
	if err != nil {
		return err
	}
	hc := lan.StreamHTTPClient()
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("mjpeg: unexpected HTTP status")
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "multipart/x-mixed-replace") && !strings.Contains(ct, "image/jpeg") {
		return errors.New("mjpeg: response is not an MJPEG stream")
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, probeReadCap))
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && len(buf) == 0 {
		return err
	}
	if !bytes.Contains(buf, jpegSOI) {
		return errors.New("mjpeg: no JPEG frame detected")
	}
	return nil
}
