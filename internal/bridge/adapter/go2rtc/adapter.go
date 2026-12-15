// Package go2rtc is the M1-M3 shadow adapter: it reads the H.264 stream already
// pulled by the local v1 go2rtc container (/api/stream.mp4) so v2 never opens a
// second RTSPS session to the Bambu printer.
package go2rtc

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// DefaultBaseURL is the go2rtc API inside the v1 backend Docker network.
const DefaultBaseURL = "http://print-stream-go2rtc:1984"

var (
	refPattern    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	vendorPattern = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
	srcPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Config selects one go2rtc stream by name.
type Config struct {
	LocalRef string
	Vendor   string
	Model    string
	BaseURL  string
	Source   string
}

// Adapter is a video-only PrinterAdapter.
type Adapter struct {
	cfg Config
	src string
}

// New validates cfg; BaseURL must be plain local HTTP without credentials.
func New(cfg Config) (*Adapter, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	if !refPattern.MatchString(cfg.LocalRef) || !vendorPattern.MatchString(cfg.Vendor) || len(cfg.Model) > 80 || !srcPattern.MatchString(cfg.Source) {
		return nil, errors.New("go2rtc: invalid local_ref, vendor, model or source")
	}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("go2rtc: base URL must be http://host:port")
	}
	u.Path = "/api/stream.mp4"
	u.RawQuery = url.Values{"src": {cfg.Source}}.Encode()
	return &Adapter{cfg: cfg, src: u.String()}, nil
}

func (a *Adapter) LocalRef() string       { return a.cfg.LocalRef }
func (a *Adapter) Vendor() string         { return a.cfg.Vendor }
func (a *Adapter) Model() string          { return a.cfg.Model }
func (a *Adapter) Capabilities() []string { return []string{"video_h264"} }

// VideoSource returns the progressive fMP4 endpoint of the existing go2rtc stream.
func (a *Adapter) VideoSource(context.Context) (adapter.VideoSource, error) {
	return adapter.VideoSource{URL: a.src, Codec: "h264", Container: adapter.ContainerFMP4}, nil
}

func (a *Adapter) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	return nil, adapter.ErrUnsupported
}

func (a *Adapter) ExecuteAction(context.Context, adapter.ActionRequest) (*adapter.ActionResult, error) {
	return &adapter.ActionResult{Status: "rejected", Code: "unsupported"}, nil
}
