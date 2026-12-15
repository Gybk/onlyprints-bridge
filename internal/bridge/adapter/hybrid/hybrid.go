// Package hybrid composes one printer from a telemetry/actions adapter and a
// separate local video adapter (e.g. PrusaLink telemetry + an RTSP webcam).
package hybrid

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const videoCap = "video_h264"

// Adapter takes identity, telemetry and actions from Telemetry and only VideoSource from Video.
type Adapter struct {
	tel, video adapter.PrinterAdapter
}

// New requires both adapters and the same local_ref.
func New(telemetry, video adapter.PrinterAdapter) (*Adapter, error) {
	if telemetry == nil || video == nil || telemetry.LocalRef() != video.LocalRef() {
		return nil, errors.New("hybrid: telemetry and video adapters must describe the same printer")
	}
	return &Adapter{tel: telemetry, video: video}, nil
}

func (a *Adapter) LocalRef() string { return a.tel.LocalRef() }
func (a *Adapter) Vendor() string   { return a.tel.Vendor() }
func (a *Adapter) Model() string    { return a.tel.Model() }

func (a *Adapter) Capabilities() []string {
	caps := slices.DeleteFunc(slices.Clone(a.tel.Capabilities()), func(c string) bool { return c == videoCap })
	if slices.Contains(a.video.Capabilities(), videoCap) {
		caps = append(caps, videoCap)
	}
	return caps
}

// String and LogValue print only the inner adapters' safe names.
func (a *Adapter) String() string {
	return "hybrid(" + safeName(a.tel) + "+" + safeName(a.video) + ")"
}
func (a *Adapter) LogValue() slog.Value { return slog.StringValue(a.String()) }

func safeName(p adapter.PrinterAdapter) string {
	if s, ok := p.(fmt.Stringer); ok {
		return s.String()
	}
	return p.LocalRef()
}

func (a *Adapter) VideoSource(ctx context.Context) (adapter.VideoSource, error) {
	return a.video.VideoSource(ctx)
}

func (a *Adapter) Telemetry(ctx context.Context) (*bridgev1.TelemetryV1, error) {
	return a.tel.Telemetry(ctx)
}

func (a *Adapter) ExecuteAction(ctx context.Context, req adapter.ActionRequest) (*adapter.ActionResult, error) {
	return a.tel.ExecuteAction(ctx, req)
}

func (a *Adapter) ActiveJobKey(ctx context.Context) (string, error) {
	if mp, ok := a.tel.(adapter.ModelProvider); ok {
		return mp.ActiveJobKey(ctx)
	}
	return "", nil
}

func (a *Adapter) FetchPrintModel(ctx context.Context, jobKey string) (*adapter.PrintModel, error) {
	if mp, ok := a.tel.(adapter.ModelProvider); ok {
		return mp.FetchPrintModel(ctx, jobKey)
	}
	return nil, adapter.ErrUnsupported
}

// DisableActions forwards the local kill switch when the telemetry adapter supports it.
func (a *Adapter) DisableActions(v bool) {
	if d, ok := a.tel.(interface{ DisableActions(bool) }); ok {
		d.DisableActions(v)
	}
}

// Unwrap exposes the inner adapters for local-only tooling (SPKI confirmation).
func (a *Adapter) Unwrap() (telemetry, video adapter.PrinterAdapter) { return a.tel, a.video }

// Close stops both inner adapters when they hold resources (e.g. the bambu_direct MQTT session).
func (a *Adapter) Close() error {
	var errs []error
	for _, p := range []adapter.PrinterAdapter{a.tel, a.video} {
		if c, ok := p.(io.Closer); ok {
			errs = append(errs, c.Close())
		}
	}
	return errors.Join(errs...)
}
