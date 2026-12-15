// Package adapter defines the multi-vendor printer integration seam (§1.1)
// implemented locally on onlyprints-bridge without exposing LAN secrets to the cloud.
package adapter

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// Video source containers understood by the Bridge publisher.
const (
	ContainerRTSP  = "rtsp"  // RTSP/RTSPS, read with gortsplib
	ContainerFMP4  = "fmp4"  // progressive fragmented MP4 over local HTTP (go2rtc)
	ContainerMJPEG = "mjpeg" // HTTP multipart/x-mixed-replace MJPEG stream over local LAN
)

var (
	// ErrUnsupported reports a capability the adapter does not implement.
	ErrUnsupported = errors.New("adapter: unsupported")
	// ErrConfirmationRequired stops streaming until the owner confirms locally (no retries).
	ErrConfirmationRequired = errors.New("adapter: local confirmation required")
)

// VideoSource points to a strictly local video stream consumed by the Bridge publisher.
// URL MUST NEVER be sent to the cloud or logged with credentials.
type VideoSource struct {
	URL       string      // strictly local to Bridge, NEVER sent to cloud
	Codec     string      // e.g. "h264"
	Container string      // ContainerRTSP (default) or ContainerFMP4
	TLSConfig *tls.Config // RTSPS only; enforces the TOFU SPKI pin
}

// ActionRequest represents a verified hardware action dispatched to a local adapter.
type ActionRequest struct {
	CommandID uuid.UUID
	Action    string
	Params    json.RawMessage
}

// ActionResult reports the outcome of executing a local hardware action.
type ActionResult struct {
	Status     string // "completed" | "rejected"
	Code       string
	PriorState string
	Restored   bool
}

// PrintModel carries a compressed OP3D mesh extracted from an active print job.
type PrintModel struct {
	SHA256      string // 64 lowercase hex characters of OP3DBytes
	OP3DBytes   []byte // gzip-compressed OP3D v1 binary payload
	FilamentRGB string // optional "#RRGGBB" filament color
	SourceKind  string // "3mf" | "gcode" | "stl"
}

// ModelProvider is optionally implemented by adapters that can retrieve a 3D mesh
// for the active print job without leaking LAN URLs, credentials, or file names.
type ModelProvider interface {
	ActiveJobKey(ctx context.Context) (string, error)
	FetchPrintModel(ctx context.Context, jobKey string) (*PrintModel, error)
}

// PrinterAdapter isolates vendor-specific printer and Home Assistant integrations
// behind a uniform, safe local contract.
type PrinterAdapter interface {
	LocalRef() string
	Vendor() string
	Model() string
	Capabilities() []string
	VideoSource(ctx context.Context) (VideoSource, error)
	Telemetry(ctx context.Context) (*bridgev1.TelemetryV1, error)
	ExecuteAction(ctx context.Context, req ActionRequest) (*ActionResult, error)
}
