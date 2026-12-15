// Package fake provides a thread-safe simulated PrinterAdapter for M1 CI and tests.
package fake

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sync"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/model3d"
)

const (
	defaultLocalRef = "fake-h2s-1"
	minBlinkCycles  = 1
	maxBlinkCycles  = 3
	minBlinkStepMs  = 250
	maxBlinkStepMs  = 1000
)

type blinkParams struct {
	Cycles int `json:"cycles"`
	StepMs int `json:"step_ms"`
}

// Adapter is a thread-safe simulated PrinterAdapter supporting telemetry and
// safe fail-closed chamber_light blinking with guaranteed state restoration.
type Adapter struct {
	mu         sync.Mutex
	localRef   string
	lightState string
	blinkCount int
}

// New constructs a simulated H2S PrinterAdapter with light initially "on".
func New(localRef string) *Adapter {
	if localRef == "" {
		localRef = defaultLocalRef
	}
	return &Adapter{
		localRef:   localRef,
		lightState: "on",
	}
}

func (a *Adapter) LocalRef() string { return a.localRef }
func (a *Adapter) Vendor() string   { return "fake" }
func (a *Adapter) Model() string    { return "Simulated-H2S" }

func (a *Adapter) Capabilities() []string {
	return []string{"telemetry", "chamber_light"}
}

func (a *Adapter) VideoSource(_ context.Context) (adapter.VideoSource, error) {
	return adapter.VideoSource{
		URL:   "rtsp://127.0.0.1:8554/" + a.localRef,
		Codec: "h264",
	}, nil
}

func (a *Adapter) Telemetry(_ context.Context) (*bridgev1.TelemetryV1, error) {
	progress := 42
	layer := 120
	totalLayers := 285
	remaining := 68
	elapsed := 49
	nozzle := 220.0
	nozzleTarget := 220.0
	bed := 60.0
	bedTarget := 60.0
	chamber := 38.5
	chamberTarget := 40.0
	weight := 112

	return &bridgev1.TelemetryV1{
		SchemaVersion: bridgev1.TelemetrySchemaVersion,
		LocalRef:      a.localRef,
		Online:        true,
		Status:        "printing",
		Stage:         "printing",
		Progress:      &progress,
		Layer:         &layer,
		TotalLayers:   &totalLayers,
		RemainingMin:  &remaining,
		ElapsedMin:    &elapsed,
		NozzleTemp:    &nozzle,
		NozzleTarget:  &nozzleTarget,
		BedTemp:       &bed,
		BedTarget:     &bedTarget,
		ChamberTemp:   &chamber,
		ChamberTarget: &chamberTarget,
		WeightG:       &weight,
	}, nil
}

// LightState returns the simulated chamber light state ("on", "off", or "unknown").
func (a *Adapter) LightState() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lightState
}

// SetLightState overrides the simulated chamber light state for testing.
func (a *Adapter) SetLightState(state string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lightState = state
}

// BlinkCount returns the total number of completed blink operations.
func (a *Adapter) BlinkCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.blinkCount
}

// ExecuteAction enforces a closed compile-time action allowlist: only
// "blink_chamber_light" is permitted, with fail-closed state verification and
// deferred state restoration.
func (a *Adapter) ExecuteAction(_ context.Context, req adapter.ActionRequest) (*adapter.ActionResult, error) {
	switch req.Action {
	case "blink_chamber_light":
		return a.blinkChamberLight(req.Params), nil
	default:
		return &adapter.ActionResult{
			Status: "rejected",
			Code:   "action_not_allowed",
		}, nil
	}
}

func (a *Adapter) blinkChamberLight(raw json.RawMessage) *adapter.ActionResult {
	params := blinkParams{Cycles: 2, StepMs: 250}
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&params); err != nil {
			return &adapter.ActionResult{Status: "rejected", Code: "invalid_params"}
		}
		if _, err := dec.Token(); err != io.EOF {
			return &adapter.ActionResult{Status: "rejected", Code: "invalid_params"}
		}
	}
	if params.Cycles < minBlinkCycles || params.Cycles > maxBlinkCycles ||
		params.StepMs < minBlinkStepMs || params.StepMs > maxBlinkStepMs {
		return &adapter.ActionResult{Status: "rejected", Code: "invalid_params"}
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// Strict fail-closed: unknown light state must never be assumed "on".
	if a.lightState != "on" && a.lightState != "off" {
		return &adapter.ActionResult{
			Status:     "rejected",
			Code:       "unknown_light_state",
			PriorState: a.lightState,
			Restored:   false,
		}
	}

	prior := a.lightState
	defer func() {
		a.lightState = prior
	}()

	for i := 0; i < params.Cycles; i++ {
		if a.lightState == "on" {
			a.lightState = "off"
		} else {
			a.lightState = "on"
		}
		a.lightState = prior
	}
	a.blinkCount++

	return &adapter.ActionResult{
		Status:     "completed",
		Code:       "ok",
		PriorState: prior,
		Restored:   true,
	}
}

// ActiveJobKey returns a simulated active print key.
func (a *Adapter) ActiveJobKey(_ context.Context) (string, error) {
	return "fake-job-1", nil
}

// FetchPrintModel generates a deterministic tetrahedron OP3D mesh for tests.
func (a *Adapter) FetchPrintModel(_ context.Context, jobKey string) (*adapter.PrintModel, error) {
	if jobKey == "" {
		return nil, adapter.ErrUnsupported
	}
	m := &model3d.Mesh{
		Vertices: []model3d.Vec3{
			{X: 0, Y: 0, Z: 0},
			{X: 30, Y: 0, Z: 0},
			{X: 15, Y: 26, Z: 0},
			{X: 15, Y: 9, Z: 28},
		},
		Triangles: [][3]uint32{
			{0, 2, 1},
			{0, 1, 3},
			{1, 2, 3},
			{2, 0, 3},
		},
		FilamentRGB: [3]byte{0x22, 0xc5, 0x5e},
		HasColor:    true,
		SourceKind:  "mesh",
	}
	return adapter.BuildPrintModel(m, "")
}
