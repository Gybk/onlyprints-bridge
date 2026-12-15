// Package octoprint reads telemetry from a local OctoPrint API (Ender,
// Anycubic and other serial printers). Telemetry only: every action is rejected.
package octoprint

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// Config is strictly local (adapters.json, 0600); BaseURL and APIKey never leave the Bridge.
type Config = lan.RESTConfig

// Adapter is a telemetry-only PrinterAdapter for OctoPrint.
type Adapter struct {
	*lan.REST
	mu     sync.Mutex
	status string
	origin string
	path   string
}

// New validates cfg; Vendor defaults to "octoprint".
func New(cfg Config) (*Adapter, error) {
	r, err := lan.NewREST("octoprint", "octoprint", cfg)
	if err != nil {
		return nil, err
	}
	return &Adapter{REST: r}, nil
}

type jobResponse struct {
	Job struct {
		File struct {
			Name   string `json:"name"`
			Origin string `json:"origin"`
			Path   string `json:"path"`
		} `json:"file"`
	} `json:"job"`
	Progress struct {
		Completion    *float64 `json:"completion"`
		PrintTimeLeft *float64 `json:"printTimeLeft"`
	} `json:"progress"`
	State string `json:"state"`
}

type heater struct {
	Actual *float64 `json:"actual"`
	Target *float64 `json:"target"`
}

type printerResponse struct {
	Temperature struct {
		Tool0 heater `json:"tool0"`
		Bed   heater `json:"bed"`
	} `json:"temperature"`
}

func mapState(s string) string {
	switch {
	case strings.HasPrefix(s, "Printing"), s == "Starting", s == "Resuming", s == "Finishing":
		return "printing"
	case s == "Paused", s == "Pausing":
		return "paused"
	case s == "Operational", s == "Ready":
		return "idle"
	case strings.HasPrefix(s, "Error"), s == "Cancelling", s == "Offline after error":
		return "failed"
	case s == "Offline", s == "Closed":
		return "offline"
	}
	return "unknown"
}

// Telemetry polls /api/job and /api/printer (409 means the printer is disconnected from OctoPrint).
func (a *Adapter) Telemetry(ctx context.Context) (*bridgev1.TelemetryV1, error) {
	var j jobResponse
	if _, err := a.Get(ctx, "/api/job", &j); err != nil || j.State == "" {
		return nil, lan.ErrUnavailable
	}
	t := &bridgev1.TelemetryV1{Online: true, Status: mapState(j.State)}
	var p printerResponse
	code, err := a.Get(ctx, "/api/printer", &p)
	switch {
	case code == http.StatusConflict:
		t.Online, t.Status = false, "offline"
	case err != nil:
		return nil, lan.ErrUnavailable
	}
	if t.Status == "offline" {
		// Disconnected printer: job fields from OctoPrint's cache are stale.
		t.Online = false
		return a.Finish(t), nil
	}
	t.Progress = lan.Int(j.Progress.Completion, 0, 100)
	if sec := lan.Float(j.Progress.PrintTimeLeft, 0, 1e8); sec != nil && t.Status == "printing" {
		m := *sec / 60
		t.RemainingMin = lan.Int(&m, 0, 1e6)
	}
	t.NozzleTemp = lan.Float(p.Temperature.Tool0.Actual, -50, 600)
	t.NozzleTarget = lan.Float(p.Temperature.Tool0.Target, 0, 600)
	t.BedTemp = lan.Float(p.Temperature.Bed.Actual, -50, 300)
	t.BedTarget = lan.Float(p.Temperature.Bed.Target, 0, 300)
	filePath := j.Job.File.Path
	if filePath == "" {
		filePath = j.Job.File.Name
	}
	a.mu.Lock()
	a.status = t.Status
	a.origin = j.Job.File.Origin
	a.path = filePath
	a.mu.Unlock()
	if a.ShowTaskName() {
		t.TaskName = lan.BaseName(j.Job.File.Name)
	}
	return a.Finish(t), nil
}
