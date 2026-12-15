// Package moonraker reads Klipper telemetry from a local Moonraker API
// (Voron, Creality K1/K2, Sovol, Qidi, RatRig, FLSUN). Telemetry only:
// every action is rejected, so no G-code or macro ever reaches the printer.
package moonraker

import (
	"context"
	"sync"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

const queryPath = "/printer/objects/query?print_stats&display_status&extruder&heater_bed&virtual_sdcard"

// Config is strictly local (adapters.json, 0600); BaseURL and APIKey never leave the Bridge.
type Config = lan.RESTConfig

// Adapter is a telemetry-only PrinterAdapter for Moonraker.
type Adapter struct {
	*lan.REST
	mu       sync.Mutex
	status   string
	filename string
}

// New validates cfg; Vendor defaults to "klipper".
func New(cfg Config) (*Adapter, error) {
	r, err := lan.NewREST("moonraker", "klipper", cfg)
	if err != nil {
		return nil, err
	}
	return &Adapter{REST: r}, nil
}

type heater struct {
	Temperature *float64 `json:"temperature"`
	Target      *float64 `json:"target"`
}

type queryResponse struct {
	Result struct {
		Status struct {
			PrintStats struct {
				State         string   `json:"state"`
				Filename      string   `json:"filename"`
				PrintDuration *float64 `json:"print_duration"`
				Info          struct {
					CurrentLayer *float64 `json:"current_layer"`
					TotalLayer   *float64 `json:"total_layer"`
				} `json:"info"`
			} `json:"print_stats"`
			DisplayStatus struct {
				Progress *float64 `json:"progress"`
			} `json:"display_status"`
			VirtualSDCard struct {
				Progress *float64 `json:"progress"`
			} `json:"virtual_sdcard"`
			Extruder  heater `json:"extruder"`
			HeaterBed heater `json:"heater_bed"`
		} `json:"status"`
	} `json:"result"`
}

func mapState(s string) string {
	switch s {
	case "printing":
		return "printing"
	case "paused":
		return "paused"
	case "complete":
		return "finished"
	case "error", "cancelled":
		return "failed"
	case "standby":
		return "idle"
	}
	return "unknown"
}

// Telemetry polls print_stats/display_status/extruder/heater_bed/virtual_sdcard.
func (a *Adapter) Telemetry(ctx context.Context) (*bridgev1.TelemetryV1, error) {
	var q queryResponse
	if _, err := a.Get(ctx, queryPath, &q); err != nil {
		return nil, lan.ErrUnavailable
	}
	s := q.Result.Status
	ps := s.PrintStats
	if ps.State == "" {
		return nil, lan.ErrUnavailable
	}
	prog := s.DisplayStatus.Progress
	if prog == nil {
		prog = s.VirtualSDCard.Progress
	}
	t := &bridgev1.TelemetryV1{Online: true, Status: mapState(ps.State)}
	if lan.Float(prog, 0, 1) != nil {
		p := *prog
		pct := p * 100
		t.Progress = lan.Int(&pct, 0, 100)
		if t.Status == "printing" && lan.Float(ps.PrintDuration, 0, 1e7) != nil && p >= 0.01 && p < 1 {
			remaining := *ps.PrintDuration * (1 - p) / p / 60
			t.RemainingMin = lan.Int(&remaining, 0, 1e6)
		}
	}
	t.Layer = lan.Int(ps.Info.CurrentLayer, 0, 1e6)
	t.TotalLayers = lan.Int(ps.Info.TotalLayer, 0, 1e6)
	t.NozzleTemp = lan.Float(s.Extruder.Temperature, -50, 600)
	t.NozzleTarget = lan.Float(s.Extruder.Target, 0, 600)
	t.BedTemp = lan.Float(s.HeaterBed.Temperature, -50, 300)
	t.BedTarget = lan.Float(s.HeaterBed.Target, 0, 300)
	a.mu.Lock()
	a.status = t.Status
	a.filename = ps.Filename
	a.mu.Unlock()
	if a.ShowTaskName() {
		t.TaskName = lan.BaseName(ps.Filename)
	}
	return a.Finish(t), nil
}
