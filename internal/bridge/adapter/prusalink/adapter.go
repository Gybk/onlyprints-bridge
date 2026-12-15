// Package prusalink reads telemetry from a local PrusaLink API (MK4, CORE One,
// XL, MINI+). Telemetry only: every action is rejected (no G-code, no stop/pause).
package prusalink

import (
	"context"
	"sync"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// Config is strictly local (adapters.json, 0600); BaseURL and APIKey never leave the Bridge.
type Config = lan.RESTConfig

// Adapter is a telemetry-only PrinterAdapter for PrusaLink.
type Adapter struct {
	*lan.REST
	mu     sync.Mutex
	status string
	jobID  int64
	hasJob bool
	dlPath string
}

// New validates cfg; Vendor defaults to "prusa".
func New(cfg Config) (*Adapter, error) {
	r, err := lan.NewREST("prusalink", "prusa", cfg)
	if err != nil {
		return nil, err
	}
	return &Adapter{REST: r}, nil
}

type statusResponse struct {
	Job *struct {
		ID            *int64   `json:"id"`
		Progress      *float64 `json:"progress"`
		TimeRemaining *float64 `json:"time_remaining"`
	} `json:"job"`
	Printer struct {
		State        string   `json:"state"`
		TempNozzle   *float64 `json:"temp_nozzle"`
		TargetNozzle *float64 `json:"target_nozzle"`
		TempBed      *float64 `json:"temp_bed"`
		TargetBed    *float64 `json:"target_bed"`
	} `json:"printer"`
}

type jobResponse struct {
	ID   *int64 `json:"id"`
	File struct {
		DisplayName string `json:"display_name"`
		Name        string `json:"name"`
		Refs        struct {
			Download string `json:"download"`
		} `json:"refs"`
	} `json:"file"`
}

func mapState(s string) string {
	switch s {
	case "PRINTING":
		return "printing"
	case "PAUSED":
		return "paused"
	case "FINISHED":
		return "finished"
	case "ERROR", "STOPPED":
		return "failed"
	case "IDLE", "READY", "BUSY":
		return "idle"
	}
	return "unknown"
}

// Telemetry polls /api/v1/status and, only with show_task_name during a job, /api/v1/job.
func (a *Adapter) Telemetry(ctx context.Context) (*bridgev1.TelemetryV1, error) {
	var s statusResponse
	if _, err := a.Get(ctx, "/api/v1/status", &s); err != nil || s.Printer.State == "" {
		return nil, lan.ErrUnavailable
	}
	t := &bridgev1.TelemetryV1{Online: true, Status: mapState(s.Printer.State)}
	t.NozzleTemp = lan.Float(s.Printer.TempNozzle, -50, 600)
	t.NozzleTarget = lan.Float(s.Printer.TargetNozzle, 0, 600)
	t.BedTemp = lan.Float(s.Printer.TempBed, -50, 300)
	t.BedTarget = lan.Float(s.Printer.TargetBed, 0, 300)
	if s.Job != nil {
		t.Progress = lan.Int(s.Job.Progress, 0, 100)
		if sec := lan.Float(s.Job.TimeRemaining, 0, 1e8); sec != nil && t.Status == "printing" {
			m := *sec / 60
			t.RemainingMin = lan.Int(&m, 0, 1e6)
		}
		var dlPath string
		if a.ShowTaskName() && (t.Status == "printing" || t.Status == "paused") {
			var j jobResponse
			// Publish the name only for the same job the status reported (no race with a job change).
			if _, err := a.Get(ctx, "/api/v1/job", &j); err == nil && s.Job.ID != nil && j.ID != nil && *s.Job.ID == *j.ID {
				name := j.File.DisplayName
				if name == "" {
					name = j.File.Name
				}
				t.TaskName = lan.BaseName(name)
				dlPath = j.File.Refs.Download
			}
		}
		a.mu.Lock()
		a.status = t.Status
		if s.Job.ID != nil {
			if !a.hasJob || a.jobID != *s.Job.ID {
				a.dlPath = ""
			}
			a.hasJob = true
			a.jobID = *s.Job.ID
			if dlPath != "" {
				a.dlPath = dlPath
			}
		}
		a.mu.Unlock()
	} else {
		a.mu.Lock()
		a.status = t.Status
		a.hasJob = false
		a.dlPath = ""
		a.mu.Unlock()
	}
	return a.Finish(t), nil
}
