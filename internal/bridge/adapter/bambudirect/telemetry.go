package bambudirect

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// num accepts a JSON number or numeric string; any other value (NaN, Inf,
// objects) is recorded as present-but-invalid so it clears the merged field.
type num struct {
	set bool
	v   *float64
}

func (n *num) UnmarshalJSON(b []byte) error {
	n.set = true
	s := strings.Trim(string(b), `"`)
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		n.v = &f
	}
	return nil
}

// text accepts only JSON strings; other types clear the merged field.
type text struct {
	set bool
	v   string
}

func (t *text) UnmarshalJSON(b []byte) error {
	t.set = true
	_ = json.Unmarshal(b, &t.v)
	return nil
}

type printReport struct {
	GcodeState text            `json:"gcode_state"`
	StgCur     num             `json:"stg_cur"`
	Percent    num             `json:"mc_percent"`
	Layer      num             `json:"layer_num"`
	Total      num             `json:"total_layer_num"`
	Remaining  num             `json:"mc_remaining_time"`
	Nozzle     num             `json:"nozzle_temper"`
	NozzleT    num             `json:"nozzle_target_temper"`
	Bed        num             `json:"bed_temper"`
	BedT       num             `json:"bed_target_temper"`
	Chamber    num             `json:"chamber_temper"`
	Subtask    text            `json:"subtask_name"`
	File       text            `json:"gcode_file"`
	Lights     json.RawMessage `json:"lights_report"`
}

// state is merged from full (pushall) and delta reports (P1/A1 send deltas only)
// of the current session only.
type state struct {
	gcode                                                                      string
	stg, percent, layer, total, remaining, nozzle, nozzleT, bed, bedT, chamber *float64
	subtask, file                                                              string
}

// clearJob drops per-job fields when the job ends or changes.
func (s *state) clearJob() {
	s.percent, s.layer, s.total, s.remaining = nil, nil, nil, nil
	s.subtask, s.file = "", ""
}

func mergeNum(dst **float64, n num) {
	if n.set {
		*dst = n.v
	}
}

func mergeText(dst *string, t text) {
	if t.set {
		*dst = t.v
	}
}

// chamberLight returns "on"/"off", or "" when the report is malformed, lacks
// chamber_light or carries any other mode (e.g. "flashing").
func chamberLight(raw json.RawMessage) string {
	var lights []struct {
		Node string `json:"node"`
		Mode string `json:"mode"`
	}
	if json.Unmarshal(raw, &lights) != nil {
		return ""
	}
	mode := ""
	for _, l := range lights {
		if l.Node == "chamber_light" {
			mode = l.Mode
		}
	}
	if mode != "on" && mode != "off" {
		return ""
	}
	return mode
}

// ledAck is a printer reply to a ledctrl request (in "system" or "print").
type ledAck struct {
	Command    string          `json:"command"`
	SequenceID json.RawMessage `json:"sequence_id"`
	Result     string          `json:"result"`
}

// ackRecord records a printer's ledctrl ack along with lightSeq at the moment
// the ack arrived, so confirmation requires a light report after the ack.
type ackRecord struct {
	result   string
	lightSeq uint64
}

func (a *Adapter) recordAck(raw json.RawMessage) {
	var ack ledAck
	if len(raw) == 0 || json.Unmarshal(raw, &ack) != nil || ack.Command != "ledctrl" || len(ack.SequenceID) == 0 {
		return
	}
	if len(a.acks) > 128 {
		a.acks = map[string]ackRecord{}
	}
	a.acks[strings.Trim(string(ack.SequenceID), `"`)] = ackRecord{
		result:   strings.ToLower(ack.Result),
		lightSeq: a.lightSeq,
	}
}

// handle merges one non-retained report of session c.
func (a *Adapter) handle(c *conn, payload []byte) {
	var msg struct {
		Print  json.RawMessage `json:"print"`
		System json.RawMessage `json:"system"`
	}
	if json.Unmarshal(payload, &msg) != nil {
		return
	}
	now := a.now()
	a.st.Lock()
	defer a.st.Unlock()
	if a.sess != c {
		return
	}
	defer func() {
		close(a.notify)
		a.notify = make(chan struct{})
	}()
	a.recordAck(msg.System)
	a.recordAck(msg.Print)
	var p printReport
	if len(msg.Print) == 0 || json.Unmarshal(msg.Print, &p) != nil {
		return
	}
	s := &a.state
	if p.GcodeState.set && p.GcodeState.v != s.gcode {
		switch {
		case p.GcodeState.v == "IDLE", p.GcodeState.v == "FINISH", p.GcodeState.v == "FAILED":
			s.clearJob()
		case p.GcodeState.v == "RUNNING" && s.gcode != "PAUSE":
			s.clearJob() // a new print starts (resume from PAUSE keeps the job)
		}
		if !p.StgCur.set {
			// The previous stage belongs to the previous state: unknown until reported again.
			s.stg, a.stageAt = nil, time.Time{}
		}
	}
	if (p.Subtask.set && p.Subtask.v != s.subtask) || (p.File.set && p.File.v != s.file) {
		s.clearJob()
	}
	if p.GcodeState.set {
		mergeText(&s.gcode, p.GcodeState)
		a.statusAt = time.Time{}
		if s.gcode != "" {
			a.statusAt = now
		}
	}
	if p.StgCur.set {
		mergeNum(&s.stg, p.StgCur)
		a.stageAt = now
	}
	for _, f := range []struct {
		dst **float64
		n   num
	}{{&s.percent, p.Percent}, {&s.layer, p.Layer}, {&s.total, p.Total}, {&s.remaining, p.Remaining},
		{&s.nozzle, p.Nozzle}, {&s.nozzleT, p.NozzleT}, {&s.bed, p.Bed}, {&s.bedT, p.BedT}, {&s.chamber, p.Chamber}} {
		mergeNum(f.dst, f.n)
	}
	mergeText(&s.subtask, p.Subtask)
	mergeText(&s.file, p.File)
	if len(p.Lights) > 0 {
		// A malformed or non on/off report never counts as a known light state.
		a.light, a.lightAt = chamberLight(p.Lights), time.Time{}
		if a.light != "" {
			a.lightAt = now
			a.lightSeq++
		}
	}
	if s.gcode != "" {
		a.ready = true
	}
}

func mapStatus(gcode string) string {
	switch gcode {
	case "RUNNING":
		return "printing"
	case "PAUSE":
		return "paused"
	case "FINISH":
		return "finished"
	case "FAILED":
		return "failed"
	case "IDLE", "PREPARE":
		return "idle"
	}
	return "unknown"
}

// stageNames follows the Bambu stg_cur enumeration; unlisted stages stay unnamed.
var stageNames = map[int]string{
	0: "printing", 1: "auto_bed_leveling", 2: "heatbed_preheating", 3: "sweeping_xy_mech_mode", 4: "changing_filament",
	5: "m400_pause", 6: "paused_filament_runout", 7: "heating_hotend", 8: "calibrating_extrusion", 9: "scanning_bed_surface",
	10: "inspecting_first_layer", 11: "identifying_build_plate_type", 12: "calibrating_micro_lidar", 13: "homing_toolhead",
	14: "cleaning_nozzle_tip", 15: "checking_extruder_temperature", 16: "paused_user", 17: "paused_front_cover_falling",
	18: "calibrating_micro_lidar", 19: "calibrating_extrusion_flow", 29: "cooling_chamber",
}

func stageName(gcode string, stg *float64) string {
	if stg == nil || *stg != math.Trunc(*stg) {
		return ""
	}
	n := int(*stg)
	if n == -1 || n == 255 || (n == 0 && (gcode == "IDLE" || gcode == "FINISH" || gcode == "FAILED")) {
		return "idle"
	}
	return stageNames[n]
}

const maxStatusAge = 30 * time.Second

// Telemetry returns the merged state of the live session through the TelemetryV1 egress whitelist.
func (a *Adapter) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	a.ensureStarted()
	a.st.Lock()
	defer a.st.Unlock()
	if a.linkErr != nil {
		return nil, a.linkErr
	}
	s := a.state
	if a.sess == nil || !a.ready || s.gcode == "" {
		return nil, errUnavailable
	}
	if age := a.now().Sub(a.statusAt); age < 0 || age > maxStatusAge {
		return &bridgev1.TelemetryV1{SchemaVersion: bridgev1.TelemetrySchemaVersion, LocalRef: a.cfg.LocalRef, Status: "unknown"}, nil
	}
	t := &bridgev1.TelemetryV1{SchemaVersion: bridgev1.TelemetrySchemaVersion, LocalRef: a.cfg.LocalRef, Online: true,
		Status: mapStatus(s.gcode), Stage: stageName(s.gcode, s.stg),
		Progress: lan.Int(s.percent, 0, 100), Layer: lan.Int(s.layer, 0, 1e6), TotalLayers: lan.Int(s.total, 0, 1e6),
		RemainingMin: lan.Int(s.remaining, 0, 1e6),
		NozzleTemp:   lan.Float(s.nozzle, -50, 600), NozzleTarget: lan.Float(s.nozzleT, 0, 600),
		BedTemp: lan.Float(s.bed, -50, 300), BedTarget: lan.Float(s.bedT, 0, 300), ChamberTemp: lan.Float(s.chamber, -50, 150),
	}
	if a.cfg.ShowTaskName {
		name := s.subtask
		if name == "" {
			name = s.file
		}
		// Redact after Unicode normalization, including the actually connected printer IP.
		t.TaskName = lan.Redact(lan.BaseName(name), a.cfg.Serial, a.cfg.AccessCode, a.host, a.peerIP)
	}
	t.Sanitize(a.cfg.ShowTaskName)
	return t, nil
}
