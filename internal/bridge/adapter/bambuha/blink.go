package bambuha

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

func (a *Adapter) DisableActions(v bool) { a.disabled.Store(v) }
func (a *Adapter) blocked() bool {
	if !a.cfg.ActionsEnabled || a.disabled.Load() {
		return true
	}
	_, err := os.Lstat(filepath.Join(a.cfg.StateDir, "actions.disabled"))
	return !errors.Is(err, os.ErrNotExist)
}

func (a *Adapter) current(ctx context.Context, id string) (string, time.Time) {
	var e entity
	if a.call(ctx, "states/"+id, nil, &e) != nil || e.ID != id {
		return "", time.Time{}
	}
	return strings.ToLower(strings.TrimSpace(e.State)), e.timestamp()
}

func (a *Adapter) ExecuteAction(ctx context.Context, r adapter.ActionRequest) (*adapter.ActionResult, error) {
	res := &adapter.ActionResult{Status: "rejected"}
	reject := func(code string) (*adapter.ActionResult, error) { res.Code = code; return res, nil }
	switch r.Action {
	case bridgev1.ActionBlink:
	default:
		return reject("action_not_allowed")
	}
	if a.blocked() {
		return reject("disabled")
	}
	var p bridgev1.BlinkParams
	if bridgev1.DecodeStrict(r.Params, &p) != nil || p.Cycles < 1 || p.Cycles > 3 || p.StepMS < 250 || p.StepMS > 1000 {
		return reject("invalid_params")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blocked() {
		return reject("disabled")
	}
	history, ok := a.budget(time.Now())
	if !ok {
		return reject("rate_limit")
	}
	id := "light." + a.cfg.Prefix + "_chamber_light"
	var light string
	sentFirst := false
	body, _ := json.Marshal(map[string]string{"entity_id": id})
	set := func(ctx context.Context, state string) error {
		return a.call(ctx, "services/light/turn_"+state, body, nil)
	}
	defer func() {
		if !sentFirst {
			return
		}
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
		defer cancel()
		for attempt := range 3 {
			if attempt > 0 {
				select {
				case <-restore.Done():
				case <-time.After(250 * time.Millisecond):
				}
			}
			if restore.Err() != nil {
				break
			}
			if set(restore, light) == nil {
				res.Restored = true
				return
			}
		}
		res.Code = "restore_failed"
		res.Status = "rejected"
	}()
	for step := 0; step < 2*p.Cycles; step++ {
		current, lt := a.current(ctx, id)
		stage, st := a.current(ctx, "sensor."+a.cfg.Prefix+"_current_stage")
		now := time.Now()
		for _, at := range []time.Time{lt, st} {
			if at.IsZero() || at.After(now.Add(2*time.Second)) || now.Sub(at) > 5*time.Second {
				return reject("state_unknown")
			}
		}
		if current != "on" && current != "off" {
			return reject("state_unknown")
		}
		switch stage {
		case "printing", "idle", "heatbed_preheating", "heating_hotend", "paused_user", "cooling_chamber", "changing_filament", "m400_pause":
		case "", "unknown", "unavailable":
			return reject("state_unknown")
		default:
			return reject("stage_denied")
		}
		if !sentFirst {
			if a.blocked() {
				return reject("disabled")
			}
			if !a.reserve(append(history, now)) {
				return reject("rate_limit")
			}
			light = current
			res.PriorState = light
		}
		state := light
		if step%2 == 0 {
			state = "on"
			if light == "on" {
				state = "off"
			}
		}
		if a.blocked() {
			return reject("disabled")
		}
		if ctx.Err() != nil {
			return reject("action_failed")
		}
		sentFirst = true
		if set(ctx, state) != nil {
			return reject("action_failed")
		}
		select {
		case <-ctx.Done():
			return reject("action_failed")
		case <-time.After(time.Duration(p.StepMS) * time.Millisecond):
		}
	}
	res.Status = "completed"
	res.Code = "ok"
	return res, nil
}

func (a *Adapter) path() string { return filepath.Join(a.cfg.StateDir, "blink-"+a.cfg.Prefix+".json") }
func (a *Adapter) budget(now time.Time) ([]time.Time, bool) {
	b, err := os.ReadFile(a.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	var all []time.Time
	if err != nil || json.Unmarshal(b, &all) != nil || len(all) == 0 || len(all) > 200 {
		return nil, false
	}
	day := all[:0]
	hour := 0
	for _, at := range all {
		age := now.Sub(at)
		if age < time.Minute {
			return nil, false
		}
		if age < time.Hour {
			hour++
		}
		if age < 24*time.Hour {
			day = append(day, at)
		}
	}
	return day, hour < 30 && len(day) < 200
}

func (a *Adapter) reserve(times []time.Time) bool {
	f, err := os.CreateTemp(a.cfg.StateDir, ".blink-*")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(times); err == nil {
		err = f.Sync()
	}
	return f.Close() == nil && err == nil && os.Rename(f.Name(), a.path()) == nil
}
