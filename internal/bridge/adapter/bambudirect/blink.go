package bambudirect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// DisableActions is the in-process kill switch (also <StateDir>/actions.disabled).
func (a *Adapter) DisableActions(v bool) { a.disabled.Store(v) }

func (a *Adapter) blocked() bool {
	if !a.cfg.ActionsEnabled || a.disabled.Load() {
		return true
	}
	_, err := os.Lstat(filepath.Join(a.cfg.StateDir, "actions.disabled"))
	return !errors.Is(err, os.ErrNotExist)
}

// snapshot is a consistent view of one verified session (sess is nil when not ready).
type snapshot struct {
	sess                       *conn
	gcode, light               string
	stg                        *float64
	statusAt, stageAt, lightAt time.Time
	lightSeq                   uint64
	notify                     chan struct{}
}

func (a *Adapter) snapshot() snapshot {
	a.st.Lock()
	defer a.st.Unlock()
	s := snapshot{gcode: a.state.gcode, light: a.light, stg: a.state.stg, statusAt: a.statusAt, stageAt: a.stageAt,
		lightAt: a.lightAt, lightSeq: a.lightSeq, notify: a.notify}
	if a.ready && a.linkErr == nil {
		s.sess = a.sess
	}
	return s
}

func within(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now.Add(time.Second)) && now.Sub(at) <= freshFor
}

// fresh requires status and stage (and optionally the light) reported within freshFor on a live session.
func (s snapshot) fresh(now time.Time, light bool) bool {
	return s.sess != nil && within(s.statusAt, now) && within(s.stageAt, now) && (!light || within(s.lightAt, now))
}

// unsafe returns a rejection code unless the printer is in an allowlisted stage.
// Fail-closed: no calibration, lidar, homing, preparation or error-pause stages.
func unsafe(s snapshot) string {
	switch s.gcode {
	case "RUNNING", "PAUSE", "IDLE", "FINISH":
	default:
		return "stage_denied"
	}
	switch stageName(s.gcode, s.stg) {
	case "printing", "idle", "heatbed_preheating", "heating_hotend", "paused_user", "cooling_chamber", "changing_filament", "m400_pause":
		return ""
	}
	return "stage_denied"
}

// refresh asks for a full report (pushall, flood-limited) when the cached state
// is stale and waits briefly for a newer report of the same session.
func (a *Adapter) refresh(ctx context.Context, light bool) snapshot {
	s := a.snapshot()
	if s.sess == nil || s.fresh(a.now(), light) || a.pushallCtx(ctx, s.sess, false) != nil {
		return s
	}
	t := time.NewTimer(a.refreshWait)
	defer t.Stop()
	for {
		select {
		case <-s.notify:
		case <-t.C:
			return a.snapshot()
		case <-ctx.Done():
			return a.snapshot()
		}
		n := a.snapshot()
		if n.sess != s.sess || n.fresh(a.now(), light) {
			return n
		}
		s = n
	}
}

type ledCommand struct {
	System struct {
		SequenceID   string `json:"sequence_id"`
		Command      string `json:"command"`
		LedNode      string `json:"led_node"`
		LedMode      string `json:"led_mode"`
		LedOnTime    int    `json:"led_on_time"`
		LedOffTime   int    `json:"led_off_time"`
		LoopTimes    int    `json:"loop_times"`
		IntervalTime int    `json:"interval_time"`
	} `json:"system"`
}

var (
	errBlocked = errors.New("bambu_direct: actions disabled")
	errStale   = errors.New("bambu_direct: state not fresh")
	errStage   = errors.New("bambu_direct: unsafe stage")
)

// setLight publishes ledctrl only on the session the action was verified on;
// check runs under the session write lock right before the socket write.
func (a *Adapter) setLight(ctx context.Context, sess *conn, mode string, check func() error) (seq string, attempted bool, err error) {
	var c ledCommand
	seq = a.nextSeq()
	c.System.SequenceID, c.System.Command, c.System.LedNode, c.System.LedMode = seq, "ledctrl", "chamber_light", mode
	c.System.LedOnTime, c.System.LedOffTime, c.System.LoopTimes, c.System.IntervalTime = 500, 500, 1, 1000
	b, _ := json.Marshal(c)
	attempted, err = a.publish(ctx, sess, check, b)
	return seq, attempted, err
}

// toggleCheck is the pre-write gate of every toggle: kill switch, freshness (<= 5 s) and safe stage.
func (a *Adapter) toggleCheck() error {
	if a.blocked() {
		return errBlocked
	}
	s := a.snapshot()
	if !s.fresh(a.now(), false) {
		return errStale
	}
	if unsafe(s) != "" {
		return errStage
	}
	return nil
}

func toggleCode(err error) string {
	switch {
	case errors.Is(err, errBlocked):
		return "disabled"
	case errors.Is(err, errStale):
		return "state_unknown"
	case errors.Is(err, errStage):
		return "stage_denied"
	}
	return "action_failed"
}

// confirmLight waits (within ctx) for the printer's ack of ledctrl seq and a
// light report newer than the ack itself that shows chamber_light == want;
// halfway it asks for a full report within the same ctx deadline.
func (a *Adapter) confirmLight(ctx context.Context, sess *conn, want, seq string) bool {
	half := time.NewTimer(a.confirmWait / 2)
	defer half.Stop()
	for {
		a.st.Lock()
		ack, acked := a.acks[seq]
		a.st.Unlock()
		s := a.snapshot()
		if s.sess != sess || (acked && ack.result != "" && ack.result != "success") {
			return false
		}
		if acked && s.lightSeq > ack.lightSeq && s.light == want && within(s.lightAt, a.now()) {
			return true
		}
		select {
		case <-s.notify:
		case <-half.C:
			_ = a.pushallCtx(ctx, sess, true)
		case <-ctx.Done():
			return false
		}
	}
}

// restore returns the light to prior on the same session within one overall
// deadline (lock wait, socket write, pushall and confirmation included).
func (a *Adapter) restore(ctx context.Context, res *adapter.ActionResult, sess *conn, prior string) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*a.confirmWait+time.Second)
	defer cancel()
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-rctx.Done():
			case <-time.After(250 * time.Millisecond):
			}
		}
		if rctx.Err() != nil {
			break
		}
		seq, _, err := a.setLight(rctx, sess, prior, nil)
		if err != nil {
			continue
		}
		wait, stop := context.WithTimeout(rctx, a.confirmWait)
		ok := a.confirmLight(wait, sess, prior, seq)
		stop()
		if ok {
			res.Restored = true
			return
		}
	}
	res.Restored, res.Status, res.Code = false, "rejected", "restore_failed"
}

// ExecuteAction allows only blink_chamber_light and only when enabled, fresh
// (<= 5 s), in a safe stage, with a known prior light state and within the rate
// budget; kill switch, freshness and stage are re-checked under the session
// write lock before every toggle. Every other action (motion, heating, G-code,
// pause/stop) is rejected with no MQTT traffic.
func (a *Adapter) ExecuteAction(ctx context.Context, r adapter.ActionRequest) (*adapter.ActionResult, error) {
	res := &adapter.ActionResult{Status: "rejected"}
	reject := func(code string) (*adapter.ActionResult, error) { res.Code = code; return res, nil }
	if r.Action != bridgev1.ActionBlink {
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
	history, ok := a.budget(a.now())
	if !ok {
		return reject("rate_limit")
	}
	a.ensureStarted()
	s := a.refresh(ctx, true)
	now := a.now()
	if !s.fresh(now, true) || s.light == "" || s.gcode == "" {
		return reject("state_unknown")
	}
	if code := unsafe(s); code != "" {
		return reject(code)
	}
	if a.blocked() {
		return reject("disabled")
	}
	if !a.reserve(append(history, now)) {
		return reject("rate_limit")
	}
	sess, light := s.sess, s.light
	res.PriorState = light
	sent := false
	defer func() {
		if sent { // restore only after a toggle actually reached the socket
			a.restore(ctx, res, sess, light)
		}
	}()
	other := "on"
	if light == "on" {
		other = "off"
	}
	for range p.Cycles {
		for _, mode := range []string{other, light} {
			if cur := a.refresh(ctx, false); cur.sess != sess {
				return reject("action_failed")
			}
			wctx, cancel := context.WithTimeout(ctx, writeTimeout)
			_, attempted, err := a.setLight(wctx, sess, mode, a.toggleCheck)
			cancel()
			sent = sent || attempted
			if err != nil {
				return reject(toggleCode(err))
			}
			select {
			case <-ctx.Done():
				return reject("action_failed")
			case <-time.After(time.Duration(p.StepMS) * time.Millisecond):
			}
		}
	}
	res.Status, res.Code = "completed", "ok"
	return res, nil
}

func (a *Adapter) budgetPath() string {
	return filepath.Join(a.cfg.StateDir, "blink-direct-"+a.cfg.LocalRef+".json")
}

// budget enforces >= 60 s between blinks, <= 30 per hour and <= 200 per day (persisted).
func (a *Adapter) budget(now time.Time) ([]time.Time, bool) {
	b, err := os.ReadFile(a.budgetPath())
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
	return f.Close() == nil && err == nil && os.Rename(f.Name(), a.budgetPath()) == nil
}
