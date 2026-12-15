package bambudirect

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// [B3] a new gcode_file or a new print clears job fields; a status change without stg_cur invalidates the stage.
func TestJobAndStageInvalidation(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ShowTaskName = true; c.ActionsEnabled = true })
	telemetry(t, a)
	f.b.send(`{"print":{"gcode_file":"/data/other.gcode"}}`)
	eventually(t, "file change", func() bool { tel, _ := a.Telemetry(context.Background()); return tel != nil && tel.Progress == nil })
	if tel, _ := a.Telemetry(context.Background()); tel.Layer != nil || tel.RemainingMin != nil || tel.TaskName != "other.gcode" {
		t.Fatalf("job fields kept after gcode_file change: %+v", tel)
	}
	f.b.send(`{"print":{"gcode_state":"IDLE","stg_cur":255}}`)
	eventually(t, "idle", func() bool { tel, _ := a.Telemetry(context.Background()); return tel != nil && tel.Status == "idle" })
	f.b.send(`{"print":{"mc_percent":5,"layer_num":2,"subtask_name":"Leftover"}}`)
	eventually(t, "idle job fields", func() bool { tel, _ := a.Telemetry(context.Background()); return tel != nil && tel.Progress != nil })
	f.b.send(`{"print":{"gcode_state":"RUNNING"}}`) // new print, no stg_cur in this report
	eventually(t, "new print", func() bool {
		tel, _ := a.Telemetry(context.Background())
		return tel != nil && tel.Status == "printing"
	})
	tel, _ := a.Telemetry(context.Background())
	if tel.Progress != nil || tel.Layer != nil || tel.Stage != "" || tel.TaskName != "" {
		t.Fatalf("previous job/stage kept on IDLE->RUNNING: %+v", tel)
	}
	f.b.report.Store(nil) // the printer does not answer pushall: the stage stays unknown
	if r, _ := a.ExecuteAction(context.Background(), blinkReq()); r.Code != "state_unknown" {
		t.Fatalf("blink used the IDLE stage for RUNNING: %+v", r)
	}
	noRequests(t, f.b)
}

func lockWrites(t *testing.T, a *Adapter) (*conn, func()) {
	t.Helper()
	sess := a.snapshot().sess
	if sess == nil {
		t.Fatal("no session")
	}
	sess.wmu <- struct{}{}
	var once sync.Once
	return sess, func() { once.Do(func() { <-sess.wmu }) }
}

// [B4] kill switch and stage are checked under the write lock, right before the socket write.
func TestPreWriteCheckUnderWriteLock(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	sess, unlock := lockWrites(t, a)
	errc := make(chan error, 1)
	go func() {
		_, attempted, err := a.setLight(context.Background(), sess, "on", a.toggleCheck)
		if attempted {
			err = errors.New("write attempted")
		}
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond)
	f.b.send(`{"print":{"gcode_state":"RUNNING","stg_cur":12}}`) // lidar starts while waiting for the lock
	eventually(t, "stage update", func() bool { return unsafe(a.snapshot()) != "" })
	unlock()
	if err := <-errc; !errors.Is(err, errStage) {
		t.Fatal(err)
	}
	noRequests(t, f.b)
}

// [B4] no restore is sent when no toggle reached the socket.
func TestNoRestoreWithoutToggle(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	_, unlock := lockWrites(t, a)
	done := make(chan *adapter.ActionResult)
	go func() { r, _ := a.ExecuteAction(context.Background(), blinkReq()); done <- r }()
	time.Sleep(200 * time.Millisecond)
	a.DisableActions(true) // flips while the first toggle waits for the write lock
	unlock()
	r := <-done
	if r.Status != "rejected" || r.Code != "disabled" || r.Restored {
		t.Fatalf("%+v", r)
	}
	noRequests(t, f.b)
}

// [B5] restore is confirmed only by the ack of its own sequence_id plus a matching light report.
func TestRestoreRequiresMatchingAck(t *testing.T) {
	for name, set := range map[string]func(*broker){
		"no ack":    func(b *broker) { b.noAck.Store(true) },
		"wrong ack": func(b *broker) { b.wrongAck.Store(true) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.b.setReport(report("RUNNING", 0, "off"))
			a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
			telemetry(t, a)
			set(f.b)
			r, err := a.ExecuteAction(context.Background(), blinkReq())
			if err != nil || r.Status != "rejected" || r.Code != "restore_failed" || r.Restored {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
}

// [B5] the whole restore path, including waiting for the write lock, has one deadline.
func TestRestoreHasSingleDeadline(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan *adapter.ActionResult)
	go func() {
		r, _ := a.ExecuteAction(ctx, adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":3,"step_ms":1000}`)})
		done <- r
	}()
	<-f.b.requests
	_, unlock := lockWrites(t, a) // the socket write lock is never released for the restore
	defer unlock()
	start := time.Now()
	cancel()
	r := <-done
	if limit := 3*a.confirmWait + 2*time.Second; time.Since(start) > limit {
		t.Fatalf("restore exceeded its deadline: %v", time.Since(start))
	}
	if r.Restored || r.Code != "restore_failed" {
		t.Fatalf("%+v", r)
	}
}

// [B6] ConfirmSPKI before the loop handles the failed session must not leave the adapter blocked.
func TestConfirmBeforeLoopHandlesMismatch(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, nil)
	hit, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	a.afterSession = func() {
		if a.PendingSPKI() != "" {
			once.Do(func() { close(hit); <-release })
		}
	}
	telemetry(t, a)
	f.b.cert.Store(selfSigned(t))
	f.b.drop()
	<-hit // session returned with ErrSPKIMismatch; the loop has not handled it yet
	if err := a.ConfirmSPKI(a.PendingSPKI()); err != nil {
		t.Fatal(err)
	}
	close(release)
	telemetry(t, a)
}

// [B5] A light report that arrived before the restore ack must not satisfy
// confirmLight, and the halfway pushall must respect confirmLight's deadline
// even while the session write lock is held.
func TestConfirmLightPostAckAndPushallDeadline(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	a.confirmWait = 120 * time.Millisecond
	telemetry(t, a)
	sess := a.snapshot().sess

	// Simulate a report showing "off" arriving BEFORE the ack for seq "999",
	// followed by the ack alone with no newer light report.
	a.handle(sess, []byte(report("RUNNING", 0, "off")))
	a.handle(sess, []byte(`{"system":{"command":"ledctrl","sequence_id":"999","result":"success"}}`))
	f.b.report.Store(nil) // ignore halfway pushall so no post-ack light report arrives

	// Also hold the write lock so the halfway pushall blocks on wmu: confirmLight
	// must still return within its single ctx deadline.
	_, unlock := lockWrites(t, a)
	defer unlock()

	ctx, cancel := context.WithTimeout(context.Background(), a.confirmWait)
	defer cancel()
	start := time.Now()
	if ok := a.confirmLight(ctx, sess, "off", "999"); ok {
		t.Fatal("confirmLight accepted a light report that arrived before the ack")
	}
	if elapsed := time.Since(start); elapsed > a.confirmWait+250*time.Millisecond {
		t.Fatalf("confirmLight blocked past its deadline on pushall: %v", elapsed)
	}
}
