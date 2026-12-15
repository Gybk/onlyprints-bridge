package bambudirect

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

// [B3] retained reports are ignored and the cache does not survive a session.
func TestRetainedIgnoredAndCacheResetPerSession(t *testing.T) {
	f := newFixture(t)
	a := f.adapter(t, nil)
	_, _ = a.Telemetry(context.Background())
	eventually(t, "connect", func() bool { return f.b.pushalls.Load() == 1 })
	f.b.sendRaw(publishWith(0x01, 0, report("RUNNING", 0, "on"))) // retained: history, not state
	time.Sleep(200 * time.Millisecond)
	if _, err := a.Telemetry(context.Background()); err == nil {
		t.Fatal("retained report made the session ready")
	}
	f.b.send(report("RUNNING", 0, "on"))
	telemetry(t, a)
	f.b.drop() // session ends; the printer stays silent on the next session
	eventually(t, "reconnect", func() bool { return f.b.connects.Load() == 2 && f.b.pushalls.Load() == 2 })
	time.Sleep(200 * time.Millisecond)
	if tel, err := a.Telemetry(context.Background()); err == nil {
		t.Fatalf("stale cache served after reconnect: %+v", tel)
	}
}

// [B3] job fields are cleared when the job ends or changes.
func TestJobFieldsClearedOnFinishAndNewJob(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, func(c *Config) { c.ShowTaskName = true })
	telemetry(t, a)
	f.b.send(`{"print":{"subtask_name":"Second job"}}`)
	eventually(t, "new job", func() bool {
		tel, _ := a.Telemetry(context.Background())
		return tel != nil && tel.TaskName == "Second job"
	})
	if tel, _ := a.Telemetry(context.Background()); tel.Progress != nil || tel.Layer != nil || tel.RemainingMin != nil {
		t.Fatalf("previous job fields kept: %+v", tel)
	}
	f.b.send(`{"print":{"subtask_name":"Second job","mc_percent":10}}`)
	f.b.send(`{"print":{"gcode_state":"FINISH"}}`)
	eventually(t, "finish", func() bool {
		tel, _ := a.Telemetry(context.Background())
		return tel != nil && tel.Status == "finished"
	})
	if tel, _ := a.Telemetry(context.Background()); tel.Progress != nil || tel.TaskName != "" {
		t.Fatalf("job fields kept after FINISH: %+v", tel)
	}
}

// [B4] a stage change between toggles stops the blink and restores the prior state.
func TestBlinkStopsOnUnsafeStageMidway(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	done := make(chan *adapter.ActionResult)
	go func() {
		r, _ := a.ExecuteAction(context.Background(), adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":3,"step_ms":1000}`)})
		done <- r
	}()
	if mode := ledcmd(t, <-f.b.requests); mode != "on" {
		t.Fatal(mode)
	}
	f.b.send(`{"print":{"gcode_state":"RUNNING","stg_cur":12}}`) // micro lidar calibration starts
	r := <-done
	if r.Status != "rejected" || r.Code != "stage_denied" || !r.Restored || r.PriorState != "off" {
		t.Fatalf("%+v", r)
	}
	if mode := ledcmd(t, <-f.b.requests); mode != "off" {
		t.Fatal("prior state not restored", mode)
	}
	noRequests(t, f.b)
}

// [B4] a dropped session aborts the action; nothing is sent on a new session from the old snapshot.
func TestBlinkBoundToVerifiedSession(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "off"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	done := make(chan *adapter.ActionResult)
	go func() {
		r, _ := a.ExecuteAction(context.Background(), adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: json.RawMessage(`{"cycles":3,"step_ms":1000}`)})
		done <- r
	}()
	<-f.b.requests
	f.b.drop()
	r := <-done
	if r.Status != "rejected" || r.Restored || r.Code != "restore_failed" {
		t.Fatalf("%+v", r)
	}
	eventually(t, "reconnect", func() bool { return f.b.connects.Load() == 2 })
	noRequests(t, f.b)
}

// [B5] Restored=true requires the printer to report the prior state again.
func TestBlinkRestoreMustBeConfirmed(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("IDLE", 255, "on"))
	a := f.adapter(t, func(c *Config) { c.ActionsEnabled = true })
	telemetry(t, a)
	f.b.confirm.Store(false) // printer accepts commands but never reports the light
	f.b.report.Store(nil)    // and ignores pushall
	r, err := a.ExecuteAction(context.Background(), blinkReq())
	if err != nil || r.Status != "rejected" || r.Code != "restore_failed" || r.Restored || r.PriorState != "on" {
		t.Fatalf("%+v %v", r, err)
	}
	var modes []string
	for len(f.b.requests) > 0 {
		modes = append(modes, ledcmd(t, <-f.b.requests))
	}
	if len(modes) < 3 || modes[0] != "off" || modes[1] != "on" || modes[len(modes)-1] != "on" {
		t.Fatal(modes)
	}
}

// [B7] the task name is redacted after normalization, incl. the connected peer IP.
func TestTaskNameRedactedAfterNormalization(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(strings.Replace(report("RUNNING", 0, "on"), `"subtask_name":"Benchy `+serial+`"`,
		`"subtask_name":"Benchy ０１p００a３９１８００１２３ 127.0.0.1 `+strings.ToLower(access)+`"`, 1))
	a := f.adapter(t, func(c *Config) { c.ShowTaskName = true; c.Host = "localhost:" + f.b.port() })
	tel := telemetry(t, a)
	low := strings.ToLower(tel.TaskName)
	if !strings.HasPrefix(tel.TaskName, "Benchy") || strings.Contains(low, "391800") || strings.Contains(low, "127.0.0.1") || strings.Contains(low, strings.ToLower(access)) {
		t.Fatalf("task name leaks: %q", tel.TaskName)
	}
}

// [C1] QoS 1 reports are acknowledged by packet id; QoS 2 and zero-id QoS 1 are ignored.
func TestQoSHandling(t *testing.T) {
	f := newFixture(t)
	f.b.setReport(report("RUNNING", 0, "on"))
	a := f.adapter(t, nil)
	telemetry(t, a)
	f.b.sendRaw(publishWith(0x02, 7, `{"print":{"layer_num":20}}`))
	if id := <-f.b.pubacks; id != 7 {
		t.Fatal(id)
	}
	eventually(t, "qos1", func() bool { tel, _ := a.Telemetry(context.Background()); return tel != nil && *tel.Layer == 20 })
	f.b.sendRaw(publishWith(0x04, 8, `{"print":{"layer_num":30}}`))
	f.b.sendRaw(publishWith(0x02, 0, `{"print":{"layer_num":40}}`))
	time.Sleep(200 * time.Millisecond)
	if tel, _ := a.Telemetry(context.Background()); *tel.Layer != 20 || len(f.b.pubacks) != 0 {
		t.Fatalf("QoS 2 / zero-id report applied or acknowledged: %d", *tel.Layer)
	}
	if !validSuback(packet{typ: pktSuback, body: []byte{0, 1, 1}}, 1) || validSuback(packet{body: []byte{0, 2, 0}}, 1) || validSuback(packet{body: []byte{0, 1, 0x80}}, 1) {
		t.Fatal("SUBACK validation wrong")
	}
}
