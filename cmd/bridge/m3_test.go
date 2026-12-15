package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type outbound struct {
	*fakeSession
	telemetry chan string
	results   chan *crypto.SignedEnvelope
}

func (s *outbound) SendTelemetry(ctx context.Context, t *bridgev1.TelemetryV1) error {
	select {
	case s.telemetry <- t.LocalRef:
	case <-ctx.Done():
	}
	return ctx.Err()
}

func (s *outbound) SendResult(ctx context.Context, r *crypto.SignedEnvelope) error {
	s.results <- r
	return nil
}

func (s *fakeSession) SendTelemetry(context.Context, *bridgev1.TelemetryV1) error { return nil }
func (s *fakeSession) SendResult(context.Context, *crypto.SignedEnvelope) error   { return nil }

func TestBambuHAAmbiguousConfig(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.write(t, "adapters.json", []byte(`{"printers":[{"type":"bambu_ha","local_ref":"lab","ha_url":"http://127.0.0.1:1","ha_token":"fixture","entity_prefix":"lab","rtsp_url":"rtsp://localhost:554","actions_enabled":false,"actions_enabled":true}]}`), 0600)
	if _, err := buildBridge(f.cfg, f.getenv, nil); err == nil {
		t.Fatal("ambiguous kill-switch config")
	}
}

func TestAutoOffStopsSource(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	var finished atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := "running"
		if finished.Load() {
			status = "idle"
		}
		fmt.Fprintf(w, `[{"entity_id":"sensor.lab_print_status","state":"%s","last_updated":"%s"},{"entity_id":"binary_sensor.lab_online","state":"on"}]`, status, time.Now().Format(time.RFC3339Nano))
	}))
	defer srv.Close()
	f.adapters(t, localConfig{AutoOffMinutes: 1, Printers: []printerSpec{{Type: "bambu_ha", LocalRef: "lab", HAURL: srv.URL, HAToken: "fixture", EntityPrefix: "lab", RTSPURL: "rtsp://localhost:554"}}}, 0600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	withPusher(t, app, &recordingPusher{})
	defer app.ctl.Stop()
	if err = app.ctl.HandleCommand(f.start(t, "lab")); err != nil {
		t.Fatal(err)
	}

	sample := func(offset time.Duration) {
		s := &outbound{&fakeSession{}, make(chan string, 1), nil}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		app.poll(ctx, s, func() time.Time { return time.Now().Add(offset) })
		select {
		case <-s.telemetry:
		case <-ctx.Done():
			t.Fatal("no sample")
		}
	}
	sample(0)
	finished.Store(true)
	sample(time.Second)
	sample(62 * time.Second)
	if _, _, ok := app.ctl.Active(); ok {
		t.Fatal("reconnect reset local auto-off")
	}
}

func TestBridgeActions(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.write(t, "adapters.json", []byte(`{"printers":[{"type":"fake","local_ref":"sim"},{"type":"bambu_ha","local_ref":"lab","ha_url":"http://127.0.0.1:1","ha_token":"fixture","entity_prefix":"lab","rtsp_url":"rtsp://localhost:554"}]}`), 0600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &outbound{&fakeSession{cmds: make(chan bridgev1.CommandMessage, 1), done: make(chan struct{})}, make(chan string, 2), make(chan *crypto.SignedEnvelope, 1)}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	go app.serveSession(ctx, s)
	now := time.Now()
	env, err := crypto.SignEnvelope(f.cmdSK, crypto.DSTCommand, f.kid, bridgev1.BlinkPayload{
		V:           1,
		CommandID:   uuid.New(),
		DeviceID:    f.device,
		ChannelID:   f.channel,
		PrinterRef:  "lab",
		Action:      bridgev1.ActionBlink,
		Params:      []byte(`{"cycles":1,"step_ms":250}`),
		IssuedAtMs:  now.UnixMilli(),
		ExpiresAtMs: now.Add(30 * time.Second).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.cmds <- bridgev1.CommandMessage{Envelope: env}
	select {
	case r := <-s.results:
		p, err := crypto.VerifyAndDecode[bridgev1.CommandResult](app.id.PublicKey, crypto.DSTCommandResult, r)
		if err != nil || p.Code != "disabled" {
			t.Fatal(p, err)
		}
	case <-ctx.Done():
		t.Fatal("no command result")
	}
	select {
	case ref := <-s.telemetry:
		if ref != "sim" {
			t.Fatal(ref)
		}
	case <-ctx.Done():
		t.Fatal("no telemetry")
	}
}

func (s *fakeSession) SendPrinters(context.Context, []bridgev1.PrinterInfo) error { return nil }
