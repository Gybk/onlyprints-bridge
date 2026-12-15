package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type syncSession struct {
	*fakeSession
	sent chan []bridgev1.PrinterInfo
}

func (s *syncSession) SendPrinters(_ context.Context, p []bridgev1.PrinterInfo) error {
	s.sent <- p
	return nil
}

func TestPrintersSyncedOnEveryConnect(t *testing.T) {
	f := newBridgeFixture(t)
	f.pair(t)
	f.adapters(t, localConfig{Printers: []printerSpec{
		{Type: "fake", LocalRef: "sim"},
		{Type: "moonraker", LocalRef: "voron", Model: "Voron 2.4", BaseURL: "http://192.168.1.50:7125", APIKey: "fixture-moon-key"},
	}}, 0o600)
	app, err := buildBridge(f.cfg, f.getenv, nil)
	if err != nil {
		t.Fatal(err)
	}
	withPusher(t, app, &recordingPusher{})
	sent := make(chan []bridgev1.PrinterInfo, 4)
	sessions := make(chan *syncSession, 2)
	for range 2 {
		sessions <- &syncSession{fakeSession: &fakeSession{cmds: make(chan bridgev1.CommandMessage), done: make(chan struct{})}, sent: sent}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var current *syncSession
	go app.run(ctx, func(context.Context) (session, error) {
		select {
		case s := <-sessions:
			current = s
			return s, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	for i := range 2 {
		var got []bridgev1.PrinterInfo
		select {
		case got = <-sent:
		case <-time.After(5 * time.Second):
			t.Fatalf("connect %d: printers not synced", i+1)
		}
		raw, _ := json.Marshal(got)
		for _, leak := range []string{"192.168", "7125", "fixture-moon-key", "http"} {
			if strings.Contains(string(raw), leak) {
				t.Fatalf("printer sync leaked %q: %s", leak, raw)
			}
		}
		if len(got) != 2 || got[0].LocalRef != "sim" || got[0].AdapterType != "fake" || !slices.Equal(got[0].Capabilities, []string{"blink", "telemetry"}) ||
			got[1].LocalRef != "voron" || got[1].AdapterType != "moonraker" || got[1].Name != "Voron 2.4" || !slices.Equal(got[1].Capabilities, []string{"telemetry"}) {
			t.Fatalf("unexpected printers %s", raw)
		}
		close(current.done) // simulate a dropped session: the reconnect must sync again
	}
}

// [B1] Local secrets typed into a model or reference never leave the Bridge.
func TestPrinterInfosNeverCarryLocalSecrets(t *testing.T) {
	const camPass, apiKey = "camsecret", "moonkeysecret"
	camURL := "rtsp://" + "viewer" + ":" + camPass + "@camera.local:554/live"
	specs := []printerSpec{
		{Type: "rtspgeneric", LocalRef: "garage", Vendor: "camera", Model: "Garage " + camPass, RTSPURL: camURL},
		{Type: "moonraker", LocalRef: "voron", Model: "Voron", BaseURL: "http://printer.local:7125", APIKey: apiKey, VideoRTSPURL: camURL},
	}
	ads, err := buildAdapters(specs, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdapters(ads)
	got := printerInfos(ads, specs)
	raw, _ := json.Marshal(bridgev1.PrintersMessage{Type: bridgev1.TypePrinters, Printers: got})
	for _, leak := range []string{camPass, apiKey, "viewer", "camera.local", "printer.local"} {
		if strings.Contains(strings.ToLower(string(raw)), leak) {
			t.Fatalf("printers frame leaked %q: %s", leak, raw)
		}
	}
	if len(got) != 2 || got[0].Model != "Garage" || got[0].Name != "Garage" {
		t.Fatalf("unexpected printers %s", raw)
	}
	if extra := printerInfos(ads, specs[:1]); len(extra) != 1 {
		t.Fatal("an adapter without its local entry must not be described")
	}

	for name, sp := range map[string]printerSpec{
		"rtsp password":  {Type: "rtspgeneric", LocalRef: "cam-" + camPass, Vendor: "camera", RTSPURL: camURL},
		"video password": {Type: "moonraker", LocalRef: "Voron_" + strings.ToUpper(camPass), BaseURL: "http://printer.local:7125", VideoRTSPURL: camURL},
		"api key":        {Type: "moonraker", LocalRef: apiKey, BaseURL: "http://printer.local:7125", APIKey: apiKey},
		"access code":    {Type: "bambu_direct", LocalRef: "p1s-abcd1234", Host: "printer.local", Serial: "DEMOSERIAL1", AccessCode: "abcd1234"},
		"ha token":       {Type: "bambu_ha", LocalRef: "lab-hatokenvalue", HAURL: "http://ha.local:8123", HAToken: "hatokenvalue", EntityPrefix: "lab", RTSPURL: "rtsp://camera.local:554"},
	} {
		if ads, err := buildAdapters([]printerSpec{sp}, t.TempDir()); err == nil {
			closeAdapters(ads)
			t.Errorf("%s: reference holding a local secret accepted", name)
		} else if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(camPass)) {
			t.Errorf("%s: error leaks the secret", name)
		}
	}
	short := printerSpec{Type: "rtspgeneric", LocalRef: "printer-1", Vendor: "camera", RTSPURL: "rtsp://" + "u" + ":" + "p1" + "@camera.local/"}
	if ads, err := buildAdapters([]printerSpec{short}, t.TempDir()); err != nil {
		t.Fatalf("short password must not reject an unrelated reference: %v", err)
	} else {
		closeAdapters(ads)
	}
}
