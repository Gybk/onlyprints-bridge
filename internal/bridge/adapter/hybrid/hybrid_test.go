package hybrid

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/go2rtc"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/rtspgeneric"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type telemetryOnly struct {
	ref      string
	actions  int
	disabled bool
}

func (t *telemetryOnly) LocalRef() string       { return t.ref }
func (t *telemetryOnly) Vendor() string         { return "prusa" }
func (t *telemetryOnly) Model() string          { return "MK4" }
func (t *telemetryOnly) Capabilities() []string { return []string{"telemetry", "video_h264"} }
func (t *telemetryOnly) String() string         { return "prusalink(" + t.ref + ")" }
func (t *telemetryOnly) DisableActions(v bool)  { t.disabled = v }
func (t *telemetryOnly) VideoSource(context.Context) (adapter.VideoSource, error) {
	return adapter.VideoSource{}, adapter.ErrUnsupported
}
func (t *telemetryOnly) Telemetry(context.Context) (*bridgev1.TelemetryV1, error) {
	return &bridgev1.TelemetryV1{SchemaVersion: 1, LocalRef: t.ref, Online: true, Status: "printing"}, nil
}
func (t *telemetryOnly) ExecuteAction(context.Context, adapter.ActionRequest) (*adapter.ActionResult, error) {
	t.actions++
	return &adapter.ActionResult{Status: "rejected", Code: "action_not_allowed"}, nil
}

func TestHybridComposesTelemetryAndVideo(t *testing.T) {
	tel := &telemetryOnly{ref: "mk4"}
	cam, err := rtspgeneric.New(rtspgeneric.Config{LocalRef: "mk4", Vendor: "prusa", Model: "cam", RTSPURL: "rtsp://user:CAMPASS@192.168.1.50:554/live"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(tel, cam)
	if err != nil {
		t.Fatal(err)
	}
	src, err := h.VideoSource(context.Background())
	if err != nil || src.URL != "rtsp://user:CAMPASS@192.168.1.50:554/live" || src.Container != adapter.ContainerRTSP {
		t.Fatal(src, err)
	}
	if tm, err := h.Telemetry(context.Background()); err != nil || tm.Status != "printing" {
		t.Fatal(tm, err)
	}
	if r, _ := h.ExecuteAction(context.Background(), adapter.ActionRequest{Action: bridgev1.ActionBlink}); r.Status != "rejected" || tel.actions != 1 {
		t.Fatal("actions must go to the telemetry adapter")
	}
	if h.LocalRef() != "mk4" || h.Vendor() != "prusa" || h.Model() != "MK4" {
		t.Fatal("identity must come from the telemetry adapter")
	}
	caps := h.Capabilities()
	if !slices.Equal(caps, []string{"telemetry", "video_h264"}) {
		t.Fatal(caps)
	}
	h.DisableActions(true)
	if !tel.disabled {
		t.Fatal("kill switch not forwarded")
	}
	if s := fmt.Sprintf("%v %+v", h, h); s != "hybrid(prusalink(mk4)+rtspgeneric(mk4)) hybrid(prusalink(mk4)+rtspgeneric(mk4))" {
		t.Fatal(s)
	}

	g, err := go2rtc.New(go2rtc.Config{LocalRef: "mk4", Vendor: "prusa", Source: "mk4"})
	if err != nil {
		t.Fatal(err)
	}
	h, _ = New(tel, g)
	if src, err := h.VideoSource(context.Background()); err != nil || src.Container != adapter.ContainerFMP4 {
		t.Fatal(src, err)
	}
}

func TestHybridRejectsMismatch(t *testing.T) {
	g, _ := go2rtc.New(go2rtc.Config{LocalRef: "other", Vendor: "prusa", Source: "x"})
	for _, pair := range [][2]adapter.PrinterAdapter{{nil, g}, {&telemetryOnly{ref: "mk4"}, nil}, {&telemetryOnly{ref: "mk4"}, g}} {
		if _, err := New(pair[0], pair[1]); err == nil {
			t.Fatal("mismatched hybrid accepted")
		}
	}
	if _, err := (&telemetryOnly{}).VideoSource(context.Background()); !errors.Is(err, adapter.ErrUnsupported) {
		t.Fatal(err)
	}
}

type closer struct {
	telemetryOnly
	closed int
}

func (c *closer) Close() error { c.closed++; return nil }

// [B9] Close reaches both inner adapters.
func TestHybridCloseDelegates(t *testing.T) {
	tel, vid := &closer{telemetryOnly: telemetryOnly{ref: "x"}}, &closer{telemetryOnly: telemetryOnly{ref: "x"}}
	h, err := New(tel, vid)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil || tel.closed != 1 || vid.closed != 1 {
		t.Fatal(err, tel.closed, vid.closed)
	}
}
