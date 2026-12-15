package fake_test

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/fake"
)

func TestFakeAdapterSafetyAndFailClosedBlink(t *testing.T) {
	var a adapter.PrinterAdapter = fake.New("h2s-local")
	if a.Vendor() != "fake" || a.Model() != "Simulated-H2S" || a.LocalRef() != "h2s-local" {
		t.Fatalf("unexpected metadata: vendor=%q model=%q ref=%q", a.Vendor(), a.Model(), a.LocalRef())
	}
	caps := a.Capabilities()
	if len(caps) != 2 {
		t.Fatalf("capabilities = %v", caps)
	}
	vs, err := a.VideoSource(t.Context())
	if err != nil || vs.Codec != "h264" || vs.URL == "" {
		t.Fatalf("unexpected video source: %+v, err=%v", vs, err)
	}

	fa := a.(*fake.Adapter)
	// Fail-closed: unknown light state must be rejected.
	fa.SetLightState("unknown")
	res, err := fa.ExecuteAction(t.Context(), adapter.ActionRequest{
		CommandID: uuid.Must(uuid.NewV7()),
		Action:    "blink_chamber_light",
		Params:    json.RawMessage(`{"cycles":1,"step_ms":250}`),
	})
	if err != nil || res.Status != "rejected" || res.Code != "unknown_light_state" {
		t.Fatalf("unknown light state: res=%+v err=%v", res, err)
	}

	// Out-of-bounds params rejected.
	fa.SetLightState("on")
	res, err = fa.ExecuteAction(t.Context(), adapter.ActionRequest{
		CommandID: uuid.Must(uuid.NewV7()),
		Action:    "blink_chamber_light",
		Params:    json.RawMessage(`{"cycles":5,"step_ms":250}`),
	})
	if err != nil || res.Status != "rejected" || res.Code != "invalid_params" {
		t.Fatalf("excessive cycles: res=%+v err=%v", res, err)
	}

	// Disallowed hardware actions rejected by closed switch.
	for _, forbidden := range []string{"home_axes", "set_nozzle_temp", "gcode", "start_print"} {
		res, err = fa.ExecuteAction(t.Context(), adapter.ActionRequest{
			CommandID: uuid.Must(uuid.NewV7()),
			Action:    forbidden,
		})
		if err != nil || res.Status != "rejected" || res.Code != "action_not_allowed" {
			t.Fatalf("forbidden action %q: res=%+v err=%v", forbidden, res, err)
		}
	}

	// Valid blink restores prior state.
	res, err = fa.ExecuteAction(t.Context(), adapter.ActionRequest{
		CommandID: uuid.Must(uuid.NewV7()),
		Action:    "blink_chamber_light",
		Params:    json.RawMessage(`{"cycles":2,"step_ms":300}`),
	})
	if err != nil || res.Status != "completed" || res.PriorState != "on" || !res.Restored || fa.LightState() != "on" {
		t.Fatalf("valid blink: res=%+v err=%v state=%q", res, err, fa.LightState())
	}
	if fa.BlinkCount() != 1 {
		t.Fatalf("BlinkCount = %d, want 1", fa.BlinkCount())
	}
}
