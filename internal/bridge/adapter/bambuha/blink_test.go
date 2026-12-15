package bambuha

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

func TestBlinkRechecksBeforeSwitch(t *testing.T) {
	for _, tc := range []struct{ change, code, want string }{
		{"calibration", "stage_denied", "turn_on turn_off"},
		{"stale", "state_unknown", "turn_on turn_off"},
		{"disabled", "disabled", ""},
	} {
		t.Run(tc.change, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			var a *Adapter
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == "POST" {
					calls = append(calls, strings.TrimPrefix(r.URL.Path, "/api/services/light/"))
					return
				}
				id := strings.TrimPrefix(r.URL.Path, "/api/states/")
				state := "off"
				now := time.Now()
				if strings.HasPrefix(id, "sensor.") {
					state = "printing"
					if tc.change == "disabled" {
						a.DisableActions(true)
					}
					if len(calls) > 0 {
						if tc.change == "stale" {
							now = now.Add(-6 * time.Second)
						} else {
							state = tc.change
						}
					}
				}
				fmt.Fprintf(w, `{"entity_id":%q,"state":%q,"last_reported":%q}`, id, state, now.Format(time.RFC3339Nano))
			}))
			defer server.Close()
			var err error
			mu.Lock()
			a, err = New(Config{LocalRef: "lab", Prefix: "lab", HAURL: server.URL, Token: "fixture", StateDir: t.TempDir(), ActionsEnabled: true})
			mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			res, err := a.ExecuteAction(t.Context(), adapter.ActionRequest{Action: bridgev1.ActionBlink, Params: []byte(`{"cycles":1,"step_ms":250}`)})
			mu.Lock()
			defer mu.Unlock()
			if tc.change == "disabled" {
				if _, ok := a.budget(time.Now()); !ok {
					t.Fatal("disabled blink consumed the cooldown")
				}
			}
			if err != nil || res.Code != tc.code || res.Restored != (tc.want != "") || strings.Join(calls, " ") != tc.want {
				t.Fatalf("%+v %v %v", res, err, calls)
			}
		})
	}
}
